"""MODALIDAD B — Sockets NO BLOQUEANTES + multiplexación con select().

Un solo hilo ('B-select-loop') atiende TODAS las conexiones:

    while activo:
        listos_lectura, listos_escritura = select(lectores, escritores, [], 0.5)
        # MULTIPLEXACIÓN: un único punto de espera para N sockets.
        # DEMULTIPLEXACIÓN: según el socket listo se elige la acción:
        #   - socket de escucha  -> accept() de nuevas conexiones
        #   - socket de despertar -> recoger respuestas de los trabajadores
        #   - socket cliente legible -> recv() -> buffer de entrada -> analizador
        #   - socket cliente escribible -> send() parcial del buffer de salida

Cada conexión tiene SUS PROPIOS buffers (entrada = RequestParser.buf,
salida = outbuf) porque recv()/send() en modo no bloqueante pueden leer o
escribir solo una parte de los datos.

Las operaciones de procesamiento LENTAS (sondeo SNMP, FTP, DNS, SMTP) no se
ejecutan en el ciclo: se envían a un pool fijo de trabajadores
(no es un hilo por cliente; son W hilos para N clientes). Al terminar, el
trabajador deja la respuesta en una cola protegida por Lock y escribe 1 byte
en un socketpair para despertar a select() (funciona en Windows y Linux).
"""
import select
import socket
import threading
import time
from collections import deque
from concurrent.futures import ThreadPoolExecutor

from .. import logger
from ..protocols.http_proto import RequestParser, Response, HTTPParseError

log = logger.get("http.B")


class _Conn:
    __slots__ = ("id", "sock", "addr", "client", "parser", "outbuf", "queue", "pending",
                 "close_after", "last_active", "seq", "partial_reported")

    def __init__(self, cid, sock, addr, max_body):
        self.id = cid
        self.sock = sock
        self.addr = addr
        self.client = "%s:%d" % addr
        self.parser = RequestParser(max_body)    # buffer de ENTRADA propio
        self.outbuf = bytearray()                 # buffer de SALIDA propio
        self.queue = deque()                      # solicitudes en espera (orden)
        self.pending = False                      # hay una solicitud en un trabajador
        self.close_after = False
        self.last_active = time.monotonic()
        self.seq = 0


class SelectHTTPServer:
    MODE = "B"

    def __init__(self, host, port, app, registry, stop_event, workers=8,
                 idle_timeout=30, max_body=1048576, max_clients=500):
        self.host, self.port = host, port
        self.app = app
        self.registry = registry
        self.stop_event = stop_event
        self.idle_timeout = idle_timeout
        self.max_body = max_body
        self.max_clients = max_clients            # select() en Windows: máx. 512 sockets
        self.workers = workers
        self._executor = ThreadPoolExecutor(max_workers=workers, thread_name_prefix="B-worker")
        self._conns = {}                          # socket -> _Conn
        self._by_id = {}
        self._done = deque()                      # (conn_id, req, Response) de trabajadores
        self._done_lock = threading.Lock()
        self._next_id = 0
        self._thread = None
        self.loop_iterations = 0
        self.unexpected_disconnects = 0
        self.total_connections = 0
        self.offloaded = 0
        self._info_lock = threading.Lock()
        self._info_cache = {}

    # ----------------------------------------------------------------- inicio
    def start(self):
        self._lsock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._lsock.bind((self.host, self.port))
        self._lsock.listen(256)
        self._lsock.setblocking(False)            # NO BLOQUEANTE
        self._wake_r, self._wake_w = socket.socketpair()
        self._wake_r.setblocking(False)
        self._wake_w.setblocking(False)
        self._thread = threading.Thread(target=self._loop, name="B-select-loop", daemon=True)
        self._thread.start()
        log.info("Modalidad B (select, sockets no bloqueantes) escuchando en %s:%d, %d trabajadores",
                 self.host, self.port, self.workers)

    # ------------------------------------------------------------------ ciclo
    def _loop(self):
        last_sweep = time.monotonic()
        while not self.stop_event.is_set():
            readers = [self._lsock, self._wake_r] + [s for s, c in self._conns.items()
                                                    if not c.close_after]
            writers = [s for s, c in self._conns.items() if c.outbuf]
            try:
                r, w, _ = select.select(readers, writers, [], 0.5)   # MULTIPLEXACIÓN
            except (OSError, ValueError) as exc:
                log.error("select() falló: %s; depurando sockets inválidos", exc)
                self._purge_bad()
                continue
            self.loop_iterations += 1
            for s in r:                                               # DEMULTIPLEXACIÓN
                if s is self._lsock:
                    self._accept()
                elif s is self._wake_r:
                    self._drain_wakeup()
                else:
                    self._on_readable(s)
            self._collect_done()
            for s in w:
                if s in self._conns:
                    self._on_writable(s)
            now = time.monotonic()
            if now - last_sweep > 1.0:
                self._sweep_idle(now)
                last_sweep = now
            self._refresh_info()
        self._shutdown_all()

    def _accept(self):
        while True:                                # aceptar todas las pendientes
            try:
                sock, addr = self._lsock.accept()
            except (BlockingIOError, InterruptedError):
                return
            except OSError as exc:
                log.warning("accept() falló: %s", exc)
                return
            if len(self._conns) >= self.max_clients:
                try:
                    sock.send(Response.error(503, "servidor saturado").to_bytes(False))
                except OSError:
                    pass
                sock.close()
                continue
            sock.setblocking(False)
            self._next_id += 1
            c = _Conn(self._next_id, sock, addr, self.max_body)
            self._conns[sock] = c
            self._by_id[c.id] = c
            self.total_connections += 1
            self.registry.bump("http_connections", sub="B")

    def _on_readable(self, s):
        c = self._conns.get(s)
        if c is None:
            return
        try:
            data = s.recv(65536)
        except (BlockingIOError, InterruptedError):
            return                                     # falsa alarma: no había datos
        except (ConnectionResetError, ConnectionAbortedError, OSError) as exc:
            self.unexpected_disconnects += 1
            log.warning("Desconexión inesperada de %s (conn %d): %s", c.client, c.id, exc)
            self._close(c)
            return
        if not data:                                   # FIN del cliente
            if c.parser.has_partial() or c.pending:
                self.unexpected_disconnects += 1
                log.warning("Cliente %s (conn %d) cerró a mitad de una operación", c.client, c.id)
            self._close(c)
            return
        c.last_active = time.monotonic()
        try:
            for req in c.parser.feed(data):
                c.seq += 1
                req.conn_id, req.conn_seq, req.mode, req.client = c.id, c.seq, "B", c.client
                c.queue.append(req)
        except HTTPParseError as exc:
            self._queue_response(c, Response.error(exc.status, exc.message), None, keep=False)
            return
        self._process_queue(c)

    def _process_queue(self, c):
        """Procesa en ORDEN las solicitudes de la conexión (HTTP/1.1 exige que
        las respuestas salgan en el mismo orden que llegaron)."""
        while c.queue and not c.pending and not c.close_after:
            req = c.queue.popleft()
            if self.app.is_slow(req):
                c.pending = True
                self.offloaded += 1
                self._executor.submit(self._work, c.id, req)
                return
            resp = self.app.dispatch(req)              # rápido: en el propio ciclo
            self.registry.bump("http_requests", sub="B")
            self._queue_response(c, resp, req, keep=req.keep_alive)

    def _work(self, cid, req):
        """Se ejecuta en un hilo trabajador (no en el ciclo select)."""
        resp = self.app.dispatch(req)
        with self._done_lock:                          # SECCIÓN CRÍTICA: cola compartida
            self._done.append((cid, req, resp, threading.current_thread().name))
        try:
            self._wake_w.send(b"x")                    # despertar a select()
        except (BlockingIOError, OSError):
            pass                                       # ya hay bytes pendientes: basta

    def _drain_wakeup(self):
        try:
            while self._wake_r.recv(4096):
                pass
        except (BlockingIOError, InterruptedError, OSError):
            pass

    def _collect_done(self):
        with self._done_lock:
            items = list(self._done)
            self._done.clear()
        for cid, req, resp, worker in items:
            self.registry.bump("http_requests", sub="B")
            c = self._by_id.get(cid)
            if c is None:                              # el cliente se fue mientras tanto
                log.info("Respuesta descartada: la conexión %d ya no existe", cid)
                continue
            c.pending = False
            self._queue_response(c, resp, req, keep=req.keep_alive, worker=worker)
            self._process_queue(c)

    def _queue_response(self, c, resp, req, keep, worker=None):
        keep = keep and not self.stop_event.is_set()
        extra = {"X-Server-Mode": "B", "X-Handled-By": worker or "B-select-loop"}
        if req is not None:
            extra["X-Connection-Id"] = str(c.id)
            extra["X-Request-Seq"] = str(req.conn_seq)
        c.outbuf += resp.to_bytes(keep_alive=keep, head_only=req is not None and req.method == "HEAD",
                                  extra=extra)
        if not keep:
            c.close_after = True
        # Intento de envío inmediato (si el socket acepta, se ahorra una vuelta)
        self._on_writable(c.sock)

    def _on_writable(self, s):
        c = self._conns.get(s)
        if c is None or not c.outbuf:
            return
        try:
            n = s.send(c.outbuf)                       # puede ser un envío PARCIAL
            del c.outbuf[:n]
            c.last_active = time.monotonic()
        except (BlockingIOError, InterruptedError):
            return                                     # el búfer del kernel está lleno
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError, OSError) as exc:
            self.unexpected_disconnects += 1
            log.warning("Desconexión al escribir a %s (conn %d): %s", c.client, c.id, exc)
            self._close(c)
            return
        if not c.outbuf and c.close_after:
            self._close(c)

    def _sweep_idle(self, now):
        for c in list(self._conns.values()):
            if not c.pending and not c.outbuf and now - c.last_active > self.idle_timeout:
                if c.parser.has_partial():
                    self._queue_response(c, Response.error(408, "solicitud incompleta"), None, False)
                else:
                    self._close(c)

    def _close(self, c):
        self._conns.pop(c.sock, None)
        self._by_id.pop(c.id, None)
        try:
            c.sock.close()
        except OSError:
            pass

    def _purge_bad(self):
        for s, c in list(self._conns.items()):
            try:
                if s.fileno() < 0:
                    self._close(c)
            except OSError:
                self._close(c)

    def _shutdown_all(self):
        # Cierre ordenado: terminar trabajos en curso y vaciar buffers de salida
        self._executor.shutdown(wait=True)
        self._collect_done()
        deadline = time.monotonic() + 3
        while any(c.outbuf for c in self._conns.values()) and time.monotonic() < deadline:
            _, w, _ = select.select([], [c.sock for c in self._conns.values() if c.outbuf], [], 0.2)
            for s in w:
                self._on_writable(s)
        for c in list(self._conns.values()):
            self._close(c)
        for s in (self._lsock, self._wake_r, self._wake_w):
            try:
                s.close()
            except OSError:
                pass

    def stop(self, grace=5.0):
        try:
            self._wake_w.send(b"x")
        except OSError:
            pass
        if self._thread:
            self._thread.join(timeout=grace + 5)

    def _refresh_info(self):
        info = {"active_connections": len(self._conns),
                "pending_offloaded": sum(1 for c in self._conns.values() if c.pending)}
        with self._info_lock:
            self._info_cache = info

    def info(self):
        with self._info_lock:
            cache = dict(self._info_cache)
        cache.update({"mode": "B", "model": "non-blocking sockets + select() + worker pool",
                      "port": self.port, "workers": self.workers,
                      "total_connections": self.total_connections,
                      "loop_iterations": self.loop_iterations, "offloaded_requests": self.offloaded,
                      "unexpected_disconnects": self.unexpected_disconnects})
        return cache
