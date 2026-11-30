"""MODALIDAD A — Sockets BLOQUEANTES + un hilo por conexión.

  Hilo 'A-acceptor':  accept() bloqueante (con timeout de 1 s solo para poder
                      revisar stop_event y cerrar ordenadamente).
  Hilo 'A-conn-N':    uno por cliente. recv() bloqueante -> analizador HTTP ->
                      App.dispatch() -> sendall(). Repite mientras la conexión
                      sea keep-alive (múltiples solicitudes por conexión).

Como cada cliente tiene su propio hilo, una solicitud lenta (p.ej. un
monitoreo SNMP de varios segundos) solo bloquea a SU hilo; los demás
clientes siguen siendo atendidos.

Sincronización propia del servidor:
  * BoundedSemaphore(max_clients): límite de conexiones/hilos simultáneos
    (evita agotar memoria con miles de hilos). Si no hay lugar -> 503.
  * Lock sobre el diccionario de conexiones activas.
  * Condition 'busy': cuántas solicitudes se están procesando; el cierre
    ordenado espera (wait_for) a que lleguen a 0 antes de cerrar sockets.
"""
import socket
import threading
import time

from .. import logger
from ..protocols.http_proto import RequestParser, Response, HTTPParseError

log = logger.get("http.A")


class ThreadedHTTPServer:
    MODE = "A"

    def __init__(self, host, port, app, registry, stop_event, max_clients=64,
                 idle_timeout=30, max_body=1048576):
        self.host, self.port = host, port
        self.app = app
        self.registry = registry
        self.stop_event = stop_event
        self.idle_timeout = idle_timeout
        self.max_body = max_body
        self.client_slots = threading.BoundedSemaphore(max_clients)
        self.max_clients = max_clients
        self._conns = {}                    # id -> socket
        self._conns_lock = threading.Lock()
        self._busy = 0
        self._busy_cond = threading.Condition()
        self._next_id = 0
        self._sock = None
        self._thread = None
        self.unexpected_disconnects = 0
        self.total_connections = 0

    # ----------------------------------------------------------------- inicio
    def start(self):
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.host, self.port))
        self._sock.listen(128)
        self._sock.settimeout(1.0)          # sigue siendo bloqueante (con plazo)
        self._thread = threading.Thread(target=self._accept_loop, name="A-acceptor", daemon=True)
        self._thread.start()
        log.info("Modalidad A (hilos, sockets bloqueantes) escuchando en %s:%d", self.host, self.port)

    def _accept_loop(self):
        while not self.stop_event.is_set():
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                if self.stop_event.is_set():
                    break
                time.sleep(0.05)
                continue
            if not self.client_slots.acquire(blocking=False):
                self._reject(conn)
                continue
            with self._conns_lock:
                self._next_id += 1
                cid = self._next_id
                self._conns[cid] = conn
                self.total_connections += 1
            self.registry.bump("http_connections", sub="A")
            t = threading.Thread(target=self._serve, args=(conn, addr, cid),
                                 name="A-conn-%d" % cid, daemon=True)
            t.start()

    def _reject(self, conn):
        try:
            conn.settimeout(2)
            conn.sendall(Response.error(503, "servidor saturado (%d clientes)" % self.max_clients,
                                        {"Retry-After": "2"}).to_bytes(keep_alive=False))
        except OSError:
            pass
        finally:
            conn.close()

    # ------------------------------------------------------------- por cliente
    def _serve(self, conn, addr, cid):
        conn.settimeout(self.idle_timeout)
        parser = RequestParser(self.max_body)
        seq = 0
        client = "%s:%d" % addr
        log.debug("Conexión %d desde %s", cid, client)
        try:
            while not self.stop_event.is_set():
                try:
                    data = conn.recv(65536)            # BLOQUEANTE
                except socket.timeout:
                    if parser.has_partial():
                        self._send(conn, Response.error(408, "solicitud incompleta"), False)
                    break
                if not data:                            # el cliente cerró (FIN)
                    if parser.has_partial():
                        self.unexpected_disconnects += 1
                        log.warning("Cliente %s (conn %d) cerró a mitad de una solicitud", client, cid)
                    break
                try:
                    requests = parser.feed(data)
                except HTTPParseError as exc:
                    self._send(conn, Response.error(exc.status, exc.message), False)
                    break
                keep = True
                for req in requests:
                    seq += 1
                    req.conn_id, req.conn_seq, req.mode, req.client = cid, seq, "A", client
                    with self._busy_cond:
                        self._busy += 1
                    try:
                        resp = self.app.dispatch(req)
                    finally:
                        with self._busy_cond:
                            self._busy -= 1
                            self._busy_cond.notify_all()
                    self.registry.bump("http_requests", sub="A")
                    keep = req.keep_alive and not self.stop_event.is_set()
                    self._send(conn, resp, keep, req, head_only=req.method == "HEAD")
                    if not keep:
                        break
                if not keep:
                    break
        except (ConnectionResetError, BrokenPipeError, ConnectionAbortedError) as exc:
            self.unexpected_disconnects += 1
            log.warning("Desconexión inesperada de %s (conn %d): %s", client, cid, exc)
        except OSError as exc:
            if not self.stop_event.is_set():
                log.warning("Error de socket con %s (conn %d): %s", client, cid, exc)
        finally:
            with self._conns_lock:
                self._conns.pop(cid, None)
            try:
                conn.close()
            except OSError:
                pass
            self.client_slots.release()
            log.debug("Conexión %d cerrada tras %d solicitudes", cid, seq)

    def _send(self, conn, resp, keep, req=None, head_only=False):
        extra = {"X-Server-Mode": "A", "X-Handled-By": threading.current_thread().name}
        if req is not None:
            extra["X-Connection-Id"] = str(req.conn_id)
            extra["X-Request-Seq"] = str(req.conn_seq)
        conn.sendall(resp.to_bytes(keep_alive=keep, head_only=head_only, extra=extra))

    # ------------------------------------------------------------------ cierre
    def stop(self, grace=5.0):
        try:
            self._sock.close()                   # deja de aceptar
        except OSError:
            pass
        with self._busy_cond:                    # esperar solicitudes en curso
            done = self._busy_cond.wait_for(lambda: self._busy == 0, timeout=grace)
        if not done:
            log.warning("Cierre A: %d solicitudes no terminaron en %.0fs", self._busy, grace)
        with self._conns_lock:
            conns = list(self._conns.values())
        for c in conns:                          # despierta recv() bloqueados
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
        if self._thread:
            self._thread.join(timeout=3)

    def info(self):
        with self._conns_lock:
            active = len(self._conns)
        with self._busy_cond:
            busy = self._busy
        return {"mode": "A", "model": "blocking sockets + thread per connection",
                "port": self.port, "active_connections": active, "busy_requests": busy,
                "total_connections": self.total_connections, "max_clients": self.max_clients,
                "unexpected_disconnects": self.unexpected_disconnects}
