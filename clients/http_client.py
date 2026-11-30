"""Cliente HTTP/1.1 mínimo sobre sockets con conexión PERSISTENTE (keep-alive).
Lo usan la consola de administración y las pruebas: muchas solicitudes por
la misma conexión TCP (escenario 2)."""
import json
import socket
import time


class HTTPResponse:
    def __init__(self, status, reason, headers, body, elapsed_ms):
        self.status, self.reason, self.headers, self.body = status, reason, headers, body
        self.elapsed_ms = elapsed_ms

    def json(self):
        return json.loads(self.body.decode("utf-8")) if self.body else None

    def text(self):
        return self.body.decode("utf-8", "replace")


class HTTPConnection:
    def __init__(self, host, port, timeout=30):
        self.host, self.port, self.timeout = host, port, timeout
        self.sock = None
        self._buf = b""
        self.requests_sent = 0
        self.reconnects = 0

    def connect(self):
        self.sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self._buf = b""
        return self

    @property
    def local_port(self):
        return self.sock.getsockname()[1] if self.sock else None

    def close(self):
        if self.sock:
            try:
                self.sock.close()
            except OSError:
                pass
        self.sock = None

    def _recv_more(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("el servidor cerró la conexión")
        self._buf += chunk

    def request(self, method, path, body=None, headers=None, keep_alive=True):
        if self.sock is None:
            self.connect()
            self.reconnects += 1
        payload = b""
        hdrs = {"Host": "%s:%d" % (self.host, self.port), "User-Agent": "netmon-client/1.0",
                "Accept": "application/json", "Connection": "keep-alive" if keep_alive else "close"}
        if body is not None:
            payload = json.dumps(body).encode("utf-8") if not isinstance(body, bytes) else body
            hdrs["Content-Type"] = "application/json"
        if body is not None or method in ("POST", "PUT"):
            hdrs["Content-Length"] = str(len(payload))
        hdrs.update(headers or {})
        raw = ("%s %s HTTP/1.1\r\n" % (method, path) +
               "".join("%s: %s\r\n" % kv for kv in hdrs.items()) + "\r\n").encode("iso-8859-1") + payload
        t0 = time.perf_counter()
        self.sock.sendall(raw)
        self.requests_sent += 1
        while b"\r\n\r\n" not in self._buf:
            self._recv_more()
        head, self._buf = self._buf.split(b"\r\n\r\n", 1)
        lines = head.decode("iso-8859-1").split("\r\n")
        _, code, reason = lines[0].split(" ", 2)
        rh = {}
        for l in lines[1:]:
            k, v = l.split(":", 1)
            rh[k.strip().lower()] = v.strip()
        n = int(rh.get("content-length", "0"))
        if method == "HEAD":
            n = 0
        while len(self._buf) < n:
            self._recv_more()
        body, self._buf = self._buf[:n], self._buf[n:]
        resp = HTTPResponse(int(code), reason, rh, body, (time.perf_counter() - t0) * 1000)
        if rh.get("connection", "").lower() == "close" or not keep_alive:
            self.close()
        return resp

    def get(self, path, **kw):
        return self.request("GET", path, **kw)

    def post(self, path, body=None, **kw):
        return self.request("POST", path, body if body is not None else {}, **kw)

    def __enter__(self):
        return self.connect()

    def __exit__(self, *exc):
        self.close()
