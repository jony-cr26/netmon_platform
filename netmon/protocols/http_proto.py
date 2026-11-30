"""HTTP/1.1 sobre sockets: analizador INCREMENTAL de solicitudes y
constructor de respuestas. Lo comparten la Modalidad A (hilos) y la
Modalidad B (select), por eso el analizador recibe bytes con feed() y
devuelve solicitudes completas cuando las hay (soporta varias solicitudes
encadenadas en el mismo buffer: pipelining / keep-alive).

Solicitud:   MÉTODO SP RUTA SP HTTP/1.1 CRLF
             Encabezado: valor CRLF ... CRLF
             [cuerpo de Content-Length bytes]
Respuesta:   HTTP/1.1 SP CÓDIGO SP RAZÓN CRLF  encabezados CRLF CRLF cuerpo
"""
import json
from datetime import datetime, timezone
from urllib.parse import urlsplit, parse_qs, unquote

REASONS = {
    200: "OK", 201: "Created", 202: "Accepted", 204: "No Content",
    400: "Bad Request", 404: "Not Found", 405: "Method Not Allowed",
    408: "Request Timeout", 411: "Length Required", 413: "Payload Too Large",
    415: "Unsupported Media Type", 422: "Unprocessable Entity",
    431: "Request Header Fields Too Large", 500: "Internal Server Error",
    501: "Not Implemented", 502: "Bad Gateway", 503: "Service Unavailable",
    504: "Gateway Timeout", 505: "HTTP Version Not Supported",
}
SUPPORTED_METHODS = ("GET", "POST", "HEAD", "DELETE", "OPTIONS")
MAX_HEADER_BYTES = 16384
SERVER_NAME = "NetMon/1.0 (Python sockets)"


class HTTPParseError(Exception):
    def __init__(self, status, message):
        super().__init__(message)
        self.status = status
        self.message = message


class Request:
    __slots__ = ("method", "target", "path", "query", "version", "headers", "body",
                 "keep_alive", "conn_id", "conn_seq", "mode", "client")

    def __init__(self):
        self.headers = {}
        self.body = b""

    def header(self, name, default=None):
        return self.headers.get(name.lower(), default)

    def json(self):
        if not self.body:
            return {}
        try:
            return json.loads(self.body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            raise HTTPParseError(400, "el cuerpo no es JSON válido")

    def qparam(self, name, default=None):
        v = self.query.get(name)
        return v[0] if v else default


class RequestParser:
    """Máquina de estados: HEADERS -> BODY -> (solicitud lista) -> HEADERS ..."""

    def __init__(self, max_body=1048576):
        self.buf = bytearray()
        self.max_body = max_body
        self._pending = None       # Request con encabezados ya leídos
        self._need = 0

    def feed(self, data):
        self.buf += data
        out = []
        while True:
            if self._pending is None:
                idx = self.buf.find(b"\r\n\r\n")
                if idx < 0:
                    if len(self.buf) > MAX_HEADER_BYTES:
                        raise HTTPParseError(431, "encabezados demasiado grandes")
                    break
                head = bytes(self.buf[:idx])
                del self.buf[:idx + 4]
                req = self._parse_head(head)
                self._pending = req
            if len(self.buf) < self._need:
                break
            req = self._pending
            req.body = bytes(self.buf[:self._need])
            del self.buf[:self._need]
            self._pending, self._need = None, 0
            out.append(req)
        return out

    def has_partial(self):
        return bool(self.buf) or self._pending is not None

    def _parse_head(self, head):
        try:
            text = head.decode("iso-8859-1")
        except UnicodeDecodeError:
            raise HTTPParseError(400, "encabezados no decodificables")
        lines = text.split("\r\n")
        parts = lines[0].split(" ")
        if len(parts) != 3:
            raise HTTPParseError(400, "línea de solicitud mal formada: %r" % lines[0][:80])
        method, target, version = parts
        if not version.startswith("HTTP/1."):
            raise HTTPParseError(505, "versión HTTP no soportada")
        req = Request()
        req.method = method.upper()
        req.target = target
        req.version = version
        for line in lines[1:]:
            if not line:
                continue
            if ":" not in line:
                raise HTTPParseError(400, "encabezado mal formado: %r" % line[:80])
            k, v = line.split(":", 1)
            req.headers[k.strip().lower()] = v.strip()
        split = urlsplit(target)
        req.path = unquote(split.path) or "/"
        req.query = parse_qs(split.query, keep_blank_values=True)
        if "transfer-encoding" in req.headers:
            raise HTTPParseError(501, "Transfer-Encoding no soportado; use Content-Length")
        cl = req.headers.get("content-length")
        if cl is not None:
            if not cl.isdigit():
                raise HTTPParseError(400, "Content-Length inválido")
            self._need = int(cl)
            if self._need > self.max_body:
                raise HTTPParseError(413, "cuerpo demasiado grande")
        elif req.method == "POST":
            self._need = 0
        conn = req.headers.get("connection", "").lower()
        if version == "HTTP/1.0":
            req.keep_alive = conn == "keep-alive"
        else:
            req.keep_alive = conn != "close"
        return req


class Response:
    def __init__(self, status=200, body=b"", content_type="application/json; charset=utf-8",
                 headers=None):
        self.status = status
        self.body = body if isinstance(body, bytes) else str(body).encode("utf-8")
        self.content_type = content_type
        self.headers = headers or {}

    @classmethod
    def json(cls, obj, status=200, headers=None):
        body = json.dumps(obj, ensure_ascii=False, indent=2, default=str).encode("utf-8")
        return cls(status, body, "application/json; charset=utf-8", headers)

    @classmethod
    def error(cls, status, message, headers=None):
        return cls.json({"error": REASONS.get(status, "Error"), "status": status,
                         "message": message}, status, headers)

    def to_bytes(self, keep_alive=True, head_only=False, extra=None):
        hdrs = {
            "Date": datetime.now(timezone.utc).strftime("%a, %d %b %Y %H:%M:%S GMT"),
            "Server": SERVER_NAME,
            "Content-Type": self.content_type,
            "Content-Length": str(len(self.body)),
            "Connection": "keep-alive" if keep_alive else "close",
            "Cache-Control": "no-store",
            "Access-Control-Allow-Origin": "*",
        }
        if keep_alive:
            hdrs["Keep-Alive"] = "timeout=30, max=1000"
        hdrs.update(self.headers)
        if extra:
            hdrs.update(extra)
        head = "HTTP/1.1 %d %s\r\n" % (self.status, REASONS.get(self.status, "Unknown"))
        head += "".join("%s: %s\r\n" % (k, v) for k, v in hdrs.items()) + "\r\n"
        return head.encode("iso-8859-1") + (b"" if head_only else self.body)
