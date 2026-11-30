"""Resolvedor DNS (cliente stub) sobre UDP/53 con respaldo TCP.

Proceso de resolución implementado:
  1. Consultar la caché local (respeta el TTL). La caché es compartida por
     todos los hilos => protegida con Lock.
  2. Construir la consulta (ID aleatorio, RD=1) y enviarla por UDP al primer
     servidor configurado. Esperar la respuesta con el MISMO ID.
  3. Si la respuesta trae TC=1 (truncada), repetir la consulta por TCP
     (mensaje precedido de 2 bytes de longitud).
  4. Si hay timeout, reintentar y pasar al siguiente servidor.
  5. Interpretar RCODE: NOERROR con respuestas, NOERROR sin datos (NODATA),
     NXDOMAIN (no existe), SERVFAIL/REFUSED (error del servidor).
  6. Seguir registros CNAME presentes en la sección de respuestas.
"""
import ipaddress
import random
import socket
import struct
import threading
import time

from . import dns_wire as w


class DNSResolver:
    def __init__(self, servers, timeout=2.0, retries=1, cache_enabled=True):
        self.servers = [(s["host"], int(s.get("port", 53))) for s in servers]
        self.timeout = timeout
        self.retries = retries
        self.cache_enabled = cache_enabled
        self._cache = {}
        self._cache_lock = threading.Lock()

    # ----------------------------------------------------------------- caché
    def _cache_get(self, key):
        if not self.cache_enabled:
            return None
        with self._cache_lock:
            item = self._cache.get(key)
            if item and item[0] > time.time():
                return item[1]
            self._cache.pop(key, None)
            return None

    def _cache_put(self, key, ttl, value):
        if self.cache_enabled and ttl > 0:
            with self._cache_lock:
                self._cache[key] = (time.time() + ttl, value)

    def flush_cache(self):
        with self._cache_lock:
            self._cache.clear()

    # ------------------------------------------------------------ transporte
    def _udp(self, server, packet, qid):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(self.timeout)
        try:
            s.sendto(packet, server)
            deadline = time.monotonic() + self.timeout
            while True:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise socket.timeout()
                s.settimeout(rem)
                data, addr = s.recvfrom(4096)
                if len(data) >= 2 and struct.unpack("!H", data[:2])[0] == qid:
                    return data
        finally:
            s.close()

    def _tcp(self, server, packet):
        with socket.create_connection(server, timeout=self.timeout) as s:
            s.sendall(struct.pack("!H", len(packet)) + packet)
            hdr = self._recv_exact(s, 2)
            return self._recv_exact(s, struct.unpack("!H", hdr)[0])

    @staticmethod
    def _recv_exact(s, n):
        buf = b""
        while len(buf) < n:
            chunk = s.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("conexión DNS/TCP cerrada")
            buf += chunk
        return buf

    # ---------------------------------------------------------------- consulta
    def query(self, name, rtype="A", use_cache=True):
        """Devuelve un dict con el resultado (nunca lanza por errores de red):
        status: OK | NODATA | NXDOMAIN | SERVFAIL | REFUSED | TIMEOUT | ERROR"""
        rtype = rtype.upper()
        if rtype not in w.TYPE_BY_NAME:
            return {"name": name, "type": rtype, "status": "ERROR",
                    "error": "tipo de registro no soportado", "answers": []}
        name = name.strip().rstrip(".").lower()
        try:
            w.encode_name(name)
        except w.DNSFormatError as exc:
            return {"name": name, "type": rtype, "status": "ERROR", "error": str(exc),
                    "answers": []}
        key = (name, rtype)
        if use_cache:
            cached = self._cache_get(key)
            if cached:
                res = dict(cached, cached=True)
                return res

        qtype = w.TYPE_BY_NAME[rtype]
        errors = []
        t0 = time.monotonic()
        for server in self.servers:
            for attempt in range(self.retries + 1):
                qid = random.randint(0, 0xFFFF)
                pkt = w.build_query(qid, name, qtype)
                try:
                    raw = self._udp(server, pkt, qid)
                    msg = w.parse_message(raw)
                    transport = "UDP"
                    if msg["tc"]:
                        raw = self._tcp(server, pkt)
                        msg = w.parse_message(raw)
                        transport = "TCP"
                except socket.timeout:
                    errors.append("%s:%d timeout" % server)
                    continue
                except (OSError, ConnectionError) as exc:
                    errors.append("%s:%d %s" % (server[0], server[1], exc))
                    break                                # servidor inalcanzable
                except w.DNSFormatError as exc:
                    errors.append("%s:%d respuesta mal formada: %s" % (server[0], server[1], exc))
                    break
                res = self._interpret(name, rtype, qtype, msg, server, transport)
                res["elapsed_ms"] = round((time.monotonic() - t0) * 1000, 2)
                if res["status"] in ("SERVFAIL", "REFUSED"):
                    errors.append("%s:%d %s" % (server[0], server[1], res["status"]))
                    last = res
                    break                                # probar siguiente servidor
                ttl = min([a["ttl"] for a in res["answers"]] or [60 if res["status"] == "NXDOMAIN" else 0])
                self._cache_put(key, ttl, res)
                return res
        if errors and all("SERVFAIL" in e or "REFUSED" in e for e in errors):
            last["errors"] = errors
            return last
        return {"name": name, "type": rtype, "status": "TIMEOUT" if any("timeout" in e for e in errors) else "ERROR",
                "error": "; ".join(errors) or "sin servidores", "answers": [],
                "elapsed_ms": round((time.monotonic() - t0) * 1000, 2)}

    def _interpret(self, name, rtype, qtype, msg, server, transport):
        rcode = w.RCODE_NAMES.get(msg["rcode"], str(msg["rcode"]))
        answers = [a for a in msg["answers"]]
        cnames = [a for a in answers if a["type"] == w.TYPE_CNAME]
        wanted = [a for a in answers if a["type"] == qtype]
        if msg["rcode"] == w.RCODE_NOERROR:
            status = "OK" if wanted else "NODATA"
        else:
            status = rcode
        values = [a["value"] for a in wanted]
        if qtype == w.TYPE_MX:
            values.sort(key=lambda v: v["preference"])
        return {
            "name": name, "type": rtype, "status": status, "rcode": rcode,
            "server": "%s:%d" % server, "transport": transport,
            "authoritative": msg["aa"], "recursion_available": msg["ra"],
            "id": msg["id"], "values": values,
            "cname_chain": [c["value"] for c in cnames],
            "answers": answers, "authority": msg["authority"], "cached": False,
        }

    # ----------------------------------------------------------- utilidades
    def resolve_ipv4(self, name):
        """Para el monitor: nombre de dispositivo -> IPv4 (o None)."""
        try:
            return str(ipaddress.IPv4Address(name))  # ya es una IP literal
        except ValueError:
            pass
        res = self.query(name, "A")
        if res["status"] == "OK" and res["values"]:
            return res["values"][0]
        return None

    def reverse_name(self, ip):
        """Construye el nombre in-addr.arpa para consultas PTR."""
        return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
