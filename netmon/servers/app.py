"""Lógica de aplicación HTTP (rutas y manejadores) compartida por las dos
modalidades de servidor. Los servidores solo se encargan de los sockets;
aquí se decide QUÉ responder.

Recursos:
  GET    /                         Panel web (HTML)
  GET    /api                      Índice de recursos
  GET    /api/devices              Dispositivos registrados
  POST   /api/devices              Registrar dispositivo {name, ip?, snmp_port, community, type}
  GET    /api/devices/<nombre>     Detalle + estado de un dispositivo
  DELETE /api/devices/<nombre>     Dar de baja un dispositivo
  GET    /api/status               Estado actual de todos los dispositivos
  GET    /api/incidents            Historial (?type=&device=&since=&limit=)
  POST   /api/incidents            Registrar incidente manual {device, description, notify}
  GET    /api/stats                Estadísticas de monitoreo y del servidor
  POST   /api/monitor              Solicitar monitoreo {devices:[...]} (vacío = todos)
  GET    /api/reports              Reportes disponibles (listado FTP real)
  GET    /api/reports/<archivo>    Descargar reporte (RETR por FTP)
  POST   /api/reports/generate     Generar reporte consolidado (FTP + SMTP)
  GET    /api/dns?name=&type=      Consulta DNS (A, AAAA, MX, ...)
  GET    /api/dns/devices          Resolver los nombres de todos los dispositivos
  GET    /api/ping                 Prueba rápida (latencia)
  GET    /api/server               Información de la modalidad/conexiones
  GET    /api/test/sleep?ms=       Procesamiento lento artificial (pruebas A vs B)
"""
import os
import re
import threading
import time
import traceback

from .. import logger
from ..protocols.ftp_client import FTPError
from ..protocols.http_proto import Response, HTTPParseError
from ..registry import INC_MANUAL

log = logger.get("http.app")
WEB_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "web")
SAFE_FILE = re.compile(r"^[A-Za-z0-9._-]{1,200}$")

SLOW_ROUTES = {("POST", "/api/monitor"), ("POST", "/api/reports/generate"),
               ("GET", "/api/reports"), ("GET", "/api/dns"), ("GET", "/api/dns/devices"),
               ("GET", "/api/test/sleep")}


class App:
    def __init__(self, manager):
        self.m = manager
        self.routes = [
            (re.compile(r"^/$"), {"GET": self.index}),
            (re.compile(r"^/api/?$"), {"GET": self.api_index}),
            (re.compile(r"^/api/devices$"), {"GET": self.devices, "POST": self.add_device}),
            (re.compile(r"^/api/devices/(?P<name>[^/]+)$"),
             {"GET": self.device_detail, "DELETE": self.delete_device}),
            (re.compile(r"^/api/status$"), {"GET": self.status}),
            (re.compile(r"^/api/incidents$"), {"GET": self.incidents, "POST": self.add_incident}),
            (re.compile(r"^/api/stats$"), {"GET": self.stats}),
            (re.compile(r"^/api/monitor$"), {"POST": self.monitor}),
            (re.compile(r"^/api/reports$"), {"GET": self.reports}),
            (re.compile(r"^/api/reports/generate$"), {"POST": self.generate_report}),
            (re.compile(r"^/api/reports/(?P<fname>[^/]+)$"), {"GET": self.report_file}),
            (re.compile(r"^/api/dns$"), {"GET": self.dns}),
            (re.compile(r"^/api/dns/devices$"), {"GET": self.dns_devices}),
            (re.compile(r"^/api/ping$"), {"GET": self.ping}),
            (re.compile(r"^/api/server$"), {"GET": self.server_info}),
            (re.compile(r"^/api/test/sleep$"), {"GET": self.test_sleep}),
        ]

    # -------------------------------------------------------------- despacho
    def is_slow(self, req):
        """Modalidad B: las rutas lentas (E/S de red hacia SNMP/FTP/DNS/SMTP) se
        ejecutan en el pool de trabajadores para no bloquear el ciclo select()."""
        if req.method in ("GET", "HEAD") and req.path.startswith("/api/reports/") \
                and req.path != "/api/reports/generate":
            return True
        return (req.method if req.method != "HEAD" else "GET", req.path) in SLOW_ROUTES

    def dispatch(self, req):
        try:
            resp = self._route(req)
        except HTTPParseError as exc:
            resp = Response.error(exc.status, exc.message)
        except Exception as exc:
            log.error("Error 500 en %s %s: %s\n%s", req.method, req.path, exc,
                      traceback.format_exc())
            resp = Response.error(500, "error interno: %s" % exc)
        if resp.status >= 400:
            self.m.registry.bump("http_errors")
        return resp

    def _route(self, req):
        method = "GET" if req.method == "HEAD" else req.method
        for pattern, handlers in self.routes:
            m = pattern.match(req.path)
            if not m:
                continue
            allowed = sorted(set(handlers) | ({"HEAD"} if "GET" in handlers else set()) | {"OPTIONS"})
            if req.method == "OPTIONS":
                return Response(204, b"", "text/plain", {"Allow": ", ".join(allowed)})
            if method not in handlers:
                return Response.error(405, "método %s no permitido en %s" % (req.method, req.path),
                                      {"Allow": ", ".join(allowed)})
            if method == "POST":
                ctype = req.header("content-type", "")
                if req.body and "json" not in ctype:
                    return Response.error(415, "use Content-Type: application/json")
            return handlers[method](req, **m.groupdict())
        return Response.error(404, "recurso no encontrado: %s" % req.path)

    # -------------------------------------------------------------- recursos
    def index(self, req):
        path = os.path.join(WEB_DIR, "index.html")
        with open(path, "rb") as fh:
            return Response(200, fh.read(), "text/html; charset=utf-8")

    def api_index(self, req):
        return Response.json({"service": "NetMon Platform", "resources": [
            "GET /api/devices", "POST /api/devices", "GET /api/devices/<name>",
            "DELETE /api/devices/<name>", "GET /api/status", "GET /api/incidents",
            "POST /api/incidents", "GET /api/stats", "POST /api/monitor", "GET /api/reports",
            "GET /api/reports/<file>", "POST /api/reports/generate",
            "GET /api/dns?name=&type=", "GET /api/dns/devices", "GET /api/ping",
            "GET /api/server"]})

    def devices(self, req):
        devs = self.m.registry.list_devices()
        return Response.json({"count": len(devs), "devices": devs})

    def add_device(self, req):
        data = req.json()
        if not isinstance(data, dict) or not data.get("name"):
            return Response.error(422, "se requiere el campo 'name' (nombre de dominio)")
        try:
            if "snmp_port" in data:
                int(data["snmp_port"])
        except (TypeError, ValueError):
            return Response.error(422, "snmp_port debe ser entero")
        entry, created = self.m.registry.register_device(data)
        return Response.json({"created": created, "device": entry}, 201 if created else 200,
                             {"Location": "/api/devices/" + entry["name"]})

    def device_detail(self, req, name):
        info = self.m.registry.get_device(name)
        if not info:
            return Response.error(404, "dispositivo no registrado: %s" % name)
        return Response.json(info)

    def delete_device(self, req, name):
        if not self.m.registry.remove_device(name):
            return Response.error(404, "dispositivo no registrado: %s" % name)
        return Response(204, b"", "text/plain")

    def status(self, req):
        sts = self.m.registry.statuses()
        compact = req.qparam("full") != "1"
        if compact:
            for s in sts:
                s["interfaces"] = [{k: i.get(k) for k in ("ifIndex", "ifDescr", "ifOperStatus",
                                                          "ifInOctets", "ifOutOctets", "in_bps", "out_bps")}
                                   for i in s["interfaces"]]
        return Response.json({"count": len(sts), "devices": sts})

    def incidents(self, req):
        try:
            since = int(req.qparam("since", "0"))
            limit = int(req.qparam("limit", "0")) or None
        except ValueError:
            return Response.error(400, "since/limit deben ser enteros")
        incs = self.m.registry.incidents(inc_type=req.qparam("type"), device=req.qparam("device"),
                                         since_id=since, limit=limit)
        if req.qparam("transcript") != "1":
            for i in incs:
                i["smtp_transcript"] = "%d líneas (use ?transcript=1)" % len(i["smtp_transcript"])
        return Response.json({"count": len(incs), "incidents": incs})

    def add_incident(self, req):
        data = req.json()
        if not data.get("description"):
            return Response.error(422, "se requiere 'description'")
        dev = (data.get("device") or "").lower() or None
        ip = None
        if dev:
            info = self.m.registry.get_device(dev)
            ip = info["state"]["ip"] if info else None
        inc = self.m.registry.add_incident(INC_MANUAL, dev, ip, data["description"],
                                           {"source": "http", "client": req.client})
        if data.get("notify", True):
            self.m.bus.publish(inc)
        else:
            self.m.registry.update_incident(inc["id"], smtp_status="skipped", ftp_status="skipped")
        return Response.json(inc, 201, {"Location": "/api/incidents?since=%d" % (inc["id"] - 1)})

    def stats(self, req):
        s = self.m.registry.stats()
        s["sync"] = {"snmp_poll_slots": self.m.monitor.poll_slots.snapshot(),
                     "monitor_request_slots": self.m.monitor.request_slots.snapshot(),
                     "ftp_transfer_slots": self.m.ftp_slots.snapshot(),
                     "incident_bus_pending": self.m.bus.pending()}
        s["smtp"] = {"sent": self.m.notifier.sent, "failed": self.m.notifier.failed}
        s["servers"] = self.m.server_info()
        return Response.json(s)

    def monitor(self, req):
        data = req.json() if req.body else {}
        names = [n.lower() for n in (data.get("devices") or [])] or self.m.registry.device_names()
        known = set(self.m.registry.device_names())
        missing = [n for n in names if n not in known]
        if missing:
            return Response.error(404, "dispositivos no registrados: %s" % ", ".join(missing))
        # SEMÁFORO: máximo de operaciones de monitoreo solicitadas en paralelo
        if not self.m.monitor.request_slots.acquire(timeout=float(data.get("wait_s", 20))):
            return Response.error(503, "demasiadas operaciones de monitoreo en curso",
                                  {"Retry-After": "5"})
        try:
            with self.m.monitor.request_slots.gauge.track():
                res = self.m.monitor.poll_many(names, origin="http:%s" % (req.client,))
        finally:
            self.m.monitor.request_slots.release()
        return Response.json(res)

    def reports(self, req):
        local = self.m.registry.reports()
        try:
            listing, names, transcript = self.m.ftp.listing()
            return Response.json({"ftp_available": True, "count": len(names), "files": names,
                                  "listing": listing, "index": local,
                                  "ftp_transcript": transcript if req.qparam("transcript") == "1" else None})
        except (OSError, FTPError, ConnectionError, TimeoutError) as exc:
            return Response.json({"ftp_available": False, "ftp_error": str(exc),
                                  "count": len(local), "index": local})

    def report_file(self, req, fname):
        if not SAFE_FILE.match(fname) or fname.startswith("."):
            return Response.error(400, "nombre de archivo inválido")
        try:
            data, transcript = self.m.ftp.download(fname)
        except FTPError as exc:
            if exc.code == 550:
                return Response.error(404, "el reporte no existe en el servidor FTP")
            return Response.error(502, "error FTP: %s" % exc)
        except TimeoutError as exc:
            return Response.error(503, str(exc), {"Retry-After": "3"})
        except (OSError, ConnectionError) as exc:
            return Response.error(502, "servidor FTP no disponible: %s" % exc)
        import hashlib
        return Response(200, data, "text/plain; charset=utf-8",
                        {"Content-Disposition": 'inline; filename="%s"' % fname,
                         "X-Content-SHA256": hashlib.sha256(data).hexdigest()})

    def generate_report(self, req):
        res = self.m.dispatcher.generate_summary()
        return Response.json(res, 201)

    def dns(self, req):
        name = req.qparam("name")
        rtype = (req.qparam("type") or "A").upper()
        if not name:
            return Response.error(400, "falta el parámetro 'name'")
        res = self.m.dns.query(name, rtype, use_cache=req.qparam("nocache") != "1")
        code = {"OK": 200, "NODATA": 200, "NXDOMAIN": 404, "SERVFAIL": 502,
                "REFUSED": 502, "TIMEOUT": 504}.get(res["status"], 400)
        return Response.json(res, code)

    def dns_devices(self, req):
        out = []
        for name in self.m.registry.device_names():
            r = self.m.dns.query(name, "A")
            out.append({"device": name, "status": r["status"], "ipv4": r.get("values", [])})
        return Response.json({"count": len(out), "results": out})

    def ping(self, req):
        return Response.json({"pong": True, "mode": req.mode, "thread": threading.current_thread().name,
                              "conn_id": req.conn_id, "seq": req.conn_seq, "time": time.time()})

    def server_info(self, req):
        return Response.json(self.m.server_info())

    def test_sleep(self, req):
        try:
            ms = min(int(req.qparam("ms", "500")), 10000)
        except ValueError:
            return Response.error(400, "ms debe ser entero")
        time.sleep(ms / 1000.0)
        return Response.json({"slept_ms": ms, "thread": threading.current_thread().name})
