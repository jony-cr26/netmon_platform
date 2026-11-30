"""Registro central: dispositivos, estado, incidentes, reportes y estadísticas.

Es la ÚNICA estructura compartida entre los hilos del servidor HTTP
(Modalidad A y B), el monitor SNMP y los despachadores de incidentes.
Todas las secciones críticas están aquí y se protegen así:

  * _devices / _status ............ ReadWriteLock  (self._rw)
  * _incidents / _next_incident_id  Lock           (self._inc_lock)
  * _reports ...................... Lock           (self._rep_lock)
  * _stats ........................ Lock           (self._stats_lock)

Regla para evitar interbloqueo (deadlock): nunca se toma _inc_lock mientras
se tiene _rw; las transiciones de estado se calculan dentro de _rw y el
incidente se registra DESPUÉS de soltarlo.
"""
import copy
import json
import os
import threading
import time
from datetime import datetime

from .sync import ReadWriteLock
from . import logger

log = logger.get("registry")

STATUS_UNKNOWN = "UNKNOWN"
STATUS_UP = "UP"
STATUS_DOWN = "DOWN"
STATUS_DEGRADED = "DEGRADED"

INC_DOWN = "DEVICE_DOWN"
INC_RECOVERED = "DEVICE_RECOVERED"
INC_ABNORMAL = "ABNORMAL_CONDITION"
INC_NORMALIZED = "CONDITION_NORMALIZED"
INC_REPORT = "INCIDENT_REPORT_GENERATED"
INC_MANUAL = "MANUAL"

SEVERITY = {INC_DOWN: "CRITICAL", INC_RECOVERED: "INFO", INC_ABNORMAL: "WARNING",
            INC_NORMALIZED: "INFO", INC_REPORT: "INFO", INC_MANUAL: "WARNING"}


def iso_now():
    return datetime.now().astimezone().isoformat(timespec="seconds")


class CentralRegistry:
    def __init__(self, data_dir):
        self.data_dir = data_dir
        os.makedirs(data_dir, exist_ok=True)
        self._path = os.path.join(data_dir, "registry.json")

        self._rw = ReadWriteLock()
        self._devices = {}     # name -> dict de configuración
        self._status = {}      # name -> dict de estado actual

        self._inc_lock = threading.Lock()
        self._incidents = []
        self._next_incident_id = 1

        self._rep_lock = threading.Lock()
        self._reports = {}     # filename -> metadatos

        self._stats_lock = threading.Lock()
        self._stats = {
            "started_at": iso_now(),
            "polls_total": 0, "polls_ok": 0, "polls_failed": 0,
            "snmp_requests": 0, "snmp_timeouts": 0,
            "http_requests": {"A": 0, "B": 0},
            "http_connections": {"A": 0, "B": 0},
            "http_errors": 0,
            "monitor_runs": 0,
        }

    # ------------------------------------------------------------ dispositivos
    def register_device(self, dev):
        name = dev["name"].strip().lower().rstrip(".")
        entry = {
            "name": name,
            "ip": dev.get("ip"),
            "type": dev.get("type", "generic"),
            "snmp_port": int(dev.get("snmp_port", 161)),
            "community": dev.get("community", "public"),
            "location": dev.get("location", ""),
            "registered_at": iso_now(),
        }
        with self._rw.write():                         # SECCIÓN CRÍTICA (escritor)
            created = name not in self._devices
            self._devices[name] = entry
            if created:
                self._status[name] = {
                    "status": STATUS_UNKNOWN, "ip": entry["ip"], "last_poll": None,
                    "last_ok": None, "consecutive_failures": 0, "response_ms": None,
                    "sys": {}, "interfaces": [], "abnormal": [], "polls": 0,
                    "last_error": None,
                }
        return entry, created

    def remove_device(self, name):
        name = name.lower()
        with self._rw.write():
            existed = self._devices.pop(name, None) is not None
            self._status.pop(name, None)
        return existed

    def list_devices(self):
        with self._rw.read():                          # SECCIÓN CRÍTICA (lector)
            return [copy.deepcopy(d) for d in self._devices.values()]

    def get_device(self, name):
        with self._rw.read():
            d = self._devices.get(name.lower())
            if d is None:
                return None
            return {"device": copy.deepcopy(d), "state": copy.deepcopy(self._status[d["name"]])}

    def device_names(self):
        with self._rw.read():
            return list(self._devices.keys())

    def statuses(self):
        with self._rw.read():
            out = []
            for name, st in self._status.items():
                s = copy.deepcopy(st)
                s["name"] = name
                s["type"] = self._devices[name]["type"]
                out.append(s)
            return out

    def apply_poll_result(self, name, result, fail_threshold=1):
        """Aplica el resultado de un sondeo SNMP y devuelve la lista de
        transiciones (tipo_incidente, descripción, detalles).

        Check-then-act ATÓMICO: leer el estado anterior y escribir el nuevo
        ocurre dentro del mismo candado de escritura. Sin él, dos sondeos
        concurrentes del mismo equipo podrían ver ambos 'UP' y generar dos
        incidentes DEVICE_DOWN (y dos correos) para una sola caída.
        """
        transitions = []
        with self._rw.write():                         # SECCIÓN CRÍTICA (escritor)
            st = self._status.get(name)
            if st is None:                              # eliminado mientras se sondeaba
                return transitions, None
            prev = st["status"]
            st["last_poll"] = iso_now()
            st["polls"] += 1
            if result.get("ip"):
                st["ip"] = result["ip"]
            if result["ok"]:
                st["consecutive_failures"] = 0
                st["last_ok"] = st["last_poll"]
                st["response_ms"] = result.get("response_ms")
                st["sys"] = result.get("sys", {})
                st["interfaces"] = result.get("interfaces", [])
                st["last_error"] = None
                new_abn = result.get("abnormal", [])
                old_keys = {a["key"] for a in st["abnormal"]}
                new_keys = {a["key"] for a in new_abn}
                st["abnormal"] = new_abn
                st["status"] = STATUS_DEGRADED if new_abn else STATUS_UP
                if prev == STATUS_DOWN:
                    transitions.append((INC_RECOVERED,
                                        "El dispositivo volvió a responder a SNMP",
                                        {"previous": prev}))
                added = [a for a in new_abn if a["key"] not in old_keys]
                if added:
                    transitions.append((INC_ABNORMAL,
                                        "; ".join(a["description"] for a in added),
                                        {"conditions": added}))
                if old_keys and not new_keys:
                    transitions.append((INC_NORMALIZED,
                                        "Las condiciones anormales desaparecieron",
                                        {"cleared": sorted(old_keys)}))
            else:
                st["consecutive_failures"] += 1
                st["last_error"] = result.get("error")
                st["response_ms"] = None
                if st["consecutive_failures"] >= fail_threshold and prev != STATUS_DOWN:
                    st["status"] = STATUS_DOWN
                    st["abnormal"] = []
                    transitions.append((INC_DOWN,
                                        "El dispositivo no respondió a la consulta SNMP: %s"
                                        % result.get("error"),
                                        {"previous": prev,
                                         "consecutive_failures": st["consecutive_failures"]}))
            snapshot = copy.deepcopy(st)
        # Fuera del candado: estadísticas (otro candado, independiente)
        self.bump("polls_total")
        self.bump("polls_ok" if result["ok"] else "polls_failed")
        return transitions, snapshot

    # --------------------------------------------------------------- incidentes
    def add_incident(self, inc_type, device_name, ip, description, details=None):
        """Registra un incidente. El ID se genera y el incidente se agrega en
        la MISMA sección crítica: sin el Lock dos hilos podrían leer el mismo
        _next_incident_id (lectura-modificación-escritura no atómica) y
        producir IDs duplicados o perder un append."""
        with self._inc_lock:                           # SECCIÓN CRÍTICA
            inc_id = self._next_incident_id
            self._next_incident_id += 1
            inc = {
                "id": inc_id,
                "code": "INC-%06d" % inc_id,
                "timestamp": iso_now(),
                "epoch": time.time(),
                "type": inc_type,
                "severity": SEVERITY.get(inc_type, "INFO"),
                "device": device_name,
                "ip": ip,
                "description": description,
                "details": details or {},
                "report_file": None,
                "ftp_status": "pending",
                "smtp_status": "pending",
                "smtp_transcript": [],
            }
            self._incidents.append(inc)
            return copy.deepcopy(inc)

    def update_incident(self, inc_id, **fields):
        with self._inc_lock:
            for inc in self._incidents:
                if inc["id"] == inc_id:
                    inc.update(fields)
                    return True
        return False

    def incidents(self, inc_type=None, device=None, since_id=0, limit=None):
        with self._inc_lock:
            res = [copy.deepcopy(i) for i in self._incidents
                   if i["id"] > since_id
                   and (inc_type is None or i["type"] == inc_type)
                   and (device is None or i["device"] == device)]
        if limit:
            res = res[-limit:]
        return res

    def incident_count(self):
        with self._inc_lock:
            return len(self._incidents), self._next_incident_id - 1

    # ----------------------------------------------------------------- reportes
    def add_report(self, filename, meta):
        with self._rep_lock:
            self._reports[filename] = dict(meta, filename=filename)

    def update_report(self, filename, **fields):
        with self._rep_lock:
            if filename in self._reports:
                self._reports[filename].update(fields)

    def reports(self):
        with self._rep_lock:
            return [copy.deepcopy(r) for r in sorted(self._reports.values(),
                                                     key=lambda r: r.get("created", ""))]

    def report_meta(self, filename):
        with self._rep_lock:
            r = self._reports.get(filename)
            return copy.deepcopy(r) if r else None

    # ------------------------------------------------------------ estadísticas
    def bump(self, key, n=1, sub=None):
        """x += 1 NO es atómico en Python con varios hilos (LOAD, ADD, STORE):
        el Lock evita perder incrementos."""
        with self._stats_lock:
            if sub is None:
                self._stats[key] += n
            else:
                self._stats[key][sub] += n

    def stats(self):
        with self._stats_lock:
            s = copy.deepcopy(self._stats)
        sts = self.statuses()
        s["devices_total"] = len(sts)
        for k in (STATUS_UP, STATUS_DOWN, STATUS_DEGRADED, STATUS_UNKNOWN):
            s["devices_" + k.lower()] = sum(1 for x in sts if x["status"] == k)
        times = [x["response_ms"] for x in sts if x.get("response_ms") is not None]
        s["avg_response_ms"] = round(sum(times) / len(times), 2) if times else None
        n, last = self.incident_count()
        s["incidents_total"] = n
        s["last_incident_id"] = last
        by_type = {}
        for i in self.incidents():
            by_type[i["type"]] = by_type.get(i["type"], 0) + 1
        s["incidents_by_type"] = by_type
        s["reports_total"] = len(self.reports())
        return s

    # -------------------------------------------------------------- persistencia
    def save(self):
        data = {"devices": self.list_devices(), "statuses": self.statuses(),
                "incidents": self.incidents(), "reports": self.reports(),
                "saved_at": iso_now()}
        tmp = self._path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=1)
        os.replace(tmp, self._path)        # reemplazo atómico del archivo

    def load_history(self):
        """Recupera historial de incidentes y reportes de una ejecución previa."""
        if not os.path.exists(self._path):
            return
        try:
            with open(self._path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, ValueError) as exc:
            log.warning("No se pudo leer %s: %s", self._path, exc)
            return
        with self._inc_lock:
            self._incidents = data.get("incidents", [])
            self._next_incident_id = max([i["id"] for i in self._incidents] + [0]) + 1
        with self._rep_lock:
            for r in data.get("reports", []):
                self._reports[r["filename"]] = r
        log.info("Historial recuperado: %d incidentes, %d reportes",
                 len(self._incidents), len(self._reports))
