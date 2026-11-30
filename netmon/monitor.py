"""Servicio de monitoreo SNMP.

- Sondeo periódico de todos los dispositivos (hilo 'monitor-loop').
- Sondeo bajo demanda (solicitado por HTTP: POST /api/monitor).
- Cada sondeo corre en un hilo del pool 'snmp-poll'; el número de consultas
  SNMP SIMULTÁNEAS se limita con un BoundedSemaphore (LimitedSlots).
- Detecta: dispositivo que no responde, recuperación y condiciones anormales
  (interfaz caída, tráfico alto, errores, respuesta lenta).
- Cada transición genera un incidente en el registro central y se publica en
  el IncidentBus para que los despachadores hagan SMTP + reporte + FTP.
"""
import threading
import time
from concurrent.futures import ThreadPoolExecutor

from . import logger
from .protocols.snmp_client import SNMPError, SNMPTimeout
from .sync import LimitedSlots

log = logger.get("monitor")
COUNTER32_MOD = 2 ** 32


class MonitorService:
    def __init__(self, registry, snmp, dns, bus, cfg, stop_event):
        self.registry = registry
        self.snmp = snmp
        self.dns = dns
        self.bus = bus
        self.cfg = cfg
        self.stop_event = stop_event
        self.poll_slots = LimitedSlots(int(cfg["max_concurrent_polls"]), "snmp_polls")
        self.request_slots = LimitedSlots(int(cfg["max_concurrent_monitor_requests"]),
                                          "monitor_requests")
        self.thresholds = cfg.get("thresholds", {})
        self.fail_threshold = int(cfg.get("fail_threshold", 1))
        self._executor = ThreadPoolExecutor(max_workers=16, thread_name_prefix="snmp-poll")
        # Contadores previos por dispositivo para calcular tasas (bps). Se
        # leen y escriben desde varios hilos de sondeo -> Lock.
        self._prev = {}
        self._prev_lock = threading.Lock()
        self._thread = None

    # -------------------------------------------------------------- ciclo
    def start(self):
        if self.cfg.get("periodic_enabled", True):
            self._thread = threading.Thread(target=self._loop, name="monitor-loop", daemon=True)
            self._thread.start()

    def _loop(self):
        interval = float(self.cfg.get("interval_s", 30))
        log.info("Monitoreo periódico cada %.0fs", interval)
        wait = 2.0                       # primer sondeo poco después de arrancar
        # stop_event.wait() en lugar de sleep(): el cierre no espera el intervalo completo
        while not self.stop_event.wait(wait):
            wait = interval
            try:
                self.poll_many(self.registry.device_names(), origin="periodic")
            except Exception:
                log.exception("Error en el ciclo de monitoreo")

    def stop(self):
        if self._thread:
            self._thread.join(timeout=5)
        self._executor.shutdown(wait=True)

    # ------------------------------------------------------------- sondeos
    def poll_many(self, names, origin="request"):
        self.registry.bump("monitor_runs")
        t0 = time.monotonic()
        futures = [self._executor.submit(self.poll_one, n) for n in names]
        results = [f.result() for f in futures]
        elapsed = round((time.monotonic() - t0) * 1000, 1)
        log.info("Monitoreo (%s) de %d dispositivo(s) en %.1f ms; pico de sondeos simultáneos=%d",
                 origin, len(names), elapsed, self.poll_slots.gauge.peak)
        return {"origin": origin, "elapsed_ms": elapsed, "results": results,
                "poll_slots": self.poll_slots.snapshot()}

    def _resolve(self, dev):
        if dev.get("ip"):
            return dev["ip"], "static"
        ip = self.dns.resolve_ipv4(dev["name"])
        return ip, "dns"

    def poll_one(self, name):
        info = self.registry.get_device(name)
        if info is None:
            return {"device": name, "ok": False, "error": "no registrado"}
        dev = info["device"]
        with self.poll_slots.slot():                       # SEMÁFORO: máx N sondeos
            ip, how = self._resolve(dev)
            if not ip:
                result = {"ok": False, "ip": None,
                          "error": "DNS: no se pudo resolver %s (registro A)" % dev["name"]}
            else:
                try:
                    data = self.snmp.poll_device(ip, dev["snmp_port"], dev["community"])
                    abnormal = self._evaluate(dev["name"], data)
                    result = {"ok": True, "ip": ip, "abnormal": abnormal, **data}
                except SNMPTimeout as exc:
                    self.registry.bump("snmp_timeouts")
                    result = {"ok": False, "ip": ip, "error": str(exc)}
                except SNMPError as exc:
                    result = {"ok": False, "ip": ip, "error": str(exc)}
                except Exception as exc:                    # nunca tumbar el hilo
                    log.exception("Fallo inesperado sondeando %s", name)
                    result = {"ok": False, "ip": ip, "error": "error interno: %s" % exc}
        transitions, snap = self.registry.apply_poll_result(dev["name"], result,
                                                            self.fail_threshold)
        incidents = []
        for inc_type, desc, details in transitions:
            details = dict(details, resolved_by=how if ip else "dns-failed",
                           snmp_port=dev["snmp_port"])
            inc = self.registry.add_incident(inc_type, dev["name"], ip, desc, details)
            log.warning("Incidente %s %s %s (%s): %s", inc["code"], inc_type, dev["name"], ip, desc)
            self.bus.publish(inc)
            incidents.append(inc["code"])
        return {"device": dev["name"], "ip": ip, "ok": result["ok"],
                "status": snap["status"] if snap else None,
                "response_ms": result.get("response_ms"), "error": result.get("error"),
                "interfaces": len(result.get("interfaces", [])),
                "abnormal": [a["key"] for a in result.get("abnormal", [])],
                "incidents": incidents}

    # ---------------------------------------------------- condiciones anormales
    def _evaluate(self, name, data):
        th = self.thresholds
        now = time.monotonic()
        abnormal = []
        if th.get("max_response_ms") and data["response_ms"] > th["max_response_ms"]:
            abnormal.append({"key": "slow_response",
                             "description": "Tiempo de respuesta SNMP %.0f ms > %s ms"
                                            % (data["response_ms"], th["max_response_ms"])})
        counters = {}
        with self._prev_lock:                              # SECCIÓN CRÍTICA
            prev_t, prev_c = self._prev.get(name, (None, {}))
            for itf in data["interfaces"]:
                idx = itf.get("ifIndex")
                descr = itf.get("ifDescr", str(idx))
                cin, cout = itf.get("ifInOctets"), itf.get("ifOutOctets")
                errs = (itf.get("ifInErrors") or 0) + (itf.get("ifOutErrors") or 0)
                counters[idx] = (cin, cout, errs)
                if itf.get("ifAdminStatus") == 1 and itf.get("ifOperStatus") not in (1, None):
                    abnormal.append({"key": "if_down:%s" % descr,
                                     "description": "Interfaz %s administrativamente arriba pero "
                                                    "operativamente abajo (ifOperStatus=%s)"
                                                    % (descr, itf.get("ifOperStatus"))})
                if prev_t is not None and idx in prev_c and cin is not None and cout is not None:
                    dt = max(now - prev_t, 0.001)
                    pin, pout, perr = prev_c[idx]
                    in_bps = ((cin - pin) % COUNTER32_MOD) * 8 / dt
                    out_bps = ((cout - pout) % COUNTER32_MOD) * 8 / dt
                    itf["in_bps"] = round(in_bps)
                    itf["out_bps"] = round(out_bps)
                    if th.get("max_in_bps") and in_bps > th["max_in_bps"]:
                        abnormal.append({"key": "high_in:%s" % descr,
                                         "description": "Tráfico de entrada alto en %s: %.1f Mbps"
                                                        % (descr, in_bps / 1e6)})
                    if th.get("max_out_bps") and out_bps > th["max_out_bps"]:
                        abnormal.append({"key": "high_out:%s" % descr,
                                         "description": "Tráfico de salida alto en %s: %.1f Mbps"
                                                        % (descr, out_bps / 1e6)})
                    if th.get("max_error_delta") and errs - perr > th["max_error_delta"]:
                        abnormal.append({"key": "errors:%s" % descr,
                                         "description": "%d errores nuevos en %s"
                                                        % (errs - perr, descr)})
            self._prev[name] = (now, counters)
        return abnormal
