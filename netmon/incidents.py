"""Despachador de incidentes: flujo integrado entre módulos.

  Monitor SNMP --(add_incident + publish)--> IncidentBus --(get)--> despachador
      1. Registrar incidente ............ (ya hecho por el monitor, registro central)
      2. Identificar dispositivo ........ nombre + IP (DNS) desde el registro
      3. Notificar por SMTP ............. SMTPNotifier.send()
      4. Generar reporte ................ reports.render_incident()
      5. Almacenar por FTP .............. FTPService.upload() (canal control + datos PASV)
      6. Consultable por HTTP ........... GET /api/incidents, /api/reports/<archivo>
"""
import os
import threading

from . import logger, reports
from .registry import INC_REPORT, iso_now

log = logger.get("incidents")


class IncidentDispatcher:
    def __init__(self, registry, bus, notifier, ftp, data_dir, workers=2):
        self.registry = registry
        self.bus = bus
        self.notifier = notifier
        self.ftp = ftp
        self.local_dir = os.path.join(data_dir, "reports")
        os.makedirs(self.local_dir, exist_ok=True)
        self.workers = workers
        self._threads = []
        self._closed = threading.Event()

    def start(self):
        for i in range(self.workers):
            t = threading.Thread(target=self._run, name="incident-disp-%d" % i, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self, timeout=15):
        drained = self.bus.drain(timeout)            # esperar pendientes (cierre ordenado)
        if not drained:
            log.warning("Cierre: quedaron %d incidentes sin despachar", self.bus.pending())
        self.bus.close()
        for t in self._threads:
            t.join(timeout=5)

    def _run(self):
        while True:
            inc = self.bus.get(timeout=1.0)          # Condition.wait_for interno
            if inc is None:
                if self.bus._closed:
                    return
                continue
            try:
                self.handle(inc)
            except Exception:
                log.exception("Error despachando %s", inc.get("code"))
            finally:
                self.bus.task_done()

    # ------------------------------------------------------------------ flujo
    def handle(self, inc):
        dev_info = self.registry.get_device(inc["device"]) if inc["device"] else None
        fname = reports.incident_filename(inc)

        # 3. Notificación SMTP
        subject = "[NetMon][%s] %s - %s (%s)" % (inc["severity"], inc["type"], inc["device"],
                                                 inc["ip"] or "IP no resuelta")
        body = self._mail_body(inc, dev_info, fname)
        mail = self.notifier.send(subject, body, {"X-NetMon-Incident": inc["code"],
                                                  "X-NetMon-Type": inc["type"]})
        self.registry.update_incident(inc["id"],
                                      smtp_status="sent" if mail["ok"] else "failed: %s" % mail["error"],
                                      smtp_transcript=mail["transcript"])
        # 4. Reporte del incidente (copia local en data/reports)
        payload = reports.render_incident(inc, dev_info)
        with open(os.path.join(self.local_dir, fname), "wb") as fh:
            fh.write(payload)
        meta = {"created": iso_now(), "incident": inc["code"], "size": len(payload),
                "sha256": reports.sha256(payload), "ftp_status": "pending", "kind": "incident"}
        self.registry.add_report(fname, meta)
        # 5. Almacenamiento por FTP
        ftp_status = self._upload(fname, payload)
        self.registry.update_incident(inc["id"], report_file=fname, ftp_status=ftp_status)
        log.info("%s despachado: smtp=%s ftp=%s archivo=%s", inc["code"],
                 "ok" if mail["ok"] else "ERROR", ftp_status, fname)

    def _upload(self, fname, payload):
        try:
            res = self.ftp.upload(fname, payload)
            status = "stored" if res["ok"] else "size-mismatch"
            self.registry.update_report(fname, ftp_status=status, remote_size=res["remote_size"])
            return status
        except Exception as exc:                       # FTP caído, credenciales, etc.
            status = "failed: %s" % exc
            self.registry.update_report(fname, ftp_status=status)
            log.warning("FTP no disponible para %s: %s", fname, exc)
            return status

    @staticmethod
    def _mail_body(inc, dev_info, fname):
        dev = (dev_info or {}).get("device", {})
        return "\n".join([
            "Notificación automática de la plataforma NetMon",
            "",
            "Incidente      : %s" % inc["code"],
            "Tipo           : %s" % inc["type"],
            "Severidad      : %s" % inc["severity"],
            "Fecha y hora   : %s" % inc["timestamp"],
            "Dispositivo    : %s" % inc["device"],
            "Dirección IP   : %s" % (inc["ip"] or "no resuelta"),
            "Tipo de equipo : %s" % dev.get("type", "-"),
            "Ubicación      : %s" % dev.get("location", "-"),
            "",
            "Descripción:",
            "  %s" % inc["description"],
            "",
            "Reporte: %s (almacenado en el servidor FTP)" % fname,
            "Consulta: GET /api/incidents?device=%s" % inc["device"],
        ])

    # ------------------------------------------------- reporte consolidado
    def generate_summary(self):
        """Genera el reporte consolidado, lo sube por FTP y envía la notificación
        'se generó un reporte de incidentes'. Se llama desde HTTP (síncrono)."""
        incs = self.registry.incidents()
        fname, payload = reports.render_summary(incs, self.registry.statuses(),
                                                self.registry.stats())
        with open(os.path.join(self.local_dir, fname), "wb") as fh:
            fh.write(payload)
        digest = reports.sha256(payload)
        self.registry.add_report(fname, {"created": iso_now(), "size": len(payload),
                                         "sha256": digest, "kind": "summary",
                                         "ftp_status": "pending"})
        ftp_status = self._upload(fname, payload)
        inc = self.registry.add_incident(INC_REPORT, None, None,
                                         "Se generó el reporte de incidentes %s (%d incidentes)"
                                         % (fname, len(incs)), {"sha256": digest})
        mail = self.notifier.send("[NetMon][INFO] Reporte de incidentes generado: %s" % fname,
                                  "Se generó el reporte consolidado %s con %d incidentes.\n"
                                  "SHA-256: %s\nEstado FTP: %s\n\n%s"
                                  % (fname, len(incs), digest, ftp_status,
                                     payload.decode("utf-8")[:4000]))
        self.registry.update_incident(inc["id"], report_file=fname, ftp_status=ftp_status,
                                      smtp_status="sent" if mail["ok"] else "failed: %s" % mail["error"],
                                      smtp_transcript=mail["transcript"])
        return {"filename": fname, "size": len(payload), "sha256": digest,
                "ftp_status": ftp_status, "smtp": "sent" if mail["ok"] else mail["error"],
                "incident": inc["code"]}
