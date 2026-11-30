"""Generación de reportes de texto (incidente individual y reporte consolidado)."""
import hashlib
import re
from datetime import datetime

LINE = "=" * 72


def safe(s):
    return re.sub(r"[^A-Za-z0-9._-]", "_", s or "na")


def incident_filename(inc):
    ts = datetime.fromtimestamp(inc["epoch"]).strftime("%Y%m%d-%H%M%S")
    short = (inc["device"] or "na").split(".")[0]
    return "%s_%s_%s_%s.txt" % (inc["code"], safe(short), inc["type"], ts)


def render_incident(inc, device_info):
    dev = (device_info or {}).get("device", {})
    st = (device_info or {}).get("state", {})
    lines = [
        LINE, "REPORTE DE INCIDENTE  %s" % inc["code"], LINE,
        "Fecha y hora      : %s" % inc["timestamp"],
        "Tipo de incidente : %s" % inc["type"],
        "Severidad         : %s" % inc["severity"],
        "Dispositivo       : %s" % inc["device"],
        "Dirección IP      : %s" % (inc["ip"] or "no resuelta"),
        "Tipo de equipo    : %s" % dev.get("type", "-"),
        "Ubicación         : %s" % dev.get("location", "-"),
        "Puerto SNMP       : %s" % dev.get("snmp_port", "-"),
        "", "Descripción:", "  " + inc["description"], "",
        "Estado al generar el reporte:",
        "  status=%s  fallas_consecutivas=%s  último_ok=%s" % (
            st.get("status"), st.get("consecutive_failures"), st.get("last_ok")),
        "  último_error=%s" % st.get("last_error"),
    ]
    if st.get("sys"):
        lines.append("  sysName=%s  sysUpTime=%ss" % (st["sys"].get("sysName"),
                                                     st["sys"].get("sysUpTime_s")))
    if inc.get("details"):
        lines += ["", "Detalles:"] + ["  %s: %s" % (k, v) for k, v in inc["details"].items()]
    lines += ["", "Generado por NetMon Platform el %s" % datetime.now().isoformat(timespec="seconds"),
              LINE, ""]
    return "\r\n".join(lines).encode("utf-8")


def render_summary(incidents, statuses, stats):
    now = datetime.now()
    lines = [LINE, "REPORTE CONSOLIDADO DE INCIDENTES", LINE,
             "Generado: %s" % now.isoformat(timespec="seconds"),
             "Incidentes totales: %d" % len(incidents), ""]
    lines.append("Estado actual de dispositivos:")
    for s in sorted(statuses, key=lambda x: x["name"]):
        lines.append("  %-28s %-15s %-9s rtt=%s ms  último sondeo=%s" % (
            s["name"], s.get("ip") or "-", s["status"], s.get("response_ms"), s.get("last_poll")))
    lines += ["", "Incidentes por tipo:"]
    for k, v in sorted(stats.get("incidents_by_type", {}).items()):
        lines.append("  %-28s %d" % (k, v))
    lines += ["", "Historial (más recientes al final):"]
    for i in incidents[-200:]:
        lines.append("  %s %s %-22s %-26s %-15s %s" % (
            i["code"], i["timestamp"], i["type"], i["device"], i["ip"] or "-", i["description"][:80]))
    lines += ["", LINE, ""]
    return ("summary_%s.txt" % now.strftime("%Y%m%d-%H%M%S"),
            "\r\n".join(lines).encode("utf-8"))


def sha256(b):
    return hashlib.sha256(b).hexdigest()
