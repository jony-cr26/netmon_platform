#!/usr/bin/env python3
"""Consola de administración: todas las operaciones viajan por UNA conexión
HTTP persistente al Gestor Principal (se ve el número de solicitud en la
misma conexión en cada respuesta).

  python clients/admin_cli.py --host 192.168.1.50 --port 8080
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from clients.http_client import HTTPConnection  # noqa: E402

MENU = """
 1) Dispositivos registrados        2) Estado actual
 3) Historial de incidentes         4) Estadísticas de monitoreo
 5) Solicitar monitoreo             6) Reportes disponibles (FTP)
 7) Descargar reporte               8) Generar reporte de incidentes
 9) Consulta DNS                   10) Registrar dispositivo
11) Incidente manual               12) Solicitud libre (método + ruta)
 0) Salir
"""


def show(resp):
    print("\nHTTP %d %s  | conexión=%s solicitud#=%s atendida por=%s | %.1f ms" % (
        resp.status, resp.reason, resp.headers.get("x-connection-id"),
        resp.headers.get("x-request-seq"), resp.headers.get("x-handled-by"), resp.elapsed_ms))
    ctype = resp.headers.get("content-type", "")
    if "json" in ctype:
        print(json.dumps(resp.json(), indent=2, ensure_ascii=False)[:6000])
    else:
        print(resp.text()[:6000])


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    a = ap.parse_args()
    conn = HTTPConnection(a.host, a.port).connect()
    print("Conectado a %s:%d desde el puerto local %d" % (a.host, a.port, conn.local_port))
    while True:
        print(MENU)
        op = input("Opción: ").strip()
        try:
            if op == "0":
                break
            elif op == "1":
                show(conn.get("/api/devices"))
            elif op == "2":
                show(conn.get("/api/status"))
            elif op == "3":
                dev = input("Filtrar por dispositivo (enter = todos): ").strip()
                show(conn.get("/api/incidents" + ("?device=" + dev if dev else "")))
            elif op == "4":
                show(conn.get("/api/stats"))
            elif op == "5":
                devs = input("Dispositivos separados por coma (enter = todos): ").strip()
                body = {"devices": [d.strip() for d in devs.split(",") if d.strip()]}
                show(conn.post("/api/monitor", body))
            elif op == "6":
                show(conn.get("/api/reports"))
            elif op == "7":
                show(conn.get("/api/reports/" + input("Archivo: ").strip()))
            elif op == "8":
                show(conn.post("/api/reports/generate"))
            elif op == "9":
                name = input("Nombre: ").strip()
                t = input("Tipo (A/AAAA/MX/CNAME/TXT) [A]: ").strip() or "A"
                show(conn.get("/api/dns?name=%s&type=%s" % (name, t)))
            elif op == "10":
                body = {"name": input("Nombre de dominio: ").strip(),
                        "ip": input("IP (enter = resolver por DNS): ").strip() or None,
                        "snmp_port": int(input("Puerto SNMP [161]: ").strip() or 161),
                        "community": input("Comunidad [public]: ").strip() or "public",
                        "type": input("Tipo [workstation]: ").strip() or "workstation"}
                show(conn.post("/api/devices", body))
            elif op == "11":
                show(conn.post("/api/incidents", {"device": input("Dispositivo: ").strip(),
                                                  "description": input("Descripción: ").strip()}))
            elif op == "12":
                m = input("Método: ").strip().upper()
                p = input("Ruta: ").strip()
                b = input("Cuerpo JSON (enter = ninguno): ").strip()
                show(conn.request(m, p, json.loads(b) if b else None))
        except (ConnectionError, OSError) as exc:
            print("Conexión perdida (%s); reconectando..." % exc)
            conn.close()
            conn.connect()
        except (ValueError, KeyError) as exc:
            print("Entrada inválida:", exc)
    conn.close()


if __name__ == "__main__":
    main()
