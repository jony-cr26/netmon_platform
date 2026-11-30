#!/usr/bin/env python3
"""Levanta TODOS los servicios de laboratorio en esta PC (prueba en una sola
máquina o para ser "la PC de servicios" del salón):

  FTP  :2121   SMTP :2525   DNS :5353/udp   5 agentes SNMP :16101-16105/udp

  python run_local_lab.py [--forward 8.8.8.8]

Ctrl+C detiene todo. Para provocar caídas, use pause/resume en la consola de
los agentes (se reenvía lo que escriba aquí a los agentes SNMP).
"""
import argparse
import os
import subprocess
import sys
import time

BASE = os.path.dirname(os.path.abspath(__file__))
PY = sys.executable


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--forward", default=None, help="DNS superior para nombres externos, p.ej. 8.8.8.8")
    a = ap.parse_args()
    lab = os.path.join(BASE, "lab_services")
    procs = []
    dns_cmd = [PY, os.path.join(lab, "dns_server.py"), "--port", "5353"]
    if a.forward:
        dns_cmd += ["--forward", a.forward]
    procs.append(subprocess.Popen([PY, os.path.join(lab, "ftp_server.py"), "--port", "2121", "--quiet"]))
    procs.append(subprocess.Popen([PY, os.path.join(lab, "smtp_server.py"), "--port", "2525"]))
    procs.append(subprocess.Popen(dns_cmd))
    agents = subprocess.Popen([PY, os.path.join(lab, "snmp_agent.py"), "--ports", "16101-16105",
                               "--names", "router-core,switch-lab1,srv-files,pc-01,pc-02"],
                              stdin=subprocess.PIPE, text=True)
    procs.append(agents)
    time.sleep(1)
    print("\nServicios de laboratorio en marcha. Comandos para los agentes SNMP:")
    print("  pause all | resume all | pause 16101 | ifdown 16102 1 | burst 16103 | status\n")
    try:
        for line in sys.stdin:
            agents.stdin.write(line)
            agents.stdin.flush()
    except KeyboardInterrupt:
        pass
    finally:
        for p in procs:
            p.terminate()
        print("Servicios detenidos")


if __name__ == "__main__":
    main()
