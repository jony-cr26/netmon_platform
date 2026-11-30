#!/usr/bin/env python3
"""Diagnóstico del entorno del salón: IPs locales, puertos y alcance de los
servicios configurados en config.json/devices.json (funciona en Windows y Linux).

  python tools/check_env.py
  python tools/check_env.py --platform 192.168.1.50
"""
import argparse
import os
import platform
import socket
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lab_services.common import local_ip  # noqa: E402
from netmon.config import load_config, load_devices  # noqa: E402
from netmon.protocols.dns_resolver import DNSResolver  # noqa: E402
from netmon.protocols.snmp_client import SNMPClient, OID_SYS_NAME  # noqa: E402


def tcp(host, port, timeout=2):
    try:
        with socket.create_connection((host, port), timeout=timeout) as s:
            s.settimeout(timeout)
            try:
                banner = s.recv(200).decode("utf-8", "replace").strip()
            except socket.timeout:
                banner = "(sin banner)"
            return True, banner
    except OSError as exc:
        return False, str(exc)


def port_free(port):
    s = socket.socket()
    try:
        s.bind(("0.0.0.0", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--platform", help="IP del Gestor Principal para probar HTTP")
    a = ap.parse_args()
    cfg = load_config()
    print("Sistema: %s %s | Python %s" % (platform.system(), platform.release(), platform.python_version()))
    print("Nombre de host: %s" % socket.gethostname())
    print("IP LAN (ruta por defecto): %s" % local_ip())
    try:
        print("IPs del host: %s" % sorted({i[4][0] for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}))
    except OSError:
        pass
    pc = cfg["platform"]
    print("\nPuertos locales para la plataforma:")
    for p in (pc["port_mode_a"], pc["port_mode_b"]):
        print("  %5d  %s" % (p, "libre" if port_free(p) else "OCUPADO (¿ya corre la plataforma?)"))
    print("\nServicios configurados:")
    ok, msg = tcp(cfg["ftp"]["host"], cfg["ftp"]["port"])
    print("  FTP  %s:%s  %s  %s" % (cfg["ftp"]["host"], cfg["ftp"]["port"], "OK " if ok else "NO ", msg))
    ok, msg = tcp(cfg["smtp"]["host"], cfg["smtp"]["port"])
    print("  SMTP %s:%s  %s  %s" % (cfg["smtp"]["host"], cfg["smtp"]["port"], "OK " if ok else "NO ", msg))
    dns = DNSResolver(cfg["dns"]["servers"], 2, 0, False)
    r = dns.query(cfg["dns"].get("lab_domain", "escom.lab"), "MX")
    print("  DNS  %s  %s  %s" % (cfg["dns"]["servers"], r["status"], r.get("values", r.get("error"))))
    if a.platform:
        ok, msg = tcp(a.platform, pc["port_mode_a"], 2)
        print("  HTTP A %s:%s %s" % (a.platform, pc["port_mode_a"], "OK" if ok else "NO " + msg))
        ok, msg = tcp(a.platform, pc["port_mode_b"], 2)
        print("  HTTP B %s:%s %s" % (a.platform, pc["port_mode_b"], "OK" if ok else "NO " + msg))
    print("\nDispositivos (DNS + SNMP):")
    snmp = SNMPClient(timeout=1.5, retries=0)
    for d in load_devices():
        ip = d.get("ip") or dns.resolve_ipv4(d["name"])
        if not ip:
            print("  %-26s DNS no resuelve el nombre" % d["name"])
            continue
        try:
            v = snmp.get(ip, d.get("snmp_port", 161), d.get("community", "public"), [OID_SYS_NAME])
            print("  %-26s %-15s SNMP OK sysName=%s" % (d["name"], ip, list(v.values())[0][1]))
        except Exception as exc:
            print("  %-26s %-15s SNMP NO: %s" % (d["name"], ip, exc))
    print("\nSi algo falla: revise firewall (ver README), IPs en config.json/zone.json y que el servicio esté iniciado.")


if __name__ == "__main__":
    main()
