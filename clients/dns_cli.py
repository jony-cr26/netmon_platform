#!/usr/bin/env python3
"""Consulta DNS directa con el resolvedor propio (muestra el mensaje decodificado).

  python clients/dns_cli.py router-core.escom.lab A --server 192.168.1.20 --port 5353
  python clients/dns_cli.py escom.lab MX
  python clients/dns_cli.py noexiste.escom.lab A
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netmon.config import load_config  # noqa: E402
from netmon.protocols.dns_resolver import DNSResolver  # noqa: E402


def main():
    cfg = load_config()["dns"]
    ap = argparse.ArgumentParser()
    ap.add_argument("name")
    ap.add_argument("type", nargs="?", default="A")
    ap.add_argument("--server", default=cfg["servers"][0]["host"])
    ap.add_argument("--port", type=int, default=cfg["servers"][0].get("port", 53))
    a = ap.parse_args()
    r = DNSResolver([{"host": a.server, "port": a.port}], cache_enabled=False)
    print(json.dumps(r.query(a.name, a.type), indent=2, ensure_ascii=False))


if __name__ == "__main__":
    main()
