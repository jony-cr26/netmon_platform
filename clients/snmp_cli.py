#!/usr/bin/env python3
"""Consulta SNMP directa (get / walk) con el cliente BER propio.

  python clients/snmp_cli.py 192.168.1.30 get 1.3.6.1.2.1.1.5.0 --port 161
  python clients/snmp_cli.py 192.168.1.30 walk 1.3.6.1.2.1.2.2.1.2
  python clients/snmp_cli.py 192.168.1.30 poll
"""
import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netmon.protocols import ber  # noqa: E402
from netmon.protocols.snmp_client import SNMPClient, SNMPTimeout, SNMPError  # noqa: E402


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("host")
    ap.add_argument("op", choices=["get", "walk", "poll", "hexdump"])
    ap.add_argument("oid", nargs="?", default="1.3.6.1.2.1.1.1.0")
    ap.add_argument("--port", type=int, default=161)
    ap.add_argument("--community", default="public")
    a = ap.parse_args()
    c = SNMPClient(timeout=2, retries=1)
    try:
        if a.op == "get":
            for oid, (tag, val) in c.get(a.host, a.port, a.community, [a.oid]).items():
                print("%s = %s: %r" % (oid, ber.TYPE_NAMES.get(tag, hex(tag)), val))
        elif a.op == "walk":
            for oid, tag, val in c.walk(a.host, a.port, a.community, a.oid):
                print("%s = %s: %r" % (oid, ber.TYPE_NAMES.get(tag, hex(tag)), val))
        elif a.op == "poll":
            print(json.dumps(c.poll_device(a.host, a.port, a.community), indent=2))
        elif a.op == "hexdump":
            msg = ber.build_message(1, a.community, ber.PDU_GET, 1234, [(a.oid, ber.NULL, None)])
            print("GetRequest codificado (%d bytes):" % len(msg))
            print(msg.hex(" "))
    except (SNMPTimeout, SNMPError) as exc:
        print("ERROR SNMP:", exc)


if __name__ == "__main__":
    main()
