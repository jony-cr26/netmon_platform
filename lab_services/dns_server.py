#!/usr/bin/env python3
"""Servidor DNS de laboratorio (UDP): autoritativo para la zona de zone.json
y reenviador (forwarder) opcional para el resto de nombres.

  - Nombre en la zona y con registros del tipo pedido -> NOERROR + AA + respuestas
  - Nombre en la zona con CNAME -> CNAME + registros del destino
  - Nombre en la zona sin ese tipo -> NOERROR sin respuestas (NODATA) + SOA
  - Nombre dentro de la zona inexistente -> NXDOMAIN + SOA en autoridad
  - Nombre fuera de la zona -> reenvía al --forward (p.ej. 8.8.8.8) o REFUSED

  python lab_services/dns_server.py --port 5353 --forward 8.8.8.8
  (Puerto 53 requiere administrador/root.)
"""
import argparse
import json
import os
import socket
import sys
import threading
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netmon.protocols import dns_wire as w  # noqa: E402


class Zone:
    def __init__(self, path):
        with open(path, "r", encoding="utf-8") as fh:
            z = json.load(fh)
        self.origin = z["origin"].lower().rstrip(".")
        self.ttl = int(z.get("ttl", 60))
        self.soa = z["soa"]
        self.records = {}
        for r in z["records"]:
            key = (r["name"].lower().rstrip("."), w.TYPE_BY_NAME[r["type"].upper()])
            self.records.setdefault(key, []).append(r["value"])
        self.names = {k[0] for k in self.records}

    def contains(self, name):
        return name == self.origin or name.endswith("." + self.origin)

    def lookup(self, name, qtype):
        answers = []
        cname = self.records.get((name, w.TYPE_CNAME))
        if cname and qtype != w.TYPE_CNAME:
            answers.append((name, w.TYPE_CNAME, self.ttl, cname[0]))
            name = cname[0].lower()
        for v in self.records.get((name, qtype), []):
            answers.append((name, qtype, self.ttl, v))
        exists = name in self.names
        return answers, exists

    def soa_rr(self):
        return (self.origin, w.TYPE_SOA, self.ttl, self.soa)


class DNSServer:
    def __init__(self, host, port, zone, forward, verbose):
        self.zone = zone
        self.forward = forward
        self.verbose = verbose
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.addr = (host, port)

    def log(self, *a):
        print(datetime.now().strftime("%H:%M:%S"), *a, flush=True)

    def handle(self, data, client):
        try:
            q = w.parse_message(data)
            question = q["questions"][0]
        except (w.DNSFormatError, IndexError, Exception):
            if len(data) >= 12:
                self.sock.sendto(w.build_response(data, w.RCODE_FORMERR), client)
            return
        name = question["name"].lower().rstrip(".")
        qtype = question["type"]
        tname = w.NAME_BY_TYPE.get(qtype, str(qtype))
        if self.zone.contains(name):
            if qtype not in w.NAME_BY_TYPE:
                resp = w.build_response(data, w.RCODE_NOTIMP)
                result = "NOTIMP"
            else:
                answers, exists = self.zone.lookup(name, qtype)
                if answers:
                    resp = w.build_response(data, w.RCODE_NOERROR, answers)
                    result = "NOERROR %d resp." % len(answers)
                elif exists:
                    resp = w.build_response(data, w.RCODE_NOERROR, [], [self.zone.soa_rr()])
                    result = "NODATA"
                else:
                    resp = w.build_response(data, w.RCODE_NXDOMAIN, [], [self.zone.soa_rr()])
                    result = "NXDOMAIN"
            self.sock.sendto(resp, client)
        elif self.forward:
            # Reenvío en un hilo para no bloquear el resto de consultas
            threading.Thread(target=self._forward, args=(data, client, name, tname), daemon=True).start()
            return
        else:
            self.sock.sendto(w.build_response(data, w.RCODE_REFUSED, aa=False), client)
            result = "REFUSED (fuera de zona)"
        if self.verbose:
            self.log("%s:%d  %s %s -> %s" % (client[0], client[1], name, tname, result))

    def _forward(self, data, client, name, tname):
        up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        up.settimeout(3)
        try:
            up.sendto(data, (self.forward, 53))
            resp, _ = up.recvfrom(4096)
            self.sock.sendto(resp, client)
            rc = w.RCODE_NAMES.get(resp[3] & 0xF, "?")
            if self.verbose:
                self.log("%s:%d  %s %s -> reenviado a %s: %s" % (client[0], client[1], name, tname,
                                                                self.forward, rc))
        except OSError as exc:
            self.sock.sendto(w.build_response(data, w.RCODE_SERVFAIL, aa=False), client)
            if self.verbose:
                self.log("%s %s -> SERVFAIL (reenvío falló: %s)" % (name, tname, exc))
        finally:
            up.close()

    def serve(self):
        self.log("DNS de laboratorio en %s:%d zona=%s reenvío=%s" % (
            self.addr[0], self.addr[1], self.zone.origin, self.forward or "no"))
        self.sock.settimeout(1.0)
        try:
            while True:
                try:
                    data, client = self.sock.recvfrom(4096)
                except socket.timeout:
                    continue
                except ConnectionResetError:          # ICMP en Windows
                    continue
                try:
                    self.handle(data, client)
                except OSError as exc:
                    self.log("error enviando respuesta: %s" % exc)
        except KeyboardInterrupt:
            self.log("DNS detenido")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=5353)
    ap.add_argument("--zone", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "zone.json"))
    ap.add_argument("--forward", default=None, help="servidor DNS para nombres fuera de la zona (p.ej. 8.8.8.8)")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    DNSServer(a.host, a.port, Zone(a.zone), a.forward, not a.quiet).serve()


if __name__ == "__main__":
    main()
