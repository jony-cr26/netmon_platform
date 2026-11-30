#!/usr/bin/env python3
"""Agente SNMPv2c de laboratorio (UDP). Responde GetRequest, GetNextRequest y
GetBulkRequest sobre el grupo system y la ifTable de MIB-II.

Los contadores de interfaz son REALES cuando es posible:
  - Linux: /proc/net/dev
  - Windows/macOS: psutil.net_io_counters(pernic=True) si psutil está instalado
  - Si no, contadores sintéticos crecientes (se indica en sysDescr).

Puede levantar varios agentes en un proceso (uno por puerto) para simular
varios dispositivos en una sola PC:
  python lab_services/snmp_agent.py --ports 16101-16105 --names router-core,switch-lab1,srv-files,pc-01,pc-02

Comandos por consola (para provocar incidentes durante la demostración):
  pause [puerto|all]     deja de responder (simula caída)       resume [puerto|all]
  ifdown <puerto> <idx>  pone ifOperStatus=down (condición anormal)  ifup <puerto> <idx>
  burst <puerto>         suma tráfico (tráfico alto)              status   quit

También puede usar el agente real: snmpd (Linux) o el servicio SNMP de Windows.
"""
import argparse
import os
import platform
import socket
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netmon.protocols import ber  # noqa: E402

START = time.time()


def read_counters():
    """Devuelve {nombre_interfaz: (rx_bytes, tx_bytes, rx_errs, tx_errs)}."""
    if os.path.exists("/proc/net/dev"):
        out = {}
        with open("/proc/net/dev") as fh:
            for line in fh.readlines()[2:]:
                name, data = line.split(":", 1)
                f = data.split()
                out[name.strip()] = (int(f[0]), int(f[8]), int(f[2]), int(f[10]))
        return out, "proc"
    try:
        import psutil
        return {n: (c.bytes_recv, c.bytes_sent, c.errin, c.errout)
                for n, c in psutil.net_io_counters(pernic=True).items()}, "psutil"
    except ImportError:
        t = int((time.time() - START) * 1000)
        return {"eth0": (t * 120, t * 80, 0, 0), "lo": (t * 10, t * 10, 0, 0)}, "synthetic"


class Agent(threading.Thread):
    def __init__(self, host, port, community, sysname, location):
        super().__init__(daemon=True, name="agent-%d" % port)
        self.port = port
        self.community = community
        self.sysname = sysname
        self.location = location
        self.paused = False
        self.forced_down = set()
        self.extra_octets = 0
        self.requests = 0
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.bind((host, port))
        self.lock = threading.Lock()

    def mib(self):
        counters, source = read_counters()
        names = sorted(counters)
        m = {
            "1.3.6.1.2.1.1.1.0": (ber.OCTET_STRING, "NetMon Lab Agent on %s %s (%s counters)"
                                  % (platform.system(), platform.release(), source)),
            "1.3.6.1.2.1.1.2.0": (ber.OID, "1.3.6.1.4.1.8072.3.2.10"),
            "1.3.6.1.2.1.1.3.0": (ber.TIMETICKS, int((time.time() - START) * 100)),
            "1.3.6.1.2.1.1.4.0": (ber.OCTET_STRING, "admin@escom.lab"),
            "1.3.6.1.2.1.1.5.0": (ber.OCTET_STRING, self.sysname),
            "1.3.6.1.2.1.1.6.0": (ber.OCTET_STRING, self.location),
            "1.3.6.1.2.1.2.1.0": (ber.INTEGER, len(names)),
        }
        base = "1.3.6.1.2.1.2.2.1"
        for i, n in enumerate(names, 1):
            rx, tx, erx, etx = counters[n]
            rx += self.extra_octets
            tx += self.extra_octets
            loop = n.startswith("lo") or "loopback" in n.lower()
            oper = 2 if i in self.forced_down else 1
            cols = {1: (ber.INTEGER, i), 2: (ber.OCTET_STRING, n),
                    3: (ber.INTEGER, 24 if loop else 6), 5: (ber.GAUGE32, 10000000 if loop else 1000000000),
                    7: (ber.INTEGER, 1), 8: (ber.INTEGER, oper),
                    10: (ber.COUNTER32, rx % 2 ** 32), 14: (ber.COUNTER32, erx % 2 ** 32),
                    16: (ber.COUNTER32, tx % 2 ** 32), 20: (ber.COUNTER32, etx % 2 ** 32)}
            for col, val in cols.items():
                m["%s.%d.%d" % (base, col, i)] = val
        return m

    @staticmethod
    def _sorted_oids(m):
        return sorted(m, key=ber.oid_to_tuple)

    def respond(self, req):
        m = self.mib()
        out = []
        if req["pdu_type"] == ber.PDU_GET:
            for oid, _, _ in req["varbinds"]:
                tag, val = m.get(oid, (ber.NO_SUCH_OBJECT, None))
                out.append((oid, tag, val))
        elif req["pdu_type"] in (ber.PDU_GETNEXT, ber.PDU_GETBULK):
            keys = self._sorted_oids(m)
            reps = req["error_index"] if req["pdu_type"] == ber.PDU_GETBULK else 1
            for oid, _, _ in req["varbinds"]:
                cur = ber.oid_to_tuple(oid)
                for _ in range(max(1, reps)):
                    nxt = next((k for k in keys if ber.oid_to_tuple(k) > cur), None)
                    if nxt is None:
                        out.append((oid, ber.END_OF_MIB_VIEW, None))
                        break
                    out.append((nxt, m[nxt][0], m[nxt][1]))
                    cur = ber.oid_to_tuple(nxt)
        else:
            return ber.build_message(req["version"], req["community"], ber.PDU_RESPONSE,
                                     req["request_id"], [(o, ber.NULL, None) for o, _, _ in req["varbinds"]],
                                     error_status=5, error_index=1)
        return ber.build_message(req["version"], req["community"], ber.PDU_RESPONSE,
                                 req["request_id"], out)

    def run(self):
        self.sock.settimeout(1.0)
        while True:
            try:
                data, addr = self.sock.recvfrom(65535)
            except socket.timeout:
                continue
            except ConnectionResetError:
                continue
            except OSError:
                return
            if self.paused:
                continue                                   # simula equipo caído
            try:
                req = ber.parse_message(data)
            except ber.BERError:
                continue
            if req["community"] != self.community:
                continue                                   # v2c: comunidad errónea => silencio
            with self.lock:
                self.requests += 1
            try:
                self.sock.sendto(self.respond(req), addr)
            except OSError:
                pass


def parse_ports(spec):
    if "-" in spec:
        a, b = spec.split("-")
        return list(range(int(a), int(b) + 1))
    return [int(p) for p in spec.split(",")]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--ports", default="16101", help="p.ej. 161, 16101-16105 o 16101,16102")
    ap.add_argument("--names", default="", help="sysName de cada agente separados por coma")
    ap.add_argument("--community", default="public")
    ap.add_argument("--location", default="Laboratorio de Redes")
    a = ap.parse_args()
    ports = parse_ports(a.ports)
    names = [n for n in a.names.split(",") if n] or [socket.gethostname()]
    agents = {}
    for i, p in enumerate(ports):
        nm = names[i] if i < len(names) else "%s-%d" % (names[0], p)
        ag = Agent(a.host, p, a.community, nm, a.location)
        ag.start()
        agents[p] = ag
        print("Agente SNMP '%s' en %s:%d (comunidad %s)" % (nm, a.host, p, a.community), flush=True)

    def targets(arg):
        if not arg or arg == "all":
            return list(agents.values())
        return [agents[int(arg)]] if int(arg) in agents else []

    try:
        while True:
            line = sys.stdin.readline()
            if not line:                    # sin consola (proceso en segundo plano)
                while True:
                    time.sleep(3600)
            parts = line.split()
            if not parts:
                continue
            cmd = parts[0].lower()
            try:
                if cmd == "pause":
                    for ag in targets(parts[1] if len(parts) > 1 else "all"):
                        ag.paused = True
                        print("  %d PAUSADO (no responderá)" % ag.port)
                elif cmd == "resume":
                    for ag in targets(parts[1] if len(parts) > 1 else "all"):
                        ag.paused = False
                        print("  %d responde de nuevo" % ag.port)
                elif cmd == "ifdown":
                    agents[int(parts[1])].forced_down.add(int(parts[2]))
                    print("  ifOperStatus.%s = down" % parts[2])
                elif cmd == "ifup":
                    agents[int(parts[1])].forced_down.discard(int(parts[2]))
                elif cmd == "burst":
                    agents[int(parts[1])].extra_octets += 500_000_000
                    print("  +500 MB de tráfico simulado en %s" % parts[1])
                elif cmd == "status":
                    for p, ag in agents.items():
                        print("  %d %-14s paused=%s requests=%d ifdown=%s" % (
                            p, ag.sysname, ag.paused, ag.requests, sorted(ag.forced_down)))
                elif cmd == "quit":
                    break
                else:
                    print("comandos: pause|resume [puerto|all], ifdown|ifup <puerto> <idx>, burst <puerto>, status, quit")
            except (KeyError, ValueError, IndexError):
                print("argumentos inválidos")
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
