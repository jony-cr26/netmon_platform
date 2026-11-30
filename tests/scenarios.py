#!/usr/bin/env python3
"""Ejecuta los 10 escenarios obligatorios contra la plataforma en marcha y
guarda evidencias en evidence/escenario_N.txt (+ evidence/comparacion_AB.json).

Puede correr en CUALQUIER PC del salón (no necesita estar en el servidor):

  python tests/scenarios.py --host 192.168.1.50                # todos
  python tests/scenarios.py --host 192.168.1.50 --only 1,2,10  # algunos

Para los escenarios 3, 4 y 5 este script levanta agentes SNMP temporales en
ESTA PC (puertos 17101..), los registra en la plataforma con la IP LAN de esta
PC, y luego los detiene todos a la vez para provocar caídas simultáneas.
=> El firewall de esta PC debe permitir UDP entrante en esos puertos.

Recomendado: iniciar la plataforma con --no-periodic para que los conteos
de sondeos sean exactos.
"""
import argparse
import hashlib
import json
import os
import socket
import statistics
import struct
import subprocess
import sys
import threading
import time
import uuid

BASE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, BASE)
from clients.http_client import HTTPConnection  # noqa: E402
from lab_services.common import local_ip  # noqa: E402
from netmon.config import load_config  # noqa: E402
from netmon.protocols.ftp_client import FTPClient  # noqa: E402


class Evidence:
    def __init__(self, folder, n, title):
        self.n, self.title = n, title
        self.lines = []
        self.ok = True
        self.path = os.path.join(folder, "escenario_%02d.txt" % n)
        self.log("=" * 78)
        self.log("ESCENARIO %d - %s" % (n, title))
        self.log("Fecha: %s" % time.strftime("%Y-%m-%d %H:%M:%S"))
        self.log("=" * 78)

    def log(self, msg=""):
        print(msg, flush=True)
        self.lines.append(msg)

    def check(self, cond, msg):
        self.log(("  [OK]    " if cond else "  [FALLA] ") + msg)
        self.ok = self.ok and bool(cond)
        return cond

    def save(self):
        self.log("RESULTADO: %s" % ("APROBADO" if self.ok else "CON FALLAS"))
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(self.lines) + "\n")


def pct(values, p):
    if not values:
        return 0
    s = sorted(values)
    return s[min(len(s) - 1, int(round(p / 100.0 * (len(s) - 1))))]


class Runner:
    def __init__(self, a):
        self.a = a
        self.cfg = load_config()
        self.host = a.host
        self.port = a.port_a if a.mode == "A" else a.port_b
        self.agent_host = a.agent_host or local_ip(probe=a.host if a.host not in ("127.0.0.1", "localhost") else "8.8.8.8")
        if a.host in ("127.0.0.1", "localhost"):
            self.agent_host = "127.0.0.1"
        self.ev_dir = os.path.join(BASE, a.evidence)
        os.makedirs(self.ev_dir, exist_ok=True)
        self.agent_proc = None
        self.test_devices = ["test-dev-%d.escom.lab" % i for i in range(1, a.agents + 1)]
        self.agent_ports = [a.agent_base_port + i for i in range(a.agents)]
        self.s4_incidents = []
        self.results = {}

    def conn(self, port=None):
        return HTTPConnection(self.host, port or self.port, timeout=60).connect()

    # --------------------------------------------------------- agentes SNMP
    def start_agents(self):
        if self.agent_proc and self.agent_proc.poll() is None:
            return
        ports = "%d-%d" % (self.agent_ports[0], self.agent_ports[-1])
        names = ",".join(d.split(".")[0] for d in self.test_devices)
        self.agent_proc = subprocess.Popen(
            [sys.executable, os.path.join(BASE, "lab_services", "snmp_agent.py"), "--host", "0.0.0.0",
             "--ports", ports, "--names", names],
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.STDOUT)
        time.sleep(1.0)

    def stop_agents(self):
        if self.agent_proc and self.agent_proc.poll() is None:
            self.agent_proc.kill()                 # todos los agentes caen A LA VEZ
            self.agent_proc.wait()
        self.agent_proc = None

    def register_test_devices(self):
        c = self.conn()
        for name, port in zip(self.test_devices, self.agent_ports):
            c.post("/api/devices", {"name": name, "ip": self.agent_host, "snmp_port": port,
                                    "community": "public", "type": "lab-agent",
                                    "location": "PC de pruebas %s" % self.agent_host})
        c.close()

    def cleanup(self):
        self.stop_agents()
        try:
            c = self.conn()
            for name in self.test_devices:
                c.request("DELETE", "/api/devices/" + name)
            c.close()
        except OSError:
            pass

    # ============================================================== 1
    def s1(self, ev=None, port=None, clients=10, rounds=3, quiet=False):
        ev = ev or Evidence(self.ev_dir, 1, "Conexiones simultáneas (%d clientes)" % clients)
        port = port or self.port
        ops = ["/api/devices", "/api/status", "/api/incidents?limit=5", "/api/stats", "/api/ping"]
        results, lock = [], threading.Lock()
        barrier = threading.Barrier(clients)

        def client(i):
            rec = {"client": i, "ok": 0, "fail": 0, "lat": [], "conn_ids": set(), "handlers": set()}
            try:
                c = HTTPConnection(self.host, port, timeout=60).connect()
                rec["local_port"] = c.local_port
                barrier.wait(timeout=20)                 # arrancan todos juntos
                for _ in range(rounds):
                    for p in ops:
                        r = c.get(p)
                        rec["lat"].append(r.elapsed_ms)
                        rec["conn_ids"].add(r.headers.get("x-connection-id"))
                        rec["handlers"].add(r.headers.get("x-handled-by"))
                        rec["ok" if r.status == 200 else "fail"] += 1
                c.close()
            except Exception as exc:
                rec["error"] = str(exc)
            with lock:
                results.append(rec)

        t0 = time.perf_counter()
        th = [threading.Thread(target=client, args=(i,)) for i in range(clients)]
        for t in th:
            t.start()
        for t in th:
            t.join()
        total = time.perf_counter() - t0
        lat = [x for r in results for x in r["lat"]]
        ok = sum(r["ok"] for r in results)
        expected = clients * rounds * len(ops)
        if not quiet:
            for r in sorted(results, key=lambda r: r["client"]):
                ev.log("  cliente %2d puerto_local=%s ok=%d fallas=%d conexión_servidor=%s atendido_por=%s %s"
                       % (r["client"], r.get("local_port"), r["ok"], r["fail"], sorted(r["conn_ids"]),
                          sorted(r["handlers"]), r.get("error", "")))
        conn_ids = set().union(*[r["conn_ids"] for r in results])
        ev.check(ok == expected, "%d/%d solicitudes con 200 OK" % (ok, expected))
        ev.check(len(conn_ids) == clients, "%d conexiones distintas atendidas simultáneamente" % len(conn_ids))
        ev.log("  tiempo total=%.3fs  latencia media=%.2fms p95=%.2fms" % (
            total, statistics.mean(lat) if lat else 0, pct(lat, 95)))
        return {"total_s": total, "requests": ok, "expected": expected, "throughput_rps": ok / total if total else 0,
                "lat_mean_ms": statistics.mean(lat) if lat else 0, "lat_p95_ms": pct(lat, 95),
                "lat_max_ms": max(lat) if lat else 0, "evidence": ev}

    # ============================================================== 2
    def s2(self, ev=None, port=None, n=25, quiet=False):
        ev = ev or Evidence(self.ev_dir, 2, "%d solicitudes en una misma conexión" % n)
        port = port or self.port
        c = HTTPConnection(self.host, port, timeout=60).connect()
        lp = c.local_port
        paths = ["/api/ping", "/api/devices", "/api/status", "/api/incidents?limit=3", "/api/stats"]
        seqs, cids, lat, codes = [], set(), [], []
        t0 = time.perf_counter()
        for i in range(n):
            m = "GET"
            if i == 10:
                m = "POST"
                r = c.post("/api/incidents", {"description": "prueba escenario 2 (sin notificar)",
                                              "notify": False})
            elif i == 11:
                m = "HEAD"
                r = c.request("HEAD", "/api/devices")
            elif i == 12:
                m = "PUT"
                r = c.request("PUT", "/api/devices")        # método no permitido -> 405
            elif i == 13:
                r = c.get("/api/no-existe")                  # 404
            else:
                r = c.get(paths[i % len(paths)])
            seqs.append(int(r.headers.get("x-request-seq", "0")))
            cids.add(r.headers.get("x-connection-id"))
            lat.append(r.elapsed_ms)
            codes.append(r.status)
            if not quiet:
                ev.log("  #%02d %-6s -> HTTP %d  conn=%s seq=%s  %.2f ms" % (
                    i + 1, m, r.status, r.headers.get("x-connection-id"), r.headers.get("x-request-seq"), r.elapsed_ms))
        total = time.perf_counter() - t0
        same_port = c.local_port == lp
        c.close()
        ev.check(len(cids) == 1, "todas las respuestas vienen de la misma conexión del servidor %s" % cids)
        ev.check(same_port and c.reconnects == 0, "el cliente nunca reconectó (puerto local %d)" % lp)
        ev.check(seqs == list(range(1, n + 1)), "el servidor numeró las solicitudes 1..%d en la conexión" % n)
        ev.check(codes.count(201) == 1 and 405 in codes and 404 in codes,
                 "códigos esperados: 200, 201 (POST), 405 (PUT), 404 (recurso inexistente)")
        ev.log("  total=%.3fs  latencia media=%.2fms  p95=%.2fms" % (total, statistics.mean(lat), pct(lat, 95)))
        return {"total_s": total, "lat_mean_ms": statistics.mean(lat), "lat_p95_ms": pct(lat, 95),
                "lat_max_ms": max(lat), "evidence": ev}

    # ============================================================== 3
    def s3(self):
        ev = Evidence(self.ev_dir, 3, "Monitoreo simultáneo de varios dispositivos")
        self.start_agents()
        self.register_test_devices()
        ev.log("  Agentes SNMP temporales en %s puertos %s" % (self.agent_host, self.agent_ports))
        c = self.conn()
        before = {d["name"]: d["polls"] for d in c.get("/api/status").json()["devices"]}
        c.close()
        # 5 solicitudes de monitoreo simultáneas, cada una con un subconjunto (traslapado)
        subsets = [self.test_devices[i:] + self.test_devices[:i] for i in range(len(self.test_devices))]
        subsets = [s[:3] for s in subsets]
        expected = {d: sum(1 for s in subsets if d in s) for d in self.test_devices}
        out, lock = [], threading.Lock()
        barrier = threading.Barrier(len(subsets))

        def req(s):
            cc = self.conn()
            barrier.wait()
            r = cc.post("/api/monitor", {"devices": s})
            with lock:
                out.append((s, r.status, r.json(), r.elapsed_ms))
            cc.close()

        th = [threading.Thread(target=req, args=(s,)) for s in subsets]
        t0 = time.perf_counter()
        for t in th:
            t.start()
        for t in th:
            t.join()
        total = time.perf_counter() - t0
        for s, code, body, ms in out:
            ev.log("  POST /api/monitor %s -> HTTP %d en %.0f ms: %s" % (
                [x.split(".")[0] for x in s], code, ms,
                [(r["device"].split(".")[0], r["status"], r["response_ms"]) for r in body.get("results", [])]))
        c = self.conn()
        st = {d["name"]: d for d in c.get("/api/status").json()["devices"]}
        stats = c.get("/api/stats").json()
        c.close()
        ev.check(all(code == 200 for _, code, _, _ in out), "las %d solicitudes respondieron 200" % len(out))
        for d in self.test_devices:
            got = st[d]["polls"] - before.get(d, 0)
            ev.check(st[d]["status"] == "UP" and got >= expected[d],
                     "%s: estado=%s, sondeos registrados=%d (solicitados %d), ifaces=%d" % (
                         d, st[d]["status"], got, expected[d], len(st[d]["interfaces"])))
        slots = stats["sync"]["snmp_poll_slots"]
        ev.check(slots["peak"] <= slots["capacity"],
                 "semáforo de sondeos: pico=%d <= capacidad=%d" % (slots["peak"], slots["capacity"]))
        ev.log("  tiempo total %.2fs" % total)
        ev.save()

    # ============================================================== 4
    def s4(self):
        ev = Evidence(self.ev_dir, 4, "Generación concurrente de incidentes (caídas simultáneas)")
        self.start_agents()
        self.register_test_devices()
        c = self.conn()
        c.post("/api/monitor", {"devices": self.test_devices})       # asegurar estado UP
        last = c.get("/api/stats").json()["last_incident_id"]
        c.close()
        ev.log("  Último ID de incidente antes de la prueba: %d" % last)
        self.stop_agents()
        ev.log("  %d agentes detenidos simultáneamente (kill del proceso)" % len(self.test_devices))
        barrier = threading.Barrier(len(self.test_devices) * 2)

        def req(names):
            cc = self.conn()
            barrier.wait()
            cc.post("/api/monitor", {"devices": names})
            cc.close()

        # Cada dispositivo es sondeado por DOS solicitudes concurrentes: si la
        # transición UP->DOWN no fuera atómica, aparecerían incidentes duplicados.
        th = [threading.Thread(target=req, args=([d],)) for d in self.test_devices for _ in range(2)]
        for t in th:
            t.start()
        for t in th:
            t.join()
        c = self.conn()
        incs = [i for i in c.get("/api/incidents?since=%d" % last).json()["incidents"]
                if i["device"] in self.test_devices]
        down = [i for i in incs if i["type"] == "DEVICE_DOWN"]
        for i in down:
            ev.log("  %s %s %-22s ip=%s  %s" % (i["code"], i["timestamp"], i["device"], i["ip"], i["description"][:70]))
        ids = [i["id"] for i in incs]
        ev.check(len(down) == len(self.test_devices),
                 "%d incidentes DEVICE_DOWN para %d dispositivos caídos (sin pérdidas)" % (len(down), len(self.test_devices)))
        ev.check(sorted(set(i["device"] for i in down)) == sorted(self.test_devices),
                 "exactamente un incidente por dispositivo (sin duplicados pese a 2 sondeos concurrentes c/u)")
        ev.check(len(ids) == len(set(ids)), "IDs de incidente únicos: %s" % ids)
        ev.check(all(i["ip"] == self.agent_host for i in down), "cada incidente identifica nombre e IP")
        self.s4_incidents = [i["id"] for i in down]
        # Recuperación
        self.start_agents()
        c.post("/api/monitor", {"devices": self.test_devices})
        rec = [i for i in c.get("/api/incidents?since=%d&type=DEVICE_RECOVERED" % last).json()["incidents"]
               if i["device"] in self.test_devices]
        ev.check(len(rec) == len(self.test_devices), "%d incidentes DEVICE_RECOVERED al reactivar los agentes" % len(rec))
        c.close()
        ev.save()

    # ============================================================== 5
    def s5(self):
        ev = Evidence(self.ev_dir, 5, "Notificaciones SMTP ante incidentes")
        c = self.conn()
        ids = list(self.s4_incidents)
        if not ids:
            r = c.post("/api/incidents", {"device": None, "description": "Prueba de notificación SMTP (escenario 5)"})
            ids = [r.json()["id"]]
            ev.log("  Se creó el incidente manual %s para la prueba" % r.json()["code"])
        deadline = time.time() + 60
        while True:
            incs = {i["id"]: i for i in c.get("/api/incidents?transcript=1").json()["incidents"] if i["id"] in ids}
            if all(incs.get(x, {}).get("smtp_status") != "pending" and incs.get(x, {}).get("ftp_status") != "pending"
                   for x in ids) or time.time() > deadline:
                break
            time.sleep(1)
        for x in ids:
            i = incs.get(x, {})
            ev.check(i.get("smtp_status") == "sent", "%s (%s %s): smtp=%s ftp=%s reporte=%s" % (
                i.get("code"), i.get("type"), i.get("device"), i.get("smtp_status"), i.get("ftp_status"),
                i.get("report_file")))
        sample = incs.get(ids[0], {})
        ev.log("\n  Diálogo SMTP capturado del incidente %s:" % sample.get("code"))
        for line in sample.get("smtp_transcript", [])[:30]:
            ev.log("    " + line[:150])
        if self.a.mailbox and os.path.isdir(self.a.mailbox):
            codes = {incs[x]["code"] for x in ids if x in incs}
            found = set()
            for f in os.listdir(self.a.mailbox):
                with open(os.path.join(self.a.mailbox, f), encoding="utf-8", errors="replace") as fh:
                    for line in fh:
                        if line.startswith("X-NetMon-Incident:"):
                            found.add(line.split(":", 1)[1].strip())
            ev.check(codes <= found, "los %d correos están en el buzón del servidor SMTP (%s)" % (len(codes), self.a.mailbox))
        stats = c.get("/api/stats").json()
        ev.log("  Correos enviados por la plataforma: %d, fallidos: %d" % (stats["smtp"]["sent"], stats["smtp"]["failed"]))
        c.close()
        ev.save()

    # ============================================================== 6
    def s6(self):
        ev = Evidence(self.ev_dir, 6, "Transferencia de reportes por FTP con verificación")
        c = self.conn()
        r = c.post("/api/reports/generate")
        gen = r.json()
        ev.log("  POST /api/reports/generate -> HTTP %d %s" % (r.status, json.dumps(gen, ensure_ascii=False)))
        ev.check(r.status == 201 and gen["ftp_status"] == "stored", "reporte generado y almacenado (STOR) en FTP")
        fc = self.cfg["ftp"]
        ftp_host = self.a.ftp_host or (fc["host"] if fc["host"] not in ("127.0.0.1", "localhost") else self.host)
        f = FTPClient(ftp_host, int(fc["port"]), 15)
        f.connect()
        f.login(fc["user"], fc["password"])
        f.cwd(fc["remote_dir"])
        names = f.nlst()
        data = f.retrieve(gen["filename"])
        h_ftp = hashlib.sha256(data).hexdigest()
        ev.check(gen["filename"] in names, "el archivo aparece en el listado NLST del servidor FTP")
        ev.check(h_ftp == gen["sha256"], "RETR directo: SHA-256 descargado = original\n            %s\n            %s"
                 % (h_ftp, gen["sha256"]))
        # Carga de archivo de configuración
        cfg_bytes = json.dumps({"device": "router-core.escom.lab", "snmp_community": "public",
                                "generated": time.time(), "nonce": uuid.uuid4().hex}, indent=2).encode()
        cfg_name = "config_test_%d.json" % int(time.time())
        f.store(cfg_name, cfg_bytes)
        back = f.retrieve(cfg_name)
        ev.check(back == cfg_bytes and f.size(cfg_name) == len(cfg_bytes),
                 "STOR de archivo de configuración %s (%d bytes) y verificación byte a byte" % (cfg_name, len(cfg_bytes)))
        f.delete(cfg_name)
        f.quit()
        ev.log("\n  Diálogo FTP (canal de control):")
        for line in f.transcript[:40]:
            ev.log("    " + line)
        r2 = c.get("/api/reports/" + gen["filename"])
        h_http = hashlib.sha256(r2.body).hexdigest()
        ev.check(r2.status == 200 and h_http == gen["sha256"],
                 "GET /api/reports/<archivo> (plataforma descarga por FTP): SHA-256 coincide")
        r3 = c.get("/api/reports/no_existe.txt")
        ev.check(r3.status == 404, "reporte inexistente -> HTTP %d (FTP 550)" % r3.status)
        c.close()
        ev.save()

    # ============================================================== 7
    def s7(self):
        ev = Evidence(self.ev_dir, 7, "Resolución DNS (válidas y errores)")
        c = self.conn()
        cases = [("router-core.escom.lab", "A", 200), ("router-core.escom.lab", "AAAA", 200),
                 ("escom.lab", "MX", 200), ("srv-files.escom.lab", "MX", 200), ("www.escom.lab", "A", 200),
                 ("pc-01.escom.lab", "AAAA", 200), ("noexiste.escom.lab", "A", 404),
                 ("router-core.escom.lab", "XYZ", 400), ("", "A", 400)]
        if self.a.external:
            cases += [("google.com", "A", None), ("google.com", "AAAA", None), ("gmail.com", "MX", None),
                      ("dominio-que-no-existe-%d.com" % int(time.time()), "A", None)]
        for name, t, exp in cases:
            r = c.get("/api/dns?name=%s&type=%s&nocache=1" % (name, t))
            body = r.json()
            vals = body.get("values") if isinstance(body, dict) else None
            desc = "%s %-4s -> HTTP %d status=%s valores=%s" % (name or "(vacío)", t, r.status,
                                                                body.get("status", body.get("error")), vals)
            if exp is None:
                ev.log("  [INFO]  " + desc)
            else:
                ev.check(r.status == exp, desc)
        r = c.get("/api/dns/devices")
        for x in r.json()["results"]:
            ev.log("  dispositivo %-26s -> %s %s" % (x["device"], x["status"], x["ipv4"]))
        c.close()
        ev.save()

    # ============================================================== 8
    def s8(self):
        ev = Evidence(self.ev_dir, 8, "Desconexión inesperada de clientes")
        c = self.conn()
        before = c.get("/api/server").json()
        c.close()
        stop = threading.Event()
        res = {"ok": 0, "fail": 0}
        lock = threading.Lock()

        def normal():
            cc = self.conn()
            while not stop.is_set():
                try:
                    r = cc.get("/api/ping")
                    with lock:
                        res["ok" if r.status == 200 else "fail"] += 1
                except Exception:
                    with lock:
                        res["fail"] += 1
                    cc.close()
                    cc.connect()
                time.sleep(0.02)
            cc.close()

        th = [threading.Thread(target=normal) for _ in range(5)]
        for t in th:
            t.start()
        time.sleep(0.3)
        # (a) Encabezados a medias y cierre con RST
        s = socket.create_connection((self.host, self.port))
        s.sendall(b"GET /api/status HTTP/1.1\r\nHost: x\r\nX-Incompleto: ")
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        ev.log("  (a) cliente envió encabezados incompletos y cerró con RST")
        # (b) Cuerpo POST incompleto
        s = socket.create_connection((self.host, self.port))
        s.sendall(b"POST /api/incidents HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\n"
                  b"Content-Length: 500\r\n\r\n{\"description\": \"cor")
        time.sleep(0.2)
        s.close()
        ev.log("  (b) cliente anunció Content-Length=500, envió 20 bytes y cerró")
        # (c) Cerrar mientras el servidor procesa una operación lenta
        s = socket.create_connection((self.host, self.port))
        s.sendall(b"GET /api/test/sleep?ms=1500 HTTP/1.1\r\nHost: x\r\n\r\n")
        time.sleep(0.3)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        s.close()
        ev.log("  (c) cliente cerró durante una operación de 1.5 s en curso")
        # (d) Conexión que no envía nada
        s = socket.create_connection((self.host, self.port))
        s.close()
        ev.log("  (d) cliente se conectó y cerró sin enviar nada")
        time.sleep(2.0)
        stop.set()
        for t in th:
            t.join()
        c = self.conn()
        after = c.get("/api/server").json()
        r = c.get("/api/ping")
        c.close()
        ev.check(res["fail"] == 0 and res["ok"] > 0,
                 "5 clientes normales: %d solicitudes OK, %d fallas durante las desconexiones" % (res["ok"], res["fail"]))
        ev.check(r.status == 200, "el servidor sigue atendiendo nuevas conexiones (HTTP %d)" % r.status)
        mode = "A" if self.port == self.a.port_a else "B"
        b4 = [x for x in before["servers"] if x["mode"] == mode][0]
        af = [x for x in after["servers"] if x["mode"] == mode][0]
        ev.log("  desconexiones inesperadas detectadas por el servidor %s: %d -> %d" % (
            mode, b4["unexpected_disconnects"], af["unexpected_disconnects"]))
        ev.check(af["unexpected_disconnects"] > b4["unexpected_disconnects"], "el servidor registró las desconexiones sin terminar")
        ev.save()

    # ============================================================== 9
    def s9(self):
        ev = Evidence(self.ev_dir, 9, "Prueba de sincronización (accesos concurrentes)")
        run = uuid.uuid4().hex[:8]
        writers, per = 10, 20
        c = self.conn()
        cnt0, last0 = c.get("/api/stats").json()["incidents_total"], c.get("/api/stats").json()["last_incident_id"]
        c.close()
        barrier = threading.Barrier(writers + 5)
        errors = []
        lock = threading.Lock()
        stop = threading.Event()
        reads = {"n": 0, "inconsistent": 0}

        def writer(w):
            cc = self.conn()
            barrier.wait()
            for k in range(per):
                r = cc.post("/api/incidents", {"description": "sync-%s w%02d k%02d" % (run, w, k), "notify": False})
                if r.status != 201:
                    with lock:
                        errors.append(r.status)
            cc.close()

        def reader():
            cc = self.conn()
            barrier.wait()
            while not stop.is_set():
                s = cc.get("/api/stats").json()
                # Invariante: total de incidentes == último ID asignado (IDs consecutivos desde 1)
                with lock:
                    reads["n"] += 1
                    if s["incidents_total"] != s["last_incident_id"]:
                        reads["inconsistent"] += 1
                cc.get("/api/devices")
            cc.close()

        tw = [threading.Thread(target=writer, args=(w,)) for w in range(writers)]
        tr = [threading.Thread(target=reader) for _ in range(5)]
        t0 = time.perf_counter()
        for t in tw + tr:
            t.start()
        for t in tw:
            t.join()
        stop.set()
        for t in tr:
            t.join()
        elapsed = time.perf_counter() - t0
        c = self.conn()
        incs = c.get("/api/incidents?since=%d" % last0).json()["incidents"]
        mine = [i for i in incs if i["description"].startswith("sync-%s" % run)]
        ids = [i["id"] for i in incs]
        stats = c.get("/api/stats").json()
        c.close()
        ev.log("  %d hilos escritores x %d incidentes + 5 lectores concurrentes en %.2fs" % (writers, per, elapsed))
        ev.check(not errors, "todas las altas respondieron 201 Created")
        ev.check(len(mine) == writers * per, "incidentes registrados: %d de %d (sin pérdidas)" % (len(mine), writers * per))
        ev.check(len(set(i["id"] for i in mine)) == len(mine), "sin IDs duplicados")
        ev.check(ids == list(range(last0 + 1, last0 + 1 + len(ids))), "IDs consecutivos sin huecos (%d..%d)" % (
            last0 + 1, last0 + len(ids)))
        ev.check(len({i["description"] for i in mine}) == writers * per, "cada (hilo, k) aparece exactamente una vez")
        ev.check(stats["incidents_total"] == stats["last_incident_id"] == cnt0 + len(ids),
                 "estadísticas consistentes: total=%d último_id=%d" % (stats["incidents_total"], stats["last_incident_id"]))
        ev.check(reads["inconsistent"] == 0, "%d lecturas concurrentes, 0 vieron un estado intermedio" % reads["n"]
                 if reads["inconsistent"] == 0 else "%d de %d lecturas inconsistentes" % (reads["inconsistent"], reads["n"]))
        ev.log("  (Ver también tests/sync_demo.py: misma carga SIN Lock pierde incrementos y duplica IDs)")
        ev.save()

    # ============================================================== 10
    def s10(self):
        ev = Evidence(self.ev_dir, 10, "Comparación Modalidad A (hilos) vs Modalidad B (select)")
        table = {}
        for mode, port in (("A", self.a.port_a), ("B", self.a.port_b)):
            ev.log("\n--- Modalidad %s (puerto %d) ---" % (mode, port))
            row = {}
            sub = Evidence(self.ev_dir, 10, "tmp")
            sub.lines = []
            r1 = self.s1(ev=sub, port=port, clients=10, rounds=4, quiet=True)
            row["s1_10x20"] = {k: v for k, v in r1.items() if k != "evidence"}
            r2 = self.s2(ev=sub, port=port, n=25, quiet=True)
            row["s2_25seq"] = {k: v for k, v in r2.items() if k != "evidence"}
            # Carga mayor: 50 clientes x 20 solicitudes, midiendo hilos del servidor durante la carga
            peak = {"threads": 0}
            stop = threading.Event()

            def sampler():
                cc = HTTPConnection(self.host, port).connect()
                while not stop.is_set():
                    try:
                        peak["threads"] = max(peak["threads"], cc.get("/api/server").json()["threads_alive"])
                    except Exception:
                        pass
                    time.sleep(0.05)
                cc.close()
            ts = threading.Thread(target=sampler)
            ts.start()
            r3 = self.s1(ev=sub, port=port, clients=50, rounds=4, quiet=True)
            stop.set()
            ts.join()
            row["load_50x20"] = {k: v for k, v in r3.items() if k != "evidence"}
            row["load_50x20"]["server_threads_peak"] = peak["threads"]
            # Solicitudes lentas: 10 clientes piden 500 ms de procesamiento a la vez
            times = []
            lk = threading.Lock()
            bar = threading.Barrier(10)

            def slow():
                cc = HTTPConnection(self.host, port).connect()
                bar.wait()
                t0 = time.perf_counter()
                cc.get("/api/test/sleep?ms=500")
                with lk:
                    times.append(time.perf_counter() - t0)
                cc.close()
            t0 = time.perf_counter()
            th = [threading.Thread(target=slow) for _ in range(10)]
            for t in th:
                t.start()
            for t in th:
                t.join()
            row["slow_10x500ms"] = {"total_s": time.perf_counter() - t0, "max_s": max(times), "min_s": min(times)}
            table[mode] = row
            for k, v in row.items():
                ev.log("  %-14s %s" % (k, json.dumps({a: round(b, 3) if isinstance(b, float) else b for a, b in v.items()})))
            ev.check(r1["requests"] == r1["expected"] and r3["requests"] == r3["expected"],
                     "Modalidad %s: todas las solicitudes respondieron 200" % mode)
        c = self.conn()
        info = c.get("/api/server").json()
        c.close()
        ev.log("\n  Información de servidores tras la prueba:")
        for s in info["servers"]:
            ev.log("   " + json.dumps(s))
        ev.log("\n  RESUMEN                         A (hilos)     B (select)")
        for label, key, sub in [("10 clientes: rps", "s1_10x20", "throughput_rps"),
                                ("10 clientes: p95 ms", "s1_10x20", "lat_p95_ms"),
                                ("25 seq misma conexión: media ms", "s2_25seq", "lat_mean_ms"),
                                ("50 clientes: rps", "load_50x20", "throughput_rps"),
                                ("50 clientes: p95 ms", "load_50x20", "lat_p95_ms"),
                                ("50 clientes: hilos del proceso", "load_50x20", "server_threads_peak"),
                                ("10 lentas de 500 ms: total s", "slow_10x500ms", "total_s")]:
            ev.log("  %-32s %10.2f   %10.2f" % (label, table["A"][key][sub], table["B"][key][sub]))
        with open(os.path.join(self.ev_dir, "comparacion_AB.json"), "w") as fh:
            json.dump(table, fh, indent=2)
        ev.save()

    def run(self, only):
        try:
            for n in only:
                getattr(self, "s%d" % n)() if n not in (1, 2) else getattr(self, "s%d" % n)()["evidence"].save()
        finally:
            self.cleanup()


def main():
    cfg = load_config()["platform"]
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1", help="IP de la PC donde corre run_platform.py")
    ap.add_argument("--port-a", type=int, default=cfg["port_mode_a"])
    ap.add_argument("--port-b", type=int, default=cfg["port_mode_b"])
    ap.add_argument("--mode", choices=["A", "B"], default="A", help="modalidad para los escenarios 1-9")
    ap.add_argument("--only", default="1,2,3,4,5,6,7,8,9,10")
    ap.add_argument("--agents", type=int, default=5)
    ap.add_argument("--agent-base-port", type=int, default=17101)
    ap.add_argument("--agent-host", default=None, help="IP LAN de esta PC (auto)")
    ap.add_argument("--ftp-host", default=None)
    ap.add_argument("--mailbox", default=os.path.join(BASE, "lab_services", "mailbox"))
    ap.add_argument("--external", action="store_true", help="incluir consultas DNS a Internet")
    ap.add_argument("--evidence", default="evidence")
    a = ap.parse_args()
    Runner(a).run([int(x) for x in a.only.split(",") if x])


if __name__ == "__main__":
    main()
