#!/usr/bin/env python3
"""Cliente FTP independiente (usa netmon.protocols.ftp_client, sin ftplib).
Muestra el diálogo del canal de control.

  python clients/ftp_cli.py --host 192.168.1.20 --port 2121 ls
  python clients/ftp_cli.py get reports/INC-000001_....txt
  python clients/ftp_cli.py put mi_config.json config/mi_config.json
"""
import argparse
import hashlib
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netmon.config import load_config  # noqa: E402
from netmon.protocols.ftp_client import FTPClient, FTPError  # noqa: E402


def main():
    cfg = load_config()["ftp"]
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default=cfg["host"])
    ap.add_argument("--port", type=int, default=cfg["port"])
    ap.add_argument("--user", default=cfg["user"])
    ap.add_argument("--password", default=cfg["password"])
    ap.add_argument("op", choices=["ls", "get", "put"])
    ap.add_argument("args", nargs="*")
    a = ap.parse_args()
    c = FTPClient(a.host, a.port)
    try:
        c.connect()
        c.login(a.user, a.password)
        print("PWD:", c.pwd())
        if a.op == "ls":
            for line in c.list_dir(a.args[0] if a.args else ""):
                print("  ", line)
        elif a.op == "get":
            data = c.retrieve(a.args[0])
            dest = a.args[1] if len(a.args) > 1 else os.path.basename(a.args[0])
            with open(dest, "wb") as fh:
                fh.write(data)
            print("Descargado %s (%d bytes) sha256=%s" % (dest, len(data), hashlib.sha256(data).hexdigest()))
        elif a.op == "put":
            with open(a.args[0], "rb") as fh:
                data = fh.read()
            remote = a.args[1] if len(a.args) > 1 else os.path.basename(a.args[0])
            c.store(remote, data)
            print("Subido %s (%d bytes); SIZE remoto=%s" % (remote, len(data), c.size(remote)))
    except (FTPError, OSError, ConnectionError) as exc:
        print("ERROR FTP:", exc)
    finally:
        c.quit()
        print("\n--- Diálogo del canal de control ---")
        print("\n".join(c.transcript))


if __name__ == "__main__":
    main()
