#!/usr/bin/env python3
"""Servidor FTP de laboratorio (sockets + hilos), subconjunto de RFC 959.

Comandos: USER PASS SYST FEAT PWD CWD CDUP TYPE MODE STRU PASV LIST NLST RETR
          STOR SIZE DELE MKD NOOP QUIT
Solo modo pasivo. Archivos confinados a --root.

En el salón también puede usarse FileZilla Server (Windows), vsftpd (Linux)
o pyftpdlib; el cliente de la plataforma funciona con cualquiera.

  python lab_services/ftp_server.py --port 2121 --user redes --password redes2026
"""
import argparse
import os
import socket
import sys
import threading
import time
from datetime import datetime

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from lab_services.common import local_ip  # noqa: E402


class FTPSession(threading.Thread):
    def __init__(self, server, conn, addr):
        super().__init__(daemon=True, name="ftp-%s:%d" % addr)
        self.srv, self.conn, self.addr = server, conn, addr
        self.cwd = "/"
        self.user = None
        self.authed = False
        self.binary = False
        self.pasv_sock = None
        self.rfile = conn.makefile("rb")

    def reply(self, code, text):
        line = "%d %s\r\n" % (code, text)
        self.conn.sendall(line.encode("utf-8"))
        self.srv.log("%s S> %s" % (self.addr[0], line.strip()))

    def reply_multi(self, code, lines):
        out = "".join("%d-%s\r\n" % (code, l) for l in lines[:-1]) + "%d %s\r\n" % (code, lines[-1])
        self.conn.sendall(out.encode("utf-8"))

    def real(self, path):
        p = path if path.startswith("/") else os.path.join(self.cwd, path)
        norm = os.path.normpath(p).replace("\\", "/")
        if not norm.startswith("/"):
            norm = "/" + norm
        full = os.path.abspath(os.path.join(self.srv.root, norm.lstrip("/")))
        if not (full == self.srv.root or full.startswith(self.srv.root + os.sep)):
            raise PermissionError("fuera de la raíz")
        return full, norm

    def run(self):
        try:
            self.reply(220, "NetMon Lab FTP listo")
            while True:
                raw = self.rfile.readline(4096)
                if not raw:
                    break
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                cmd, _, arg = line.partition(" ")
                cmd = cmd.upper()
                self.srv.log("%s C> %s" % (self.addr[0], "PASS ****" if cmd == "PASS" else line))
                if cmd not in ("USER", "PASS", "QUIT", "SYST", "FEAT", "NOOP") and not self.authed:
                    self.reply(530, "Inicie sesión con USER y PASS")
                    continue
                handler = getattr(self, "do_" + cmd, None)
                if handler is None:
                    self.reply(502, "Comando no implementado")
                    continue
                try:
                    if handler(arg) == "QUIT":
                        break
                except PermissionError:
                    self.reply(550, "Permiso denegado")
                except FileNotFoundError:
                    self.reply(550, "Archivo o directorio no encontrado")
                except (socket.timeout, ConnectionError, OSError) as exc:
                    self.reply(425, "Error en canal de datos: %s" % exc)
        except (ConnectionError, OSError):
            pass
        finally:
            for s in (self.pasv_sock, self.rfile, self.conn):
                try:
                    if s:
                        s.close()
                except OSError:
                    pass

    # ----------------------------------------------------------- comandos
    def do_USER(self, arg):
        self.user, self.authed = arg, False
        self.reply(331, "Usuario OK, se requiere contraseña")

    def do_PASS(self, arg):
        if self.user == self.srv.user and arg == self.srv.password:
            self.authed = True
            self.reply(230, "Sesión iniciada")
        else:
            time.sleep(0.5)
            self.reply(530, "Credenciales incorrectas")

    def do_QUIT(self, arg):
        self.reply(221, "Adiós")
        return "QUIT"

    def do_SYST(self, arg):
        self.reply(215, "UNIX Type: L8")

    def do_FEAT(self, arg):
        self.reply_multi(211, ["Extensiones:", " PASV", " SIZE", " UTF8", "Fin"])

    def do_NOOP(self, arg):
        self.reply(200, "OK")

    def do_PWD(self, arg):
        self.reply(257, '"%s" es el directorio actual' % self.cwd)

    def do_CWD(self, arg):
        full, norm = self.real(arg or "/")
        if not os.path.isdir(full):
            raise FileNotFoundError
        self.cwd = norm
        self.reply(250, "Directorio cambiado a %s" % norm)

    def do_CDUP(self, arg):
        return self.do_CWD("..")

    def do_MKD(self, arg):
        full, norm = self.real(arg)
        os.makedirs(full, exist_ok=True)
        self.reply(257, '"%s" creado' % norm)

    def do_TYPE(self, arg):
        t = arg.upper()[:1]
        if t not in ("A", "I"):
            return self.reply(504, "Tipo no soportado")
        self.binary = t == "I"
        self.reply(200, "Tipo establecido a %s" % t)

    def do_MODE(self, arg):
        self.reply(200 if arg.upper() == "S" else 504, "Modo stream")

    def do_STRU(self, arg):
        self.reply(200 if arg.upper() == "F" else 504, "Estructura archivo")

    def do_PASV(self, arg):
        if self.pasv_sock:
            self.pasv_sock.close()
        ip = self.srv.public_ip or self.conn.getsockname()[0]
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        for port in range(self.srv.pasv_min, self.srv.pasv_max + 1):
            try:
                s.bind((self.srv.bind_host, port))
                break
            except OSError:
                continue
        else:
            s.close()
            return self.reply(425, "No hay puertos pasivos libres")
        s.listen(1)
        s.settimeout(15)
        self.pasv_sock = s
        port = s.getsockname()[1]
        h = ip.split(".")
        self.reply(227, "Entering Passive Mode (%s,%s,%s,%s,%d,%d)" % (h[0], h[1], h[2], h[3],
                                                                      port // 256, port % 256))

    def _data_conn(self):
        if not self.pasv_sock:
            self.reply(425, "Use PASV primero")
            return None
        s = self.pasv_sock
        self.pasv_sock = None
        try:
            dc, _ = s.accept()
        finally:
            s.close()
        dc.settimeout(30)
        return dc

    def _listing(self, arg, names_only):
        path = arg if arg and not arg.startswith("-") else "."
        full, _ = self.real(path)
        if not os.path.exists(full):
            raise FileNotFoundError
        entries = sorted(os.listdir(full)) if os.path.isdir(full) else [os.path.basename(full)]
        base = full if os.path.isdir(full) else os.path.dirname(full)
        lines = []
        for e in entries:
            st = os.stat(os.path.join(base, e))
            if names_only:
                lines.append(e)
            else:
                kind = "d" if os.path.isdir(os.path.join(base, e)) else "-"
                mt = datetime.fromtimestamp(st.st_mtime).strftime("%b %d %H:%M")
                lines.append("%srw-r--r-- 1 ftp ftp %12d %s %s" % (kind, st.st_size, mt, e))
        return ("\r\n".join(lines) + ("\r\n" if lines else "")).encode("utf-8")

    def do_LIST(self, arg):
        payload = self._listing(arg, False)
        self._send_data(payload, "Listado")

    def do_NLST(self, arg):
        payload = self._listing(arg, True)
        self._send_data(payload, "Nombres")

    def _send_data(self, payload, what):
        dc = self._data_conn()
        if dc is None:
            return
        self.reply(150, "Abriendo canal de datos para %s" % what)
        try:
            dc.sendall(payload)
        finally:
            dc.close()
        self.reply(226, "Transferencia completa (%d bytes)" % len(payload))

    def do_RETR(self, arg):
        full, _ = self.real(arg)
        if not os.path.isfile(full):
            raise FileNotFoundError
        with open(full, "rb") as fh:
            payload = fh.read()
        self._send_data(payload, arg)

    def do_STOR(self, arg):
        full, _ = self.real(arg)
        dc = self._data_conn()
        if dc is None:
            return
        self.reply(150, "Listo para recibir %s" % arg)
        tmp = full + ".part"
        n = 0
        try:
            with open(tmp, "wb") as fh:
                while True:
                    b = dc.recv(65536)
                    if not b:
                        break
                    fh.write(b)
                    n += len(b)
            os.replace(tmp, full)
        finally:
            dc.close()
        self.reply(226, "Archivo recibido (%d bytes)" % n)

    def do_SIZE(self, arg):
        full, _ = self.real(arg)
        if not os.path.isfile(full):
            raise FileNotFoundError
        self.reply(213, str(os.path.getsize(full)))

    def do_DELE(self, arg):
        full, _ = self.real(arg)
        os.remove(full)
        self.reply(250, "Eliminado")


class FTPServer:
    def __init__(self, host, port, root, user, password, public_ip, pasv_range, verbose):
        self.bind_host, self.port = host, port
        self.root = os.path.abspath(root)
        os.makedirs(self.root, exist_ok=True)
        self.user, self.password = user, password
        self.public_ip = public_ip
        self.pasv_min, self.pasv_max = pasv_range
        self.verbose = verbose
        self._log_lock = threading.Lock()

    def log(self, msg):
        if self.verbose:
            with self._log_lock:
                print(datetime.now().strftime("%H:%M:%S"), msg, flush=True)

    def serve(self):
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((self.bind_host, self.port))
        ls.listen(64)
        ls.settimeout(1.0)
        print("FTP de laboratorio en %s:%d  raíz=%s  IP anunciada en PASV=%s  pasivos=%d-%d"
              % (self.bind_host, self.port, self.root, self.public_ip or "(la del socket)",
                 self.pasv_min, self.pasv_max), flush=True)
        try:
            while True:
                try:
                    conn, addr = ls.accept()
                except socket.timeout:
                    continue
                conn.settimeout(120)
                FTPSession(self, conn, addr).start()
        except KeyboardInterrupt:
            print("FTP detenido")
        finally:
            ls.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=2121)
    ap.add_argument("--root", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "ftp_root"))
    ap.add_argument("--user", default="redes")
    ap.add_argument("--password", default="redes2026")
    ap.add_argument("--public-ip", default=None,
                    help="IP que se anuncia en PASV (por defecto la IP local del socket de control)")
    ap.add_argument("--pasv-range", default="30000-30100")
    ap.add_argument("--quiet", action="store_true")
    a = ap.parse_args()
    lo, hi = (int(x) for x in a.pasv_range.split("-"))
    os.makedirs(os.path.join(a.root, "reports"), exist_ok=True)
    os.makedirs(os.path.join(a.root, "config"), exist_ok=True)
    FTPServer(a.host, a.port, a.root, a.user, a.password, a.public_ip, (lo, hi), not a.quiet).serve()


if __name__ == "__main__":
    main()
