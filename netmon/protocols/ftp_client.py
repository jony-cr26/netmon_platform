"""Cliente FTP implementado directamente con sockets (RFC 959) — SIN ftplib.

Dos conexiones TCP:
  * Canal de CONTROL (puerto 21 o el configurado): comandos en texto ASCII
    terminados en CRLF y respuestas "NNN texto". Una respuesta multilínea
    empieza con "NNN-" y termina con una línea "NNN " (mismo código + espacio).
  * Canal de DATOS en MODO PASIVO: el cliente envía PASV, el servidor contesta
    "227 Entering Passive Mode (h1,h2,h3,h4,p1,p2)"; el cliente abre una nueva
    conexión TCP a h1.h2.h3.h4 : p1*256+p2. Por ella viajan listados y archivos.
    Se cierra al terminar cada transferencia (fin de archivo = cierre).

Códigos: 1xx preliminar, 2xx éxito, 3xx falta información (p.ej. 331 pide
PASS), 4xx error transitorio, 5xx error permanente.
"""
import hashlib
import os
import re
import socket
import time

CRLF = b"\r\n"
_PASV_RE = re.compile(r"(\d+),(\d+),(\d+),(\d+),(\d+),(\d+)")


class FTPError(Exception):
    def __init__(self, code, text):
        super().__init__("%s %s" % (code, text))
        self.code = code
        self.text = text


class FTPClient:
    def __init__(self, host, port=21, timeout=10, log=None):
        self.host = host
        self.port = port
        self.timeout = timeout
        self.ctrl = None
        self._rfile = None
        self.transcript = []          # evidencia del diálogo de control
        self._log = log

    # ----------------------------------------------------------- canal control
    def _record(self, direction, line):
        if direction == "C>" and line.upper().startswith("PASS "):
            line = "PASS ********"
        self.transcript.append("%s %s" % (direction, line))
        if self._log:
            self._log.debug("FTP %s %s", direction, line)

    def connect(self):
        self.ctrl = socket.create_connection((self.host, self.port), timeout=self.timeout)
        self._rfile = self.ctrl.makefile("rb")
        code, text = self.read_reply()
        if code != 220:
            raise FTPError(code, text)
        return code, text

    def _readline(self):
        line = self._rfile.readline(8192)
        if not line:
            raise ConnectionError("el servidor FTP cerró el canal de control")
        return line.rstrip(b"\r\n").decode("utf-8", "replace")

    def read_reply(self):
        line = self._readline()
        self._record("S<", line)
        if len(line) < 3 or not line[:3].isdigit():
            raise FTPError(0, "respuesta inválida: %r" % line)
        code = int(line[:3])
        lines = [line[4:]]
        if line[3:4] == "-":                       # respuesta multilínea
            end = line[:3] + " "
            while True:
                nxt = self._readline()
                self._record("S<", nxt)
                if nxt.startswith(end):
                    lines.append(nxt[4:])
                    break
                lines.append(nxt)
        return code, "\n".join(lines)

    def send_cmd(self, cmd):
        self._record("C>", cmd)
        self.ctrl.sendall(cmd.encode("utf-8") + CRLF)
        return self.read_reply()

    def expect(self, cmd, *ok_codes):
        code, text = self.send_cmd(cmd)
        if code not in ok_codes:
            raise FTPError(code, text)
        return code, text

    # ---------------------------------------------------------- autenticación
    def login(self, user, password):
        code, text = self.send_cmd("USER " + user)
        if code == 331:                            # usuario OK, falta contraseña
            code, text = self.send_cmd("PASS " + password)
        if code != 230:
            raise FTPError(code, text)
        return code, text

    def set_binary(self):
        return self.expect("TYPE I", 200)          # modo de transferencia: imagen/binario

    def set_ascii(self):
        return self.expect("TYPE A", 200)

    def pwd(self):
        code, text = self.expect("PWD", 257)
        m = re.search(r'"(.*)"', text)
        return m.group(1) if m else text

    def cwd(self, path):
        return self.expect("CWD " + path, 250)

    def mkd(self, path):
        return self.send_cmd("MKD " + path)

    def size(self, name):
        code, text = self.send_cmd("SIZE " + name)
        return int(text.strip()) if code == 213 else None

    def delete(self, name):
        return self.expect("DELE " + name, 250)

    def noop(self):
        return self.expect("NOOP", 200)

    def quit(self):
        try:
            if self.ctrl:
                self.send_cmd("QUIT")
        except (OSError, FTPError, ConnectionError):
            pass
        finally:
            self.close()

    def close(self):
        for obj in (self._rfile, self.ctrl):
            try:
                if obj:
                    obj.close()
            except OSError:
                pass
        self.ctrl = self._rfile = None

    # ----------------------------------------------------------- canal datos
    def _pasv(self):
        code, text = self.expect("PASV", 227)
        m = _PASV_RE.search(text)
        if not m:
            raise FTPError(code, "no se pudo interpretar la respuesta PASV: " + text)
        h1, h2, h3, h4, p1, p2 = (int(x) for x in m.groups())
        host = "%d.%d.%d.%d" % (h1, h2, h3, h4)
        port = p1 * 256 + p2
        # Si el servidor anuncia 0.0.0.0 o una IP inalcanzable (NAT), usar la del control
        if host in ("0.0.0.0", "127.0.0.1") and self.host not in ("127.0.0.1", "localhost"):
            host = self.host
        return host, port

    def _open_data(self, cmd):
        """PASV -> conectar canal de datos -> enviar comando -> esperar 150/125."""
        host, port = self._pasv()
        data = socket.create_connection((host, port), timeout=self.timeout)
        try:
            code, text = self.send_cmd(cmd)
            if code not in (125, 150):
                raise FTPError(code, text)
        except Exception:
            data.close()
            raise
        return data

    def _finish_transfer(self):
        code, text = self.read_reply()             # 226 Transfer complete
        if code not in (226, 250):
            raise FTPError(code, text)
        return code, text

    def list_dir(self, path=""):
        self.set_ascii()
        data = self._open_data(("LIST " + path).strip())
        chunks = []
        try:
            while True:
                b = data.recv(65536)
                if not b:
                    break
                chunks.append(b)
        finally:
            data.close()
        self._finish_transfer()
        return b"".join(chunks).decode("utf-8", "replace").splitlines()

    def nlst(self, path=""):
        self.set_ascii()
        data = self._open_data(("NLST " + path).strip())
        chunks = []
        try:
            while True:
                b = data.recv(65536)
                if not b:
                    break
                chunks.append(b)
        finally:
            data.close()
        self._finish_transfer()
        names = b"".join(chunks).decode("utf-8", "replace").splitlines()
        return [os.path.basename(n.strip()) for n in names if n.strip()]

    def retrieve(self, remote_name):
        """RETR: descarga y devuelve los bytes del archivo."""
        self.set_binary()
        data = self._open_data("RETR " + remote_name)
        chunks = []
        try:
            while True:
                b = data.recv(65536)
                if not b:
                    break
                chunks.append(b)
        finally:
            data.close()
        self._finish_transfer()
        return b"".join(chunks)

    def store(self, remote_name, payload):
        """STOR: sube bytes. El fin de archivo se indica cerrando el canal de datos."""
        self.set_binary()
        data = self._open_data("STOR " + remote_name)
        try:
            data.sendall(payload)
            try:
                data.shutdown(socket.SHUT_WR)
            except OSError:
                pass
        finally:
            data.close()
        return self._finish_transfer()


# -------------------------------------------------------- operaciones de alto nivel
class FTPService:
    """Envoltura usada por la plataforma: abre sesión, opera y cierra. Cada
    operación usa su propia conexión (FTPClient no es seguro entre hilos) y
    se limita con un semáforo (máximo de transferencias simultáneas)."""

    def __init__(self, cfg, slots, log=None):
        self.cfg = cfg
        self.slots = slots
        self.log = log

    def _session(self):
        c = FTPClient(self.cfg["host"], int(self.cfg["port"]), self.cfg.get("timeout_s", 10), self.log)
        c.connect()
        c.login(self.cfg["user"], self.cfg["password"])
        rd = self.cfg.get("remote_dir", "/")
        if rd and rd != "/":
            try:
                c.cwd(rd)
            except FTPError:
                c.mkd(rd)
                c.cwd(rd)
        return c

    def upload(self, name, payload, timeout=30):
        with self.slots.slot(timeout=timeout):
            c = self._session()
            try:
                t0 = time.monotonic()
                c.store(name, payload)
                remote_size = c.size(name)
                return {"ok": remote_size == len(payload), "remote_size": remote_size,
                        "local_size": len(payload),
                        "sha256": hashlib.sha256(payload).hexdigest(),
                        "elapsed_ms": round((time.monotonic() - t0) * 1000, 2),
                        "transcript": list(c.transcript)}
            finally:
                c.quit()

    def download(self, name, timeout=30):
        with self.slots.slot(timeout=timeout):
            c = self._session()
            try:
                data = c.retrieve(name)
                return data, list(c.transcript)
            finally:
                c.quit()

    def listing(self, timeout=30):
        with self.slots.slot(timeout=timeout):
            c = self._session()
            try:
                return c.list_dir(), c.nlst(), list(c.transcript)
            finally:
                c.quit()
