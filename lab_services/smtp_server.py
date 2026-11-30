#!/usr/bin/env python3
"""Servidor SMTP de laboratorio (sumidero): recibe correos y los guarda en
--mailbox como archivos .eml. Implementado con sockets e hilos.

Comandos: HELO EHLO MAIL RCPT DATA RSET NOOP VRFY QUIT AUTH(PLAIN/LOGIN, acepta todo)
En el salón también puede usarse un servidor real (Gmail con contraseña de
aplicación por el puerto 587 + STARTTLS) configurándolo en config.json.

  python lab_services/smtp_server.py --port 2525
"""
import argparse
import os
import socket
import threading
import time
from datetime import datetime


class SMTPSession(threading.Thread):
    def __init__(self, srv, conn, addr):
        super().__init__(daemon=True, name="smtp-%s:%d" % addr)
        self.srv, self.conn, self.addr = srv, conn, addr
        self.rfile = conn.makefile("rb")
        self.reset()

    def reset(self):
        self.mail_from = None
        self.rcpts = []

    def send(self, line):
        self.conn.sendall((line + "\r\n").encode("utf-8"))
        self.srv.log("%s S> %s" % (self.addr[0], line))

    def run(self):
        try:
            self.send("220 lab-smtp.escom.lab ESMTP NetMon Lab listo")
            while True:
                raw = self.rfile.readline(4096)
                if not raw:
                    break
                line = raw.decode("utf-8", "replace").rstrip("\r\n")
                self.srv.log("%s C> %s" % (self.addr[0], line))
                verb, _, arg = line.partition(" ")
                verb = verb.upper()
                if verb == "HELO":
                    self.send("250 lab-smtp.escom.lab hola %s" % arg)
                elif verb == "EHLO":
                    for l in ("250-lab-smtp.escom.lab hola %s" % arg, "250-SIZE 10485760",
                              "250-8BITMIME", "250-AUTH PLAIN LOGIN", "250 HELP"):
                        self.send(l)
                elif verb == "AUTH":
                    mech = arg.split(" ")[0].upper()
                    if mech == "LOGIN":
                        self.send("334 VXNlcm5hbWU6")
                        self.rfile.readline()
                        self.send("334 UGFzc3dvcmQ6")
                        self.rfile.readline()
                    self.send("235 Autenticación aceptada")
                elif verb == "MAIL":
                    # "FROM:<a@b> SIZE=123" -> "<a@b>" (los parámetros ESMTP se ignoran)
                    self.mail_from = arg.split(":", 1)[-1].strip().split(" ")[0]
                    self.rcpts = []
                    self.send("250 OK remitente %s" % self.mail_from)
                elif verb == "RCPT":
                    if not self.mail_from:
                        self.send("503 Primero MAIL FROM")
                        continue
                    self.rcpts.append(arg.split(":", 1)[-1].strip().split(" ")[0])
                    self.send("250 OK destinatario")
                elif verb == "DATA":
                    if not self.rcpts:
                        self.send("503 Se requiere RCPT TO")
                        continue
                    self.send("354 Escriba el mensaje; termine con <CRLF>.<CRLF>")
                    lines = []
                    while True:
                        l = self.rfile.readline(1 << 20)
                        if not l:
                            raise ConnectionError("cliente cerró durante DATA")
                        if l in (b".\r\n", b".\n"):
                            break
                        if l.startswith(b".."):      # transparencia (dot-stuffing)
                            l = l[1:]
                        lines.append(l)
                    msg_id = self.srv.store(self.mail_from, self.rcpts, b"".join(lines))
                    self.send("250 OK mensaje encolado como %s" % msg_id)
                    self.reset()
                elif verb == "RSET":
                    self.reset()
                    self.send("250 OK")
                elif verb == "NOOP":
                    self.send("250 OK")
                elif verb == "VRFY":
                    self.send("252 No se verifica, pero se intentará la entrega")
                elif verb == "QUIT":
                    self.send("221 Adiós")
                    break
                else:
                    self.send("502 Comando no implementado")
        except (ConnectionError, OSError) as exc:
            self.srv.log("%s conexión terminada: %s" % (self.addr[0], exc))
        finally:
            try:
                self.rfile.close()
                self.conn.close()
            except OSError:
                pass


class SMTPServer:
    def __init__(self, host, port, mailbox, verbose):
        self.host, self.port = host, port
        self.mailbox = os.path.abspath(mailbox)
        os.makedirs(self.mailbox, exist_ok=True)
        self.verbose = verbose
        self._lock = threading.Lock()
        self._count = 0

    def log(self, msg):
        if self.verbose:
            with self._lock:
                print(datetime.now().strftime("%H:%M:%S"), msg, flush=True)

    def store(self, mfrom, rcpts, data):
        with self._lock:                      # contador compartido entre sesiones
            self._count += 1
            n = self._count
        mid = "%s-%04d" % (datetime.now().strftime("%Y%m%d%H%M%S"), n)
        path = os.path.join(self.mailbox, mid + ".eml")
        with open(path, "wb") as fh:
            fh.write(("X-Lab-Envelope-From: %s\r\nX-Lab-Envelope-To: %s\r\n" %
                      (mfrom, ", ".join(rcpts))).encode("utf-8"))
            fh.write(data)
        subject = next((l for l in data.decode("utf-8", "replace").splitlines()
                        if l.lower().startswith("subject:")), "Subject: ?")
        print("[CORREO %s] de %s para %s | %s" % (mid, mfrom, ", ".join(rcpts), subject), flush=True)
        return mid

    def serve(self):
        ls = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        ls.bind((self.host, self.port))
        ls.listen(64)
        ls.settimeout(1.0)
        print("SMTP de laboratorio en %s:%d  buzón=%s" % (self.host, self.port, self.mailbox), flush=True)
        try:
            while True:
                try:
                    conn, addr = ls.accept()
                except socket.timeout:
                    continue
                conn.settimeout(60)
                SMTPSession(self, conn, addr).start()
        except KeyboardInterrupt:
            print("SMTP detenido")
        finally:
            ls.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="0.0.0.0")
    ap.add_argument("--port", type=int, default=2525)
    ap.add_argument("--mailbox", default=os.path.join(os.path.dirname(os.path.abspath(__file__)), "mailbox"))
    ap.add_argument("--verbose", action="store_true", help="mostrar todo el diálogo SMTP")
    a = ap.parse_args()
    SMTPServer(a.host, a.port, a.mailbox, a.verbose).serve()


if __name__ == "__main__":
    main()
