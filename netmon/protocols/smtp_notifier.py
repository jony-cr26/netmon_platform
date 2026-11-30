"""Notificaciones por correo con smtplib (permitido por el enunciado).

Intercambio SMTP (RFC 5321) que realiza smtplib y que se guarda como evidencia
en el incidente (campo smtp_transcript):

  S: 220 servidor ESMTP listo
  C: EHLO netmon                 -> S: 250-... extensiones (SIZE, 8BITMIME, AUTH...)
  [C: STARTTLS -> 220, y EHLO de nuevo]       (opcional, servidores reales)
  [C: AUTH PLAIN/LOGIN ... -> 235]            (opcional)
  C: MAIL FROM:<remitente>       -> S: 250 OK
  C: RCPT TO:<destinatario>      -> S: 250 OK   (uno por destinatario)
  C: DATA                        -> S: 354 terminar con <CRLF>.<CRLF>
  C: encabezados + cuerpo + "."  -> S: 250 OK id
  C: QUIT                        -> S: 221 adiós
"""
import smtplib
import socket
import ssl
import threading
from email.message import EmailMessage
from email.utils import formatdate, make_msgid


class _TranscriptSMTP(smtplib.SMTP):
    """Captura el diálogo cliente/servidor sin imprimirlo en consola."""

    def __init__(self, *a, **kw):
        self.transcript = []
        super().__init__(*a, **kw)

    def _print_debug(self, *args):          # gancho interno de smtplib
        line = " ".join(str(a) for a in args)
        self.transcript.append(line[:300])


class _TranscriptSMTP_SSL(smtplib.SMTP_SSL):
    def __init__(self, *a, **kw):
        self.transcript = []
        super().__init__(*a, **kw)

    def _print_debug(self, *args):
        self.transcript.append(" ".join(str(a) for a in args)[:300])


class SMTPNotifier:
    def __init__(self, cfg, log=None):
        self.cfg = cfg
        self.log = log
        self._lock = threading.Lock()
        self.sent = 0
        self.failed = 0

    def build_message(self, subject, body, extra_headers=None):
        msg = EmailMessage()
        msg["From"] = self.cfg["sender"]
        msg["To"] = ", ".join(self.cfg["recipients"])
        msg["Subject"] = subject
        msg["Date"] = formatdate(localtime=True)
        msg["Message-ID"] = make_msgid(domain="netmon.escom.lab")
        msg["X-Mailer"] = "NetMon Platform"
        for k, v in (extra_headers or {}).items():
            msg[k] = str(v)
        msg.set_content(body)
        return msg

    def send(self, subject, body, extra_headers=None):
        """Devuelve dict {ok, error, transcript}. No lanza excepciones."""
        msg = self.build_message(subject, body, extra_headers)
        cfg = self.cfg
        smtp = None
        try:
            if cfg.get("use_ssl"):
                smtp = _TranscriptSMTP_SSL(cfg["host"], int(cfg["port"]),
                                           timeout=cfg.get("timeout_s", 10),
                                           context=ssl.create_default_context())
            else:
                smtp = _TranscriptSMTP(cfg["host"], int(cfg["port"]),
                                       timeout=cfg.get("timeout_s", 10))
            smtp.set_debuglevel(1 if cfg.get("debug_transcript", True) else 0)
            smtp.ehlo("netmon")
            if cfg.get("starttls"):
                smtp.starttls(context=ssl.create_default_context())
                smtp.ehlo("netmon")
            if cfg.get("username"):
                smtp.login(cfg["username"], cfg["password"])
            refused = smtp.send_message(msg)
            smtp.quit()
            with self._lock:
                self.sent += 1
            return {"ok": not refused, "refused": refused, "error": None,
                    "transcript": smtp.transcript[-40:], "message_id": msg["Message-ID"]}
        except (smtplib.SMTPException, OSError, socket.timeout, ssl.SSLError) as exc:
            with self._lock:
                self.failed += 1
            tr = smtp.transcript[-40:] if smtp else []
            if smtp:
                try:
                    smtp.close()
                except Exception:
                    pass
            if self.log:
                self.log.warning("SMTP falló: %s", exc)
            return {"ok": False, "error": "%s: %s" % (type(exc).__name__, exc), "transcript": tr}
