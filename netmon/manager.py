r"""GESTOR PRINCIPAL: crea, conecta, arranca y detiene todos los componentes.

             +--------------------------- Gestor Principal ---------------------------+
  clientes   |  Servidor HTTP A (hilos)  \                                             |
  HTTP  ---> |                            > App (rutas) --> Registro central          |
             |  Servidor HTTP B (select) /        |            ^   |                  |
             |                                    v            |   v                  |
             |                         Monitor SNMP ----> IncidentBus ---> Despachador|
             |                           |  DNS                        SMTP  FTP      |
             +---------------------------|-------------------------------|-----|------+
                                         v                               v     v
                                  agentes SNMP / DNS             servidor SMTP / FTP
"""
import os
import signal
import threading
import time

from . import logger
from .config import load_config, load_devices
from .events import IncidentBus
from .incidents import IncidentDispatcher
from .monitor import MonitorService
from .protocols.dns_resolver import DNSResolver
from .protocols.ftp_client import FTPService
from .protocols.smtp_notifier import SMTPNotifier
from .protocols.snmp_client import SNMPClient
from .registry import CentralRegistry
from .servers.app import App
from .servers.server_select import SelectHTTPServer
from .servers.server_threaded import ThreadedHTTPServer
from .sync import LimitedSlots

log = logger.get("manager")


class PlatformManager:
    def __init__(self, cfg=None, devices=None, mode="both"):
        self.cfg = cfg or load_config()
        self.mode = mode.upper()
        pc = self.cfg["platform"]
        logger.setup_logging(pc["log_dir"])
        # EVENT: bandera única de cierre consultada por todos los hilos
        self.stop_event = threading.Event()

        self.registry = CentralRegistry(pc["data_dir"])
        self.registry.load_history()
        for d in (devices if devices is not None else load_devices()):
            self.registry.register_device(d)

        sc = self.cfg["snmp"]
        self.snmp = SNMPClient(sc["timeout_s"], sc["retries"],
                               on_request=lambda: self.registry.bump("snmp_requests"))
        dc = self.cfg["dns"]
        self.dns = DNSResolver(dc["servers"], dc["timeout_s"], dc["retries"], dc.get("cache_enabled", True))
        self.notifier = SMTPNotifier(self.cfg["smtp"], logger.get("smtp"))
        self.ftp_slots = LimitedSlots(int(self.cfg["ftp"]["max_concurrent_transfers"]), "ftp_transfers")
        self.ftp = FTPService(self.cfg["ftp"], self.ftp_slots, logger.get("ftp"))
        self.bus = IncidentBus()
        self.monitor = MonitorService(self.registry, self.snmp, self.dns, self.bus,
                                      self.cfg["monitor"], self.stop_event)
        self.dispatcher = IncidentDispatcher(self.registry, self.bus, self.notifier, self.ftp,
                                             pc["data_dir"])
        self.app = App(self)
        self.servers = []
        if self.mode in ("A", "BOTH"):
            self.servers.append(ThreadedHTTPServer(
                pc["bind_host"], int(pc["port_mode_a"]), self.app, self.registry, self.stop_event,
                int(pc["max_clients_mode_a"]), int(pc["idle_timeout_s"]), int(pc["max_request_bytes"])))
        if self.mode in ("B", "BOTH"):
            self.servers.append(SelectHTTPServer(
                pc["bind_host"], int(pc["port_mode_b"]), self.app, self.registry, self.stop_event,
                int(pc["worker_threads_mode_b"]), int(pc["idle_timeout_s"]), int(pc["max_request_bytes"])))

    def server_info(self):
        return {"servers": [s.info() for s in self.servers],
                "threads_alive": threading.active_count(),
                "thread_names_sample": sorted(t.name for t in threading.enumerate())[:40]}

    def start(self):
        self.dispatcher.start()
        for s in self.servers:
            s.start()
        self.monitor.start()
        log.info("Gestor Principal en marcha: %d dispositivos registrados, modo=%s",
                 len(self.registry.device_names()), self.mode)

    def serve_forever(self):
        def _handler(signum, frame):
            log.info("Señal %s recibida: iniciando cierre ordenado", signum)
            self.stop_event.set()
        signal.signal(signal.SIGINT, _handler)
        if hasattr(signal, "SIGTERM"):
            signal.signal(signal.SIGTERM, _handler)
        if hasattr(signal, "SIGBREAK"):                 # Ctrl+Break en Windows
            signal.signal(signal.SIGBREAK, _handler)
        last_save = time.monotonic()
        while not self.stop_event.wait(0.5):
            if time.monotonic() - last_save > 30:
                self._save()
                last_save = time.monotonic()
        self.shutdown()

    def _save(self):
        try:
            self.registry.save()
        except OSError as exc:
            log.warning("No se pudo guardar el registro: %s", exc)

    def shutdown(self):
        """Orden de cierre: (1) dejar de aceptar y terminar solicitudes HTTP,
        (2) detener el monitor, (3) despachar incidentes pendientes, (4) guardar."""
        self.stop_event.set()
        for s in self.servers:
            s.stop()
        self.monitor.stop()
        self.dispatcher.stop()
        self._save()
        log.info("Plataforma detenida correctamente")
