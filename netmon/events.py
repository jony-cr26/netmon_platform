"""Bus de incidentes: patrón productor/consumidor con threading.Condition.

Productores: hilos del monitor SNMP (y manejadores HTTP) que detectan
incidentes. Consumidores: hilos despachadores que generan el reporte, envían
el correo SMTP y suben el reporte por FTP.

¿Por qué Condition y no un sondeo con sleep()? Un consumidor que hace
'while True: if cola: ...; sleep(1)' desperdicia CPU y agrega latencia. Con
Condition el consumidor se bloquea en wait() y se despierta EXACTAMENTE cuando
un productor hace notify(). Si se eliminara la Condition (y su Lock), dos
consumidores podrían sacar el mismo incidente de la deque o perderlo.
"""
import threading
from collections import deque


class IncidentBus:
    def __init__(self):
        self._cond = threading.Condition()
        self._queue = deque()
        self._closed = False
        self._in_progress = 0

    def publish(self, incident):
        with self._cond:
            if self._closed:
                return False
            self._queue.append(incident)
            self._cond.notify()            # despierta a UN consumidor
            return True

    def get(self, timeout=None):
        """Bloquea hasta que haya un incidente o el bus se cierre.
        Devuelve None cuando el bus está cerrado y vacío."""
        with self._cond:
            self._cond.wait_for(lambda: self._queue or self._closed, timeout=timeout)
            if self._queue:
                self._in_progress += 1
                return self._queue.popleft()
            return None

    def task_done(self):
        with self._cond:
            self._in_progress -= 1
            self._cond.notify_all()

    def close(self):
        with self._cond:
            self._closed = True
            self._cond.notify_all()        # despierta a TODOS para que terminen

    def drain(self, timeout):
        """Espera a que se procesen los incidentes pendientes (cierre ordenado)."""
        with self._cond:
            return self._cond.wait_for(lambda: not self._queue and self._in_progress == 0,
                                       timeout=timeout)

    def pending(self):
        with self._cond:
            return len(self._queue) + self._in_progress
