"""Primitivas de sincronización de la plataforma.

Se usan las primitivas del módulo threading (Lock, Condition, BoundedSemaphore,
Event). Además se construye un candado lectores-escritores con Condition.

Resumen de uso (ver documento técnico, sección "Sincronización"):

  1. ReadWriteLock  -> registro de dispositivos y su estado (muchos lectores HTTP,
                       pocos escritores: monitor / alta de dispositivos).
  2. Lock (mutex)   -> historial de incidentes y generador de IDs, estadísticas,
                       caché DNS, conjunto de conexiones activas.
  3. BoundedSemaphore -> límite de sondeos SNMP simultáneos, de operaciones de
                       monitoreo solicitadas por HTTP y de transferencias FTP.
  4. Condition      -> bus de incidentes (productor/consumidor): los hilos
                       despachadores esperan hasta que hay incidentes nuevos.
  5. Event          -> cierre ordenado: todos los hilos consultan stop_event.
"""
import threading
import time
from contextlib import contextmanager


class ReadWriteLock:
    """Candado lectores-escritores con preferencia a escritores.

    - Varios lectores pueden estar dentro al mismo tiempo.
    - Un escritor entra solo cuando no hay lectores ni otro escritor.
    - Si hay escritores esperando, los lectores nuevos esperan (evita
      inanición del escritor, p.ej. el monitor no se queda sin poder
      actualizar el estado mientras llegan muchas consultas GET).
    """

    def __init__(self):
        self._cond = threading.Condition(threading.Lock())
        self._readers = 0
        self._writer = False
        self._writers_waiting = 0

    def acquire_read(self):
        with self._cond:
            while self._writer or self._writers_waiting > 0:
                self._cond.wait()
            self._readers += 1

    def release_read(self):
        with self._cond:
            self._readers -= 1
            if self._readers == 0:
                self._cond.notify_all()

    def acquire_write(self):
        with self._cond:
            self._writers_waiting += 1
            try:
                while self._writer or self._readers > 0:
                    self._cond.wait()
            finally:
                self._writers_waiting -= 1
            self._writer = True

    def release_write(self):
        with self._cond:
            self._writer = False
            self._cond.notify_all()

    @contextmanager
    def read(self):
        self.acquire_read()
        try:
            yield
        finally:
            self.release_read()

    @contextmanager
    def write(self):
        self.acquire_write()
        try:
            yield
        finally:
            self.release_write()


class ConcurrencyGauge:
    """Contador de operaciones en curso protegido con Lock. Registra el
    máximo observado: evidencia de que el semáforo limita la concurrencia."""

    def __init__(self):
        self._lock = threading.Lock()
        self.current = 0
        self.peak = 0

    @contextmanager
    def track(self):
        with self._lock:
            self.current += 1
            if self.current > self.peak:
                self.peak = self.current
        try:
            yield
        finally:
            with self._lock:
                self.current -= 1


class LimitedSlots:
    """Semáforo acotado + medidor. acquire(timeout) devuelve False si no hay
    lugar a tiempo (el servidor HTTP responde 503 en ese caso)."""

    def __init__(self, n, name):
        self.name = name
        self.capacity = n
        self._sem = threading.BoundedSemaphore(n)
        self.gauge = ConcurrencyGauge()

    def acquire(self, timeout=None):
        if timeout is None:
            return self._sem.acquire()
        return self._sem.acquire(timeout=timeout)

    def release(self):
        self._sem.release()

    @contextmanager
    def slot(self, timeout=None):
        ok = self.acquire(timeout)
        if not ok:
            raise TimeoutError("sin lugares disponibles en " + self.name)
        try:
            with self.gauge.track():
                yield
        finally:
            self.release()

    def snapshot(self):
        return {"capacity": self.capacity, "in_use": self.gauge.current, "peak": self.gauge.peak}


class AtomicCounter:
    def __init__(self, start=0):
        self._v = start
        self._lock = threading.Lock()

    def incr(self, n=1):
        with self._lock:
            self._v += n
            return self._v

    @property
    def value(self):
        with self._lock:
            return self._v


def now_ts():
    return time.time()
