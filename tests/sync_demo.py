#!/usr/bin/env python3
"""Demostración local: ¿qué pasa si se ELIMINAN las primitivas de sincronización?

Ejecuta la misma carga concurrente dos veces: sin protección y con la
primitiva usada por la plataforma. Útil en la defensa individual.

  python tests/sync_demo.py
"""
import os
import sys
import threading
import time
from collections import deque

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from netmon.sync import ReadWriteLock  # noqa: E402

# Forzar cambios de contexto frecuentes para que las carreras se vean rápido
sys.setswitchinterval(1e-6)


def demo_incident_ids(use_lock, threads=8, per=2000):
    """Registro de incidentes: next_id += 1 + append (lectura-modificación-escritura)."""
    state = {"next_id": 1}
    incidents = []
    lock = threading.Lock()

    def worker():
        for _ in range(per):
            if use_lock:
                with lock:
                    i = state["next_id"]
                    time.sleep(0)            # punto de cambio de contexto
                    state["next_id"] = i + 1
                    incidents.append(i)
            else:
                i = state["next_id"]
                time.sleep(0)
                state["next_id"] = i + 1
                incidents.append(i)

    th = [threading.Thread(target=worker) for _ in range(threads)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    total = threads * per
    dup = len(incidents) - len(set(incidents))
    return total, len(set(incidents)), dup, state["next_id"] - 1


def demo_state_transition(use_lock, rounds=300):
    """Dos sondeos concurrentes ven el equipo UP y ambos lo marcan DOWN."""
    created = []
    rw = ReadWriteLock()
    for _ in range(rounds):
        st = {"status": "UP"}
        barrier = threading.Barrier(2)

        def poll():
            barrier.wait()
            if use_lock:
                with rw.write():
                    if st["status"] != "DOWN":
                        time.sleep(0)
                        st["status"] = "DOWN"
                        created.append(1)
            else:
                if st["status"] != "DOWN":
                    time.sleep(0)
                    st["status"] = "DOWN"
                    created.append(1)
        a, b = threading.Thread(target=poll), threading.Thread(target=poll)
        a.start(); b.start(); a.join(); b.join()
    return rounds, len(created)


def demo_queue(use_cond, items=3000, consumers=4):
    """Bus de incidentes: deque compartida + 4 consumidores. Sin Condition se
    necesita sondeo activo (CPU) y dos consumidores pueden chocar."""
    q = deque()
    cond = threading.Condition()
    got = []
    done = threading.Event()
    spins = {"n": 0}

    def consumer():
        while True:
            if use_cond:
                with cond:
                    cond.wait_for(lambda: q or done.is_set())
                    if not q:
                        return
                    got.append(q.popleft())
            else:
                if q:                                  # check-then-act sin candado
                    time.sleep(0)
                    try:
                        got.append(q.popleft())
                    except IndexError:
                        spins["n"] += 1                # otro consumidor lo tomó antes
                elif done.is_set():
                    return
                else:
                    spins["n"] += 1                    # espera activa
    th = [threading.Thread(target=consumer) for _ in range(consumers)]
    for t in th:
        t.start()
    for i in range(items):
        if use_cond:
            with cond:
                q.append(i)
                cond.notify()
        else:
            q.append(i)
    if use_cond:
        with cond:
            done.set()
            cond.notify_all()
    else:
        while q:
            time.sleep(0.001)
        done.set()
    for t in th:
        t.join()
    return items, len(got), len(set(got)), spins["n"]


def demo_semaphore(use_sem, tasks=20, limit=4):
    active = {"n": 0, "peak": 0}
    lock = threading.Lock()
    sem = threading.BoundedSemaphore(limit)

    def task():
        if use_sem:
            sem.acquire()
        with lock:
            active["n"] += 1
            active["peak"] = max(active["peak"], active["n"])
        time.sleep(0.05)                               # "consulta SNMP"
        with lock:
            active["n"] -= 1
        if use_sem:
            sem.release()
    th = [threading.Thread(target=task) for _ in range(tasks)]
    for t in th:
        t.start()
    for t in th:
        t.join()
    return active["peak"]


def main():
    print("1) Lock en el registro de incidentes (ID + append)")
    for use in (False, True):
        total, unique, dup, last = demo_incident_ids(use)
        print("   %-9s esperados=%d únicos=%d duplicados=%d último_id=%d" % (
            "CON Lock" if use else "SIN Lock", total, unique, dup, last))
    print("\n2) Candado de escritura en la transición UP->DOWN (check-then-act)")
    for use in (False, True):
        rounds, created = demo_state_transition(use)
        print("   %-9s caídas=%d incidentes creados=%d (duplicados=%d)" % (
            "CON RWLock" if use else "SIN RWLock", rounds, created, created - rounds))
    print("\n3) Condition en el bus de incidentes (productor/consumidor)")
    for use in (False, True):
        items, got, uniq, spins = demo_queue(use)
        print("   %-14s producidos=%d consumidos=%d únicos=%d vueltas_en_vacío=%d" % (
            "CON Condition" if use else "SIN Condition", items, got, uniq, spins))
    print("\n4) BoundedSemaphore(4) para sondeos SNMP simultáneos")
    for use in (False, True):
        print("   %-14s pico de sondeos simultáneos = %d" % ("CON Semaphore" if use else "SIN Semaphore",
                                                            demo_semaphore(use)))


if __name__ == "__main__":
    main()
