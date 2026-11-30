"""Bitácora común. El nombre del hilo aparece en cada línea: sirve como
evidencia de concurrencia (qué hilo atendió qué solicitud)."""
import logging
import os
import sys

_FMT = "%(asctime)s.%(msecs)03d [%(levelname)-5s] [%(threadName)-18s] %(name)s: %(message)s"


def setup_logging(log_dir, level=logging.INFO, filename="platform.log"):
    os.makedirs(log_dir, exist_ok=True)
    root = logging.getLogger()
    root.setLevel(level)
    for h in list(root.handlers):
        root.removeHandler(h)
    fmt = logging.Formatter(_FMT, datefmt="%H:%M:%S")
    sh = logging.StreamHandler(sys.stdout)
    sh.setFormatter(fmt)
    fh = logging.FileHandler(os.path.join(log_dir, filename), encoding="utf-8")
    fh.setFormatter(fmt)
    root.addHandler(sh)
    root.addHandler(fh)


def get(name):
    return logging.getLogger(name)
