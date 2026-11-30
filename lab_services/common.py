"""Utilidades compartidas por los servicios de laboratorio."""
import socket


def local_ip(probe="8.8.8.8"):
    """IP de la interfaz LAN que se usaría para salir hacia 'probe'.
    (connect() en UDP no envía paquetes: solo elige ruta/interfaz.)"""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect((probe, 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()
