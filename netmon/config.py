"""Carga de configuración (config.json + devices.json)."""
import json
import os

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _read_json(path):
    with open(path, "r", encoding="utf-8") as fh:
        return json.load(fh)


def load_config(path=None):
    path = path or os.path.join(BASE_DIR, "config.json")
    cfg = _read_json(path)
    cfg.pop("_comentario", None)
    # Rutas relativas -> absolutas respecto a la carpeta del proyecto
    for key in ("data_dir", "log_dir"):
        p = cfg["platform"][key]
        if not os.path.isabs(p):
            cfg["platform"][key] = os.path.join(BASE_DIR, p)
    return cfg


def load_devices(path=None):
    path = path or os.path.join(BASE_DIR, "devices.json")
    if not os.path.exists(path):
        return []
    return _read_json(path).get("devices", [])
