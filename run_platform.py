#!/usr/bin/env python3
"""Punto de entrada del Gestor Principal.

Uso:
  python run_platform.py                 # Modalidad A (8080) y B (8081) a la vez
  python run_platform.py --mode A        # solo hilos
  python run_platform.py --mode B        # solo select()
  python run_platform.py --config otra_config.json --devices otros.json
  python run_platform.py --no-periodic   # sin sondeo periódico (solo bajo demanda)
"""
import argparse
import sys

from netmon.config import load_config, load_devices
from netmon.manager import PlatformManager


def main():
    ap = argparse.ArgumentParser(description="NetMon - Gestor Principal")
    ap.add_argument("--mode", choices=["A", "B", "both", "a", "b", "BOTH"], default="both")
    ap.add_argument("--config")
    ap.add_argument("--devices")
    ap.add_argument("--no-periodic", action="store_true")
    ap.add_argument("--interval", type=float, help="intervalo de sondeo periódico (s)")
    args = ap.parse_args()
    cfg = load_config(args.config)
    if args.no_periodic:
        cfg["monitor"]["periodic_enabled"] = False
    if args.interval:
        cfg["monitor"]["interval_s"] = args.interval
    mgr = PlatformManager(cfg, load_devices(args.devices), mode=args.mode)
    try:
        mgr.start()
    except OSError as exc:
        print("No se pudo iniciar (¿puerto ocupado o sin permisos?): %s" % exc, file=sys.stderr)
        mgr.shutdown()
        sys.exit(1)
    pc = cfg["platform"]
    print("\n  Panel web:  http://<IP-de-esta-PC>:%s/  (A)   http://<IP-de-esta-PC>:%s/  (B)"
          % (pc["port_mode_a"], pc["port_mode_b"]))
    print("  Ctrl+C para cierre ordenado\n")
    mgr.serve_forever()


if __name__ == "__main__":
    main()
