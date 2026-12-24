#!/usr/bin/env bash
# Captura limitada de banners TCP, con estado de conexión explícito.
set -u
python3 - "${1:-}" "${2:-}" "${3:-5}" <<'PY'
import json
import socket
import sys

host, port_raw, timeout_raw = sys.argv[1:]
try:
    port = int(port_raw)
    timeout = max(1, min(float(timeout_raw), 12))
    if not host or not 1 <= port <= 65535:
        raise ValueError("Host o puerto inválido")
    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        try:
            data = sock.recv(2048)
        except socket.timeout:
            data = b""
    banner = data.decode("utf-8", errors="replace").strip()
    print(json.dumps({
        "status": "ok", "host": host, "port": port, "banner": banner,
        "length": len(banner), "connection": "established",
        "note": "Un banner vacío no equivale a servicio caído.",
    }, ensure_ascii=False))
except socket.timeout:
    print(json.dumps({"status": "timeout", "host": host, "port": port_raw,
                      "error": "Tiempo de conexión o lectura excedido"}, ensure_ascii=False))
except Exception as error:
    print(json.dumps({"status": "error", "host": host, "port": port_raw,
                      "error": str(error)[:300]}, ensure_ascii=False))
PY
