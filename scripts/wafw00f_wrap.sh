#!/usr/bin/env bash
# Detecta señales de WAF con estados de herramienta y salida verificables.
set -u
python3 - "${1:-}" <<'PY'
import json
import subprocess
import sys

target = sys.argv[1]
if not target or target.startswith("-"):
    print(json.dumps({"status": "error", "error": "URL objetivo inválida"}))
    sys.exit(0)
try:
    result = subprocess.run(
        ["wafw00f", target, "-o", "-", "-f", "json"],
        capture_output=True, text=True, timeout=35,
    )
    if result.returncode:
        print(json.dumps({
            "status": "error", "target": target, "returncode": result.returncode,
            "error": result.stderr.strip()[:900] or "Wafw00f no completó el escaneo",
            "raw": result.stdout[:1000],
        }, ensure_ascii=False))
    else:
        try:
            raw = json.loads(result.stdout) if result.stdout.strip() else []
            items = raw.get("results", [raw]) if isinstance(raw, dict) else raw
            if not isinstance(items, list):
                raise ValueError("No se obtuvo una lista de resultados")
            print(json.dumps({
                "status": "ok", "target": target, "results": items,
                "waf_detected": any(
                    bool(item.get("detected") or item.get("firewall"))
                    for item in items if isinstance(item, dict)
                ),
                "raw": result.stdout[:1000],
            }, ensure_ascii=False))
        except (ValueError, TypeError) as error:
            print(json.dumps({
                "status": "error", "target": target,
                "error": f"Salida Wafw00f no interpretable: {error}",
                "raw": result.stdout[:1000],
            }, ensure_ascii=False))
except subprocess.TimeoutExpired:
    print(json.dumps({"status": "timeout", "target": target, "error": "Wafw00f excedió 35s"}, ensure_ascii=False))
except Exception as error:
    print(json.dumps({"status": "error", "target": target, "error": str(error)[:350]}, ensure_ascii=False))
PY
