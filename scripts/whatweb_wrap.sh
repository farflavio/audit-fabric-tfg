#!/usr/bin/env bash
# Wrapper WhatWeb con salida JSON aislada por ejecución.
set -u
TARGET="${1:-}"
if [[ -z "$TARGET" ]]; then
  echo '{"status":"error","error":"URL requerida"}'
  exit 0
fi
if ! command -v whatweb >/dev/null 2>&1; then
  echo '{"status":"error","error":"WhatWeb no está instalado"}'
  exit 0
fi
OUT=$(mktemp)
ERR=$(mktemp)
trap 'rm -f "$OUT" "$ERR"' EXIT
whatweb --color=never --log-json="$OUT" "$TARGET" > /dev/null 2>"$ERR"
RC=$?
python3 - "$TARGET" "$RC" "$OUT" "$ERR" <<'PY'
import json
import sys
from pathlib import Path

target, rc, output_file, err_file = sys.argv[1:]
err = Path(err_file).read_text(errors="replace")[:900]
try:
    raw = Path(output_file).read_text(errors="replace").strip()
    data = json.loads(raw) if raw else []
    if isinstance(data, dict):
        data = [data]
    if not isinstance(data, list):
        raise ValueError("WhatWeb no devolvió una lista JSON")
    results = []
    for entry in data:
        if not isinstance(entry, dict):
            continue
        detected = []
        for name, info in (entry.get("plugins") or {}).items():
            if not isinstance(info, dict):
                continue
            detected.append({
                "name": name,
                "version": info.get("version", []),
                "string": info.get("string", [])[:100],
            })
        results.append({
            "target": entry.get("target", target),
            "http_status": entry.get("http_status", 0),
            "technologies": detected,
        })
    if int(rc) != 0:
        print(json.dumps({"status": "error", "target": target, "error": err or "WhatWeb falló", "returncode": int(rc)}))
    else:
        print(json.dumps({"status": "ok", "target": target, "results": results}, ensure_ascii=False))
except Exception as error:
    print(json.dumps({"status": "error", "target": target, "error": f"Salida WhatWeb no interpretable: {error}", "stderr": err}, ensure_ascii=False))
PY
