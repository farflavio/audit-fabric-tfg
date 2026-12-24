#!/usr/bin/env bash
# testssl por ejecución, sin colisión de archivos ni falso "ok".
set -u
TARGET="${1:-}"
if [[ -z "$TARGET" ]]; then
  echo '{"status":"error","error":"Target TLS requerido"}'
  exit 0
fi
if command -v testssl.sh >/dev/null 2>&1; then
  CMD=(testssl.sh)
elif [[ -x /opt/testssl.sh/testssl.sh ]]; then
  CMD=(/opt/testssl.sh/testssl.sh)
else
  echo '{"status":"error","error":"testssl.sh no instalado"}'
  exit 0
fi
JSONFILE=$(mktemp)
LOGFILE=$(mktemp)
trap 'rm -f "$JSONFILE" "$LOGFILE"' EXIT
rm -f "$JSONFILE"
"${CMD[@]}" --jsonfile-pretty "$JSONFILE" --warnings batch --fast "$TARGET" >"$LOGFILE" 2>&1
RC=$?

python3 - "$TARGET" "$RC" "$JSONFILE" "$LOGFILE" <<'PY'
import json
import sys
from pathlib import Path

target, rc, json_path, log_path = sys.argv[1:]
rc = int(rc)
json_output = Path(json_path).read_text(errors="replace") if Path(json_path).exists() else ""
log_output = Path(log_path).read_text(errors="replace")
items = []
parse_error = ""
if json_output.strip():
    try:
        data = json.loads(json_output)
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            items = data.get("scanResult", []) or data.get("results", []) or []
        if not isinstance(items, list):
            items = []
            parse_error = "Formato JSON inesperado"
    except (ValueError, TypeError) as exc:
        parse_error = str(exc)

findings = []
for item in items:
    if not isinstance(item, dict):
        continue
    severity = str(item.get("severity") or "").upper()
    if severity in {"HIGH", "CRITICAL", "MEDIUM", "LOW", "WARN"}:
        findings.append({
            "severity": {
                "CRITICAL": "critical", "HIGH": "high",
                "MEDIUM": "medium", "WARN": "medium", "LOW": "low",
            }[severity],
            "title": item.get("id") or item.get("ip") or "testssl finding",
            "detail": item.get("finding") or item.get("cve") or item.get("description") or str(item)[:300],
        })

status = "ok" if rc == 0 and not parse_error and bool(json_output.strip()) else "error"
if rc == 0 and not json_output.strip():
    parse_error = "La herramienta no generó salida JSON"
result = {
    "status": status, "target": target, "returncode": rc,
    "findings": findings[:80],
    "raw_output": log_output[:1200] if status != "ok" else "",
}
if status != "ok":
    result["error"] = parse_error or log_output.strip()[-700:] or "Resultado testssl incompleto"
print(json.dumps(result, ensure_ascii=False))
PY
