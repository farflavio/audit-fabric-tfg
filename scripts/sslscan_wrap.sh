#!/usr/bin/env bash
# Valida estado real del escáner TLS y evita falsos resultados exitosos.
set -u
python3 - "${1:-}" <<'PY'
import json
import re
import subprocess
import sys

target = sys.argv[1]
if not target or target.startswith("-"):
    print(json.dumps({"status": "error", "error": "Target SSL no válido"}))
    sys.exit(0)
try:
    run = subprocess.run(
        ["sslscan", "--no-colour", target],
        capture_output=True, text=True, timeout=55,
    )
except subprocess.TimeoutExpired:
    print(json.dumps({
        "status": "timeout", "target": target,
        "error": "SSLScan superó el límite interno de 55s",
    }, ensure_ascii=False))
    sys.exit(0)
except Exception as error:
    print(json.dumps({"status": "error", "target": target, "error": str(error)}, ensure_ascii=False))
    sys.exit(0)

if run.returncode != 0:
    print(json.dumps({
        "status": "error", "target": target, "returncode": run.returncode,
        "error": run.stderr.strip()[:700] or "SSLScan finalizó con error",
        "raw": run.stdout[:1500],
    }, ensure_ascii=False))
    sys.exit(0)

result = {
    "target": target, "protocols": [], "ciphers": [],
    "vulnerabilities": [], "certificate": {},
}
for line in run.stdout.splitlines():
    l = line.strip()
    proto = re.search(r"(TLSv[\d.]+|SSLv[\d.]+)", l)
    if proto:
        disabled = "disabled" in l.lower()
        enabled = ("enabled" in l.lower() or "not disabled" in l.lower()) and not disabled
        result["protocols"].append({"protocol": proto.group(1), "enabled": enabled})
    for name in ("Heartbleed", "POODLE", "ROBOT", "DROWN"):
        if name.lower() in l.lower():
            negative = any(term in l.lower() for term in ("not vulnerable", "not affected", "not detected"))
            positive = ("vulnerable" in l.lower()) and not negative
            result["vulnerabilities"].append({"name": name, "vulnerable": positive})
    for key, field in (
        ("Subject:", "subject"), ("Issuer:", "issuer"),
        ("Signature Algorithm:", "signature_alg"),
        ("Not valid before:", "not_before"), ("Not valid after:", "not_after"),
    ):
        if key in l:
            result["certificate"][field] = l.split(key, 1)[-1].strip()
result["raw"] = run.stdout[:3000]
print(json.dumps({"status": "ok", "results": result}, ensure_ascii=False))
PY
