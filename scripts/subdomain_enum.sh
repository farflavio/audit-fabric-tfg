#!/usr/bin/env bash
# Enumeración DNS pasiva y limitada, datos por stdin/argv (sin interpolación en Python).
set -u
python3 - "${1:-}" <<'PY'
import json
import re
import subprocess
import sys

domain = sys.argv[1].strip().lower().strip(".")
if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,252}", domain) or "." not in domain:
    print(json.dumps({"status": "error", "error": "Dominio no válido"}))
    sys.exit(0)
errors, passive_names = [], set()

def command(args, budget):
    try:
        proc = subprocess.run(args, capture_output=True, text=True, timeout=budget)
        if proc.returncode:
            return None, (proc.stderr.strip() or f"código {proc.returncode}")[:150]
        return proc.stdout, None
    except Exception as error:
        return None, str(error)[:150]

out, err = command(["subfinder", "-d", domain, "-silent"], 48)
if err:
    errors.append(f"subfinder: {err}")
for name in (out or "").splitlines():
    name = name.strip().lower().strip(".")
    if name == domain or name.endswith("." + domain):
        passive_names.add(name)

# Los nombres generados por diccionario NO son activos descubiertos por sí mismos.
# Sólo incorporarlos si DNS devuelve una dirección IP real.
import ipaddress
candidates = {
    prefix + "." + domain
    for prefix in ("www", "mail", "api", "vpn", "remote", "portal", "autodiscover", "owa", "dev", "test")
}
results = []
for name in sorted(passive_names | candidates)[:500]:
    out, err = command(["dig", "+time=2", "+tries=1", "+short", name], 4)
    if err:
        errors.append(f"DNS {name}: {err}")
    ips = []
    for row in (out or "").splitlines():
        try:
            ips.append(str(ipaddress.ip_address(row.strip())))
        except ValueError:
            continue
    if ips or name in passive_names:
        results.append({
            "subdomain": name, "ips": sorted(set(ips)), "resolved": bool(ips),
            "source": "subfinder" if name in passive_names else "dns_confirmed",
        })
status = "partial" if errors and results else "error" if errors else "ok"
print(json.dumps({
    "status": status, "domain": domain, "total": len(results),
    "resolved": sum(item["resolved"] for item in results), "subdomains": results,
    "tested_candidates": len(candidates),
    "errors": errors[:12], "source": "subfinder y resoluciones DNS selectivas",
    "limitations": "Sólo se registran subdominios observados pasivamente o con DNS confirmado",
}, ensure_ascii=False))
PY
