#!/usr/bin/env bash
# Certificados públicos en crt.sh, con TLS validado y salida JSON.
set -u
python3 - "${1:-}" <<'PY'
import json
import re
import sys
import urllib.error
import urllib.parse
import urllib.request

domain = sys.argv[1].strip().lower().strip(".")
if not re.fullmatch(r"[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?", domain) or "." not in domain:
    print(json.dumps({"status": "error", "error": "Dominio inválido"}))
    sys.exit(0)
try:
    query = urllib.parse.quote("%." + domain, safe="")
    request = urllib.request.Request(
        f"https://crt.sh/?q={query}&output=json",
        headers={"User-Agent": "AuditFabric/1.0"},
    )
    # urllib utiliza el contexto TLS verificado del sistema.
    with urllib.request.urlopen(request, timeout=15) as response:
        data = json.loads(response.read(4_000_000).decode("utf-8"))
    if not isinstance(data, list):
        raise ValueError("Respuesta inesperada de crt.sh")
    seen = set()
    entries = []
    for cert in data:
        for name in str(cert.get("name_value", "")).splitlines():
            name = name.strip().lower().lstrip("*.")
            if not name or name in seen or not (name == domain or name.endswith("." + domain)):
                continue
            seen.add(name)
            entries.append({
                "name": name,
                "issuer": cert.get("issuer_name", ""),
                "not_before": cert.get("not_before", ""),
                "not_after": cert.get("not_after", ""),
                "serial": cert.get("serial_number", ""),
            })
    entries.sort(key=lambda item: item["name"])
    print(json.dumps({
        "status": "ok", "domain": domain, "total": len(entries),
        "certificates": entries[:100], "source": "crt.sh Certificate Transparency",
    }, ensure_ascii=False))
except Exception as error:
    print(json.dumps({"status": "error", "domain": domain, "error": str(error)}, ensure_ascii=False))
PY
