#!/usr/bin/env bash
# Evaluación defensiva de correo (DNS/MX y anuncio STARTTLS) sin falsear evidencia.
set -u
python3 - "${1:-}" <<'PY'
import json
import re
import socket
import subprocess
import sys

domain = sys.argv[1].strip().lower().strip(".")
if not re.fullmatch(r"[a-z0-9][a-z0-9.-]{1,252}", domain) or "." not in domain:
    print(json.dumps({"status": "error", "error": "Dominio inválido para comprobación de correo"}))
    sys.exit(0)

errors = []
def dns(record_type, name):
    try:
        result = subprocess.run(
            ["dig", "+time=3", "+tries=1", "+short", record_type, name],
            capture_output=True, text=True, timeout=6,
        )
        if result.returncode:
            errors.append(f"DNS {record_type} {name}: {result.stderr.strip()[:130] or 'falló la consulta'}")
            return []
        return [line.strip().strip('"') for line in result.stdout.splitlines() if line.strip()]
    except Exception as error:
        errors.append(f"DNS {record_type} {name}: {str(error)[:130]}")
        return []

def txt(name):
    return " ".join(dns("TXT", name)).replace('" "', "")

def test_smtp(host):
    item = {
        "host": host, "port25_open": False, "starttls": False,
        "tls_error": None, "banner": "",
    }
    try:
        with socket.create_connection((host, 25), timeout=5) as sock:
            sock.settimeout(5)
            item["port25_open"] = True
            item["banner"] = sock.recv(512).decode(errors="replace").strip()[:300]
            sock.sendall(b"EHLO auditfabric.local\r\n")
            chunks = []
            for _ in range(14):
                data = sock.recv(2048).decode(errors="replace")
                chunks.append(data)
                if any(line.startswith("250 ") for line in data.splitlines()):
                    break
            item["starttls"] = "STARTTLS" in "".join(chunks).upper()
    except Exception as error:
        item["tls_error"] = str(error)[:150]
    return item

spf = txt(domain)
dmarc = txt(f"_dmarc.{domain}")
mta_sts = txt(f"_mta-sts.{domain}")
tls_rpt = txt(f"_smtp._tls.{domain}")
mxs = []
for line in dns("MX", domain):
    parts = line.split()
    if len(parts) >= 2 and parts[0].isdigit() and parts[1] != ".":
        mxs.append({"priority": int(parts[0]), "host": parts[1].rstrip(".")})
mxs.sort(key=lambda x: x["priority"])
checks = [test_smtp(item["host"]) for item in mxs[:5]]

findings = []
# Si hubo un error de DNS, la ausencia de registros no es un hallazgo confirmado.
if not errors:
    if not spf or "v=spf1" not in spf.lower():
        findings.append({"severity": "medium", "title": "SPF no publicado", "detail": "No se observó un registro SPF"})
    elif "+all" in spf.lower():
        findings.append({"severity": "medium", "title": "SPF muy permisivo", "detail": spf})
    elif not any(x in spf.lower().split() for x in ("-all", "~all", "?all")):
        findings.append({"severity": "medium", "title": "SPF sin política final explícita", "detail": spf})
    if not dmarc or "v=dmarc1" not in dmarc.lower():
        findings.append({"severity": "high", "title": "DMARC no publicado", "detail": "No se observó el registro _dmarc"})
    elif "p=none" in dmarc.lower():
        findings.append({"severity": "medium", "title": "DMARC en modo monitoreo", "detail": dmarc})
    if not mta_sts or "v=stsv1" not in mta_sts.lower():
        findings.append({"severity": "low", "title": "MTA-STS no publicado", "detail": "No se observó _mta-sts"})
    if not tls_rpt or "v=tlsrptv1" not in tls_rpt.lower():
        findings.append({"severity": "low", "title": "TLS-RPT no publicado", "detail": "No se observó _smtp._tls"})
    if not mxs:
        findings.append({"severity": "info", "title": "Sin MX publicado", "detail": "No se observaron registros MX"})
for item in checks:
    if item["port25_open"] and not item["starttls"] and not item["tls_error"]:
        findings.append({"severity": "medium", "title": f"MX sin anuncio STARTTLS: {item['host']}",
                         "detail": "STARTTLS no fue anunciado durante EHLO; no se comprobó negociación TLS."})
status = "partial" if errors else "ok"
print(json.dumps({
    "status": status, "domain": domain, "mx": mxs,
    "records": {"spf": spf, "dmarc": dmarc, "mta_sts": mta_sts, "tls_rpt": tls_rpt},
    "smtp": checks, "findings": findings,
    "errors": errors, "limitations": [
        "STARTTLS indica anuncio EHLO; no verifica cifrado ni certificados",
        "Las consultas DNS y SMTP dependen de red y controles perimetrales",
    ],
}, ensure_ascii=False))
PY
