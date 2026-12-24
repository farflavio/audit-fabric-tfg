#!/usr/bin/env bash
# OSINT de inventario defensivo: WHOIS, DNS, MX y reverse DNS.
set -u
python3 - "${1:-}" "${2:-domain}" <<'PY'
import json
import socket
import subprocess
import sys

target = sys.argv[1].strip()
kind = sys.argv[2]
if not target or kind not in {"domain", "ip", "email"}:
    print(json.dumps({"status": "error", "error": "Objetivo o tipo OSINT inválido"}))
    sys.exit(0)

errors = []
data = {}
def command(args, timeout=8):
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
        if done.returncode:
            errors.append(f"{args[0]}: {(done.stderr or str(done.returncode))[:150]}")
            return ""
        return done.stdout.strip()
    except Exception as exc:
        errors.append(f"{args[0]}: {str(exc)[:150]}")
        return ""

def whois(value):
    output = command(["whois", value], timeout=12)
    result = {}
    for line in output.splitlines():
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        if key.strip().lower() in {
            "registrar", "creation date", "expiry date", "updated date",
            "name server", "registrant organization", "registrant country",
            "country", "org", "netname", "descr", "cidr",
        }:
            result[key.strip()] = val.strip()[:250]
    return result

if kind == "domain":
    data["whois"] = whois(target)
    dns = {}
    for rrtype in ("A", "AAAA", "MX", "NS", "TXT", "CNAME"):
        result = command(["dig", "+time=2", "+tries=1", "+short", target, rrtype], timeout=5)
        if result:
            dns[rrtype] = result.splitlines()[:80]
    data["dns"] = dns
    try:
        ip = socket.gethostbyname(target)
        data["reverse_dns"] = {"ip": ip}
        try:
            data["reverse_dns"]["hostname"] = socket.gethostbyaddr(ip)[0]
        except (socket.herror, OSError):
            pass
    except OSError as exc:
        errors.append(f"Resolver {target}: {str(exc)[:150]}")
    # Certificados se evalúan por SSLScan/testssl, no se infieren desde una captura parcial.
elif kind == "ip":
    try:
        hostname, aliases, _ = socket.gethostbyaddr(target)
        data.update({"hostname": hostname, "aliases": aliases})
    except OSError as exc:
        data["hostname"] = "Sin DNS inverso"
        errors.append(f"DNS inverso: {str(exc)[:150]}")
    data["whois"] = whois(target)
else:
    domain = target.rsplit("@", 1)[-1]
    output = command(["dig", "+time=2", "+tries=1", "+short", domain, "MX"], timeout=5)
    data["mx_records"] = output.splitlines()[:30] if output else []
    try:
        data["domain_ip"] = socket.gethostbyname(domain)
        data["domain_exists"] = True
    except OSError:
        data["domain_exists"] = False

status = "partial" if errors and data else "error" if errors else "ok"
print(json.dumps({
    "status": status, "target": target, "type": kind,
    "data": data, "errors": errors[:10],
    "limitations": ["El contexto OSINT puede estar desactualizado o incompleto"],
}, ensure_ascii=False))
PY
