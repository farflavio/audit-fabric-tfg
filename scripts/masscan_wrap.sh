#!/bin/bash
# masscan_wrap.sh - Descubrimiento profesional de exposicion con fallback seguro
# Uso: ./masscan_wrap.sh <target> <ports> <rate>

TARGET="$1"
PORTS="${2:-1-10000}"
RATE="${3:-1000}"

python3 - "$TARGET" "$PORTS" "$RATE" <<'PYEOF'
import ipaddress
import json
import re
import socket
import subprocess
import sys
import time
import xml.etree.ElementTree as ET

CDN_PREFIXES = ["104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.", "172.64.", "172.65.", "172.66.", "172.67.", "162.158.", "188.114.", "190.93.", "197.234.", "198.41."]
COMMON_WEB_PORTS = {80, 443, 8080, 8443, 8000, 8008, 8888, 9443}

target = sys.argv[1].strip()
ports_range = (sys.argv[2] or "1-10000").strip()
try:
    rate = max(50, min(int(sys.argv[3]), 20000))
except Exception:
    rate = 1000

started = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
open_ports = []
tools_used = []
notes = []
warnings = []
raw = {}
errors = []


def resolve_ips(value):
    try:
        return sorted({row[4][0] for row in socket.getaddrinfo(value, None) if row[4]})
    except Exception:
        return []


def is_ip_or_cidr(value):
    try:
        ipaddress.ip_network(value, strict=False)
        return True
    except ValueError:
        return False


def run_cmd(name, cmd, timeout):
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        tools_used.append({"tool": name, "command": " ".join(cmd), "returncode": proc.returncode})
        raw[name] = {"stdout": proc.stdout[:3000], "stderr": proc.stderr[:1800], "returncode": proc.returncode}
        return proc
    except FileNotFoundError:
        errors.append(f"{name} no instalado")
        tools_used.append({"tool": name, "available": False})
    except subprocess.TimeoutExpired as exc:
        errors.append(f"{name} excedio {timeout}s y fue detenido")
        tools_used.append({"tool": name, "timeout": timeout})
        raw[name] = {"stdout": (exc.stdout or "")[:1200] if isinstance(exc.stdout, str) else "", "stderr": (exc.stderr or "")[:1200] if isinstance(exc.stderr, str) else "", "timeout": timeout}
    except Exception as exc:
        errors.append(f"{name}: {exc}")
    return None


def add_port(ip, port, protocol="tcp", source="unknown", service=None):
    try:
        port = int(port)
    except Exception:
        return
    item = {"ip": ip or target, "port": port, "protocol": protocol, "source": source}
    if service:
        item["service"] = service
    key = (item["ip"], item["port"], item["protocol"])
    if key not in {(p["ip"], p["port"], p["protocol"]) for p in open_ports}:
        open_ports.append(item)


def parse_masscan(output):
    for line in output.splitlines():
        m = re.search(r"port\s+(\d+)/(\w+)\s+open\s+(\S+)", line)
        if m:
            add_port(m.group(3), m.group(1), m.group(2), "masscan")


def parse_naabu(output):
    for line in output.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            row = json.loads(line)
            add_port(row.get("ip") or row.get("host"), row.get("port"), row.get("protocol", "tcp"), "naabu")
            continue
        except Exception:
            pass
        m = re.search(r"(?:(\S+):)?(\d+)$", line)
        if m:
            add_port(m.group(1) or target, m.group(2), "tcp", "naabu")


def parse_nmap(xml_text):
    try:
        root = ET.fromstring(xml_text)
    except Exception:
        return
    for host in root.findall("host"):
        addr = host.find("address")
        ip = addr.get("addr") if addr is not None else target
        for port in host.findall("./ports/port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            service = svc.get("name") if svc is not None else None
            add_port(ip, port.get("portid"), port.get("protocol", "tcp"), "nmap", service)


def classify():
    web = [p for p in open_ports if p["port"] in COMMON_WEB_PORTS]
    exposed = [p for p in open_ports if p["port"] not in COMMON_WEB_PORTS]
    severity = "info"
    if exposed:
        severity = "medium"
    if any(p["port"] in {21, 23, 445, 3389, 5900, 6379, 9200, 27017, 11211} for p in open_ports):
        severity = "high"
    return severity, web, exposed

if not target:
    print(json.dumps({"status": "error", "error": "target es obligatorio", "open_ports": [], "total": 0}, ensure_ascii=False))
    sys.exit(0)

resolved_ips = resolve_ips(target) if not is_ip_or_cidr(target) else []
cdn_detected = any(ip.startswith(prefix) for ip in resolved_ips for prefix in CDN_PREFIXES)
if resolved_ips:
    notes.append(f"DNS resolvio {len(resolved_ips)} IP(s): " + ", ".join(resolved_ips[:8]))
if cdn_detected:
    warnings.append("El dominio resuelve a rangos compatibles con Cloudflare/CDN. Los puertos detectados corresponden a la capa edge visible, no necesariamente al origen.")
    notes.append("Para informe, complementar con Web Recon, WAFW00F, WhatWeb, TLS, Shodan historico, CT logs y revision de configuracion Cloudflare/origen.")

# Masscan solo se usa donde aporta valor: IP/CIDR. Con timeout estricto para evitar cuelgues.
if is_ip_or_cidr(target):
    proc = run_cmd("masscan", ["masscan", target, f"-p{ports_range}", f"--rate={rate}", "--open-only", "--wait", "0"], 35)
    if proc and proc.returncode == 0:
        parse_masscan(proc.stdout)
    elif proc:
        errors.append((proc.stderr or proc.stdout or "masscan fallo sin salida")[:500])
else:
    notes.append("Masscan no acepta dominios de forma confiable; se usa Naabu/Nmap sobre el host resuelto para evidencia defensiva.")

# Naabu es buen fallback para hostnames e IPs.
proc = run_cmd("naabu", ["naabu", "-host", target, "-p", ports_range, "-silent", "-json", "-rate", str(min(rate, 5000))], 90)
if proc and proc.returncode in {0, 1}:
    parse_naabu(proc.stdout)

# Nmap confirma estado y servicio. Si el rango es enorme, acotamos a top/common para no bloquear.
nmap_ports = ports_range
if ports_range in {"0-65535", "1-65535"}:
    nmap_ports = "21,22,25,53,80,110,143,443,445,587,993,995,1433,1521,3306,3389,5432,5900,6379,8080,8443,9200,27017"
    notes.append("Nmap se acoto a puertos comunes para confirmacion; Masscan/Naabu cubren el rango amplio.")
proc = run_cmd("nmap", ["nmap", "-Pn", "--open", "-sV", "--version-light", "-p", nmap_ports, "-oX", "-", target], 120)
if proc and proc.returncode == 0:
    parse_nmap(proc.stdout)

open_ports.sort(key=lambda p: (str(p.get("ip", "")), int(p.get("port", 0))))
severity, web_ports, exposed_ports = classify()
if not open_ports:
    notes.append("Sin puertos confirmados en esta ejecución. Si hubo errores, la cobertura es incompleta; no inferir ausencia de servicios. También puede indicar filtrado, CDN/WAF o problemas de enrutamiento.")

report_lines = [
    f"Objetivo: {target}",
    f"Fecha UTC: {started}",
    f"Puertos abiertos confirmados: {len(open_ports)}",
    f"Severidad tecnica preliminar: {severity}",
]
if cdn_detected:
    report_lines.append("Limitacion: el objetivo resuelve a CDN/Cloudflare; no atribuir puertos edge al servidor de origen sin validacion adicional.")
if open_ports:
    report_lines.append("Evidencia: " + "; ".join(f"{p['ip']}:{p['port']}/{p['protocol']} via {p['source']}" + (f" ({p['service']})" if p.get('service') else "") for p in open_ports[:20]))

print(json.dumps({
    "status": "partial" if errors and open_ports else "error" if errors else "ok",
    "target": target,
    "ports_range": ports_range,
    "rate": rate,
    "started_at": started,
    "scanner_profile": "professional-exposure-discovery",
    "resolved_ips": resolved_ips,
    "cdn_detected": cdn_detected,
    "open_ports": open_ports,
    "total": len(open_ports),
    "web_ports": web_ports,
    "non_web_exposures": exposed_ports,
    "severity": severity,
    "tools_used": tools_used,
    "notes": notes,
    "warnings": warnings,
    "errors": errors[:8],
    "raw": raw,
    "recommended_next_tools": ["web-recon", "wafw00f", "whatweb", "httpx", "nuclei", "sslscan", "shodan", "banner"],
    "report_block": "\n".join(report_lines),
    "guardrails": [
        "No realiza explotacion ni autenticacion.",
        "La evidencia representa lo visible desde el origen de AuditFabric durante la ventana de prueba.",
        "En dominios con CDN/WAF, no confundir infraestructura edge con servidor de origen.",
    ],
}, ensure_ascii=False))
PYEOF
