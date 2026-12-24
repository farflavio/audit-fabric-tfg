#!/usr/bin/env bash
# Nmap con perfiles controlados, resultados JSON y errores reales.
# Uso: nmap_scan.sh <objetivo_autorizado> <quick|full|stealth|vuln|udp>
set -u
python3 - "${1:-}" "${2:-quick}" <<'PY'
import json
import subprocess
import sys
import xml.etree.ElementTree as ET

target, profile = sys.argv[1:]
profiles = {
    "quick":   (["-T4", "-F", "--open", "-sV", "--version-light"], 390),
    "full":    (["-T3", "-p-", "--open", "-sV", "--version-light", "--max-retries", "2"], 870),
    "stealth": (["-T2", "-sS", "-p", "21,22,23,25,53,80,110,143,443,445,3306,3389,8080,8443", "--open"], 570),
    "vuln":    (["-T3", "-sV", "--script=vuln", "--open"], 870),
    "udp":     (["-T3", "-sU", "--top-ports", "100", "--open"], 570),
}
if not target or target.startswith("-"):
    print(json.dumps({"status": "error", "error": "Objetivo Nmap inválido"}))
    sys.exit(0)
if profile not in profiles:
    print(json.dumps({"status": "error", "error": "Perfil Nmap no reconocido"}))
    sys.exit(0)
args, budget = profiles[profile]
command = ["nmap", *args, "-oX", "-", target]
try:
    run = subprocess.run(command, capture_output=True, text=True, timeout=budget, check=False)
except subprocess.TimeoutExpired:
    print(json.dumps({
        "status": "timeout", "target": target, "profile": profile,
        "error": f"Nmap {profile} superó {budget}s de ejecución controlada.",
        "detail": "Evaluación incompleta; no inferir ausencia de puertos o vulnerabilidades."
    }, ensure_ascii=False))
    sys.exit(0)
except Exception as error:
    print(json.dumps({"status": "error", "target": target, "profile": profile, "error": str(error)}, ensure_ascii=False))
    sys.exit(0)

if run.returncode != 0:
    print(json.dumps({
        "status": "error", "target": target, "profile": profile,
        "returncode": run.returncode, "error": run.stderr.strip()[:900] or "Nmap finalizó con error",
        "raw_output": run.stdout[:1200],
    }, ensure_ascii=False))
    sys.exit(0)
try:
    root = ET.fromstring(run.stdout)
    hosts = []
    for host in root.findall("host"):
        status = host.find("status")
        if status is not None and status.get("state") != "up":
            continue
        address = host.find("address")
        item = {
            "ip": address.get("addr") if address is not None else "unknown",
            "status": "up", "ports": [],
        }
        hostname = host.find(".//hostname")
        if hostname is not None:
            item["hostname"] = hostname.get("name")
        for port in host.findall(".//port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            service = port.find("service")
            item["ports"].append({
                "port": port.get("portid"), "protocol": port.get("protocol"),
                "state": "open",
                "service": service.get("name", "") if service is not None else "",
                "product": service.get("product", "") if service is not None else "",
                "version": service.get("version", "") if service is not None else "",
            })
        hosts.append(item)
    print(json.dumps({
        "status": "ok", "target": target, "profile": profile, "hosts": hosts,
        "scan_summary": {"hosts_up": len(hosts), "ports_open": sum(len(h["ports"]) for h in hosts)},
    }, ensure_ascii=False))
except ET.ParseError as error:
    print(json.dumps({
        "status": "error", "target": target, "profile": profile,
        "error": f"Nmap devolvió XML incompleto: {error}", "stderr": run.stderr[:900],
    }, ensure_ascii=False))
PY
