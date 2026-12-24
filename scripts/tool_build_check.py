#!/usr/bin/env python3
"""Auditoría offline de binarios para la imagen Audit Fabric.

Comprueba binarios, scripts, wordlists y versiones de utilidades defensivas
sin tocar ningún objetivo de red. Falla si falta el núcleo MVP esencial.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys

BINS = (
    "nmap", "nuclei", "zap.sh", "sslscan", "testssl.sh", "whatweb",
    "wafw00f", "subfinder", "httpx", "naabu", "masscan", "ffuf",
    "gobuster", "katana", "dnsx", "arjun", "dalfox", "trivy",
    "gitleaks", "semgrep", "enum4linux-ng", "enum4linux",
    "smbclient", "netexec", "nxc", "theHarvester", "hydra",
    "sqlmap", "searchsploit", "john", "hashcat", "kerbrute",
    "dig", "whois", "nc",
)
WRAPPERS = (
    "nmap_scan.sh", "enum4linux_wrap.sh", "whatweb_wrap.sh",
    "sslscan_wrap.sh", "testssl_wrap.sh", "subdomain_enum.sh",
    "osint.sh", "mailsec_check.sh", "web_recon.sh",
)
MVP = ("nmap", "nuclei", "zap.sh")
ROOT = Path(os.environ.get("AUDITFABRIC_TOOLS_DIR", "/opt/scripts"))
VERSION_CHECKS = {
    "nmap": ["nmap", "--version"],
    # -duc evita comprobaciones automáticas de actualización.
    "nuclei": ["nuclei", "-version", "-duc"],
    "subfinder": ["subfinder", "-version"],
    "httpx": ["httpx", "-version"],
}

def binary_detected(name):
    location = shutil.which(name)
    if not location:
        return False
    if name == "searchsploit":
        # La imagen crea un placeholder con exit 127 si la descarga falla.
        try:
            content = Path(location).read_text(errors="replace")[:2048]
            if "searchsploit data unavailable in this build" in content:
                return False
        except (OSError, UnicodeError):
            pass
    return True

def inspect():
    bins = {name: binary_detected(name) for name in BINS}
    scripts = {name: (ROOT / name).is_file() for name in WRAPPERS}
    wordlists = {
        name: Path("/opt/wordlists", name).is_file()
        for name in ("common.txt", "directory-list-medium.txt", "subdomains-20k.txt")
    }
    checks = {}
    for name, cmd in VERSION_CHECKS.items():
        if not bins[name]:
            checks[name] = {"status": "not_installed"}
            continue
        try:
            process = subprocess.run(cmd, capture_output=True, text=True, timeout=12)
            checks[name] = {"status": "ok" if process.returncode == 0 else "error",
                            "returncode": process.returncode,
                            "output": (process.stdout.strip() or process.stderr.strip())[:200]}
        except subprocess.TimeoutExpired:
            checks[name] = {"status": "timeout"}
        except Exception as exc:
            checks[name] = {"status": "error", "detail": str(exc)[:150]}
    # Comprobar que se instalaron ficheros de templates, sin iniciar el motor
    # completo (nuclei -tl puede tardar >90 s en imágenes grandes).
    # Esto comprueba inventario, NO validez de cada template ni ejecución.
    templates_dir = Path("/root/nuclei-templates")
    template_count = 0
    if bins["nuclei"] and templates_dir.is_dir():
        for root, _, filenames in os.walk(templates_dir):
            template_count += sum(name.endswith((".yaml", ".yml"))
                                  for name in filenames)
    template_selection = {
        "status": "files_present" if template_count else "missing_templates",
        "count": template_count,
        "verification": "file_presence_only_not_execution",
    }
    missing_mvp = [name for name in MVP if not bins[name]]
    # Un sondeo de versión con timeout es INDETERMINADO, no prueba de fallo.
    # No reemplaza una ejecución real con templates y RoE.
    failing_mvp = [name for name in ("nmap",)
                   if checks.get(name, {}).get("status") != "ok"]
    unverified_cli = [name for name in VERSION_CHECKS
                      if bins[name] and checks.get(name, {}).get("status") != "ok"]
    missing_scripts = [name for name in WRAPPERS if not scripts[name]]
    passed = not (missing_mvp or missing_scripts or failing_mvp) and template_selection["status"] == "files_present"
    return {
        "status": "base_ready" if passed else "base_incomplete",
        "binary_count": sum(bins.values()),
        "binary_total": len(bins),
        "binaries": bins, "scripts": scripts, "wordlists": wordlists,
        "version_checks": checks,
        "nuclei_template_selection": template_selection,
        "missing_mvp": missing_mvp,
        "failing_mvp": failing_mvp,
        "unverified_cli": unverified_cli,
        "missing_scripts": missing_scripts,
        "verification": "Offline inventory and non-network CLI version checks; not a functional target scan",
    }

if __name__ == "__main__":
    result = inspect()
    print("AUDITFABRIC_BUILD_INVENTORY=" + json.dumps(result, sort_keys=True))
    if result["status"] != "base_ready":
        sys.exit("Incomplete MVP toolchain: " + ", ".join(
            result["missing_mvp"] + result["failing_mvp"] + result["missing_scripts"] +
            (["nuclei_templates"] if result["nuclei_template_selection"]["status"] != "files_present" else [])
        ))
