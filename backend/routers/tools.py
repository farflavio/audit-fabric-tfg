"""
Router de Herramientas — Ejecuta herramientas de seguridad instaladas
"""

import asyncio
import ipaddress
import json
import os
import signal
import shutil
import tempfile
import socket
from typing import Optional, List
from urllib.parse import urlparse
from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from auth import get_current_user, get_project_for_user, User
from database import get_db
from routers.settings import get_setting
from routers.roe import build_readiness_status, build_tool_policy
from sqlalchemy import text

TOOLS_DIR = "/opt/scripts"
WORDLISTS  = "/opt/wordlists"
NUCLEI_TEMPLATES = "/root/nuclei-templates"

PASSIVE_OR_LOCAL_ENDPOINTS = {
    "available", "openvas", "bloodhound", "osint", "subdomain", "crtsh",
    "shodan", "searchsploit", "exploit-suggest", "revshell",
}


# Derivar el alcance del cuerpo real enviado al ejecutor. Una cabecera de
# contexto editable por el cliente NO debe autorizar un objetivo distinto.
ACTIVE_TARGET_FIELDS = {
    "nmap": "target", "nuclei": "target", "zap": "target",
    "web-recon": "url", "ffuf": "url", "httpx": "targets",
    "harvester": "domain", "sslscan": "target", "hydra": "target",
    "sqlmap": "url", "banner": "host", "enum4linux": "target",
    "mailsec": "domain", "testssl": "target", "gobuster": "url",
    "katana": "url", "arjun": "url", "dalfox": "url",
    "whatweb": "url", "wafw00f": "url", "masscan": "target",
    "kerbrute": "dc_ip", "impacket": "target", "netexec": "target",
    "exploit-validation": "target",
}


def targets_for_policy(endpoint: str, payload: dict, header_target: str) -> list[str]:
    field = ACTIVE_TARGET_FIELDS.get(endpoint)
    if not field:
        # Para herramientas locales existentes, conservar el contexto del
        # proyecto: no se interpretan rutas de archivos como hosts remotos.
        return [header_target.strip()] if header_target else []
    value = payload.get(field)
    values = value if isinstance(value, list) and field == "targets" else [value]
    if not values or len(values) > 256 or any(not isinstance(item, str) or not item.strip() for item in values):
        raise HTTPException(422, "Objetivos válidos requeridos para el control de alcance")
    return [item.strip() for item in values]


async def enforce_engagement_policy(
    request: Request,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Valida cada target REAL de las técnicas activas frente al RoE del proyecto."""
    if request.method.upper() != "POST":
        return
    endpoint = request.url.path.removeprefix("/api/tools/").split("/", 1)[0]
    if endpoint in PASSIVE_OR_LOCAL_ENDPOINTS:
        return
    project_id = request.headers.get("X-AuditFabric-Project", "").strip()
    if not project_id:
        raise HTTPException(403, "Seleccioná un proyecto con alcance y RoE antes de ejecutar esta herramienta")
    try:
        payload = await request.json()
    except ValueError:
        raise HTTPException(422, "Cuerpo JSON inválido")
    if not isinstance(payload, dict):
        raise HTTPException(422, "Cuerpo JSON inválido")
    targets = targets_for_policy(endpoint, payload, request.headers.get("X-AuditFabric-Target", ""))
    if not targets:
        raise HTTPException(422, "Objetivo de evaluación requerido")
    project = await get_project_for_user(db, project_id, current_user)
    roe_result = await db.execute(text("SELECT * FROM rules_of_engagement WHERE project_id=:id"), {"id": project_id})
    roe_row = roe_result.mappings().first()
    roe = dict(roe_row) if roe_row else None
    readiness = build_readiness_status(roe, project.scope)
    for target in targets:
        policy = build_tool_policy(endpoint, readiness, roe, project.scope, target)
        if policy["scope_status"].get("in_scope") is not True or not policy["allowed"]:
            blockers = policy.get("missing_checks", []) + policy.get("warnings", [])
            raise HTTPException(403, {
                "message": f"Ejecución bloqueada por alcance/RoE: {target}",
                "blockers": blockers, "policy": policy,
            })


router = APIRouter(dependencies=[Depends(enforce_engagement_policy)])


def tool_available(name: str) -> bool:
    path = shutil.which(name)
    if not path:
        return False
    if name == "searchsploit":
        # El build puede generar una entrada de PATH de emergencia que sólo
        # imprime "data unavailable" y sale 127. No es una instalación válida.
        try:
            with open(path, "r", encoding="utf-8", errors="replace") as source:
                if "searchsploit data unavailable in this build" in source.read(2048):
                    return False
        except (OSError, UnicodeError):
            pass
    return True


def smb_enum_available() -> bool:
    return any(tool_available(name) for name in ("enum4linux", "enum4linux-ng", "smbclient", "nmap"))


def nuclei_templates_available() -> bool:
    if not os.path.isdir(NUCLEI_TEMPLATES):
        return False
    for root, _, files in os.walk(NUCLEI_TEMPLATES):
        if any(name.endswith((".yaml", ".yml")) for name in files):
            return True
    return False


async def ensure_nuclei_templates() -> Optional[str]:
    if nuclei_templates_available():
        return None
    result = await run_tool(["nuclei", "-update-templates", "-silent"], timeout=240)
    if result.get("status") == "error" or not nuclei_templates_available():
        return result.get("error") or "No se pudieron instalar las templates de Nuclei"
    return None


async def tcp_reachable(host: str, port: int, timeout: float = 2.5) -> bool:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


def service_url_parts(url: str, default_host: str, default_port: int) -> tuple[str, int]:
    parsed = urlparse(url if "://" in url else f"http://{url}")
    return parsed.hostname or default_host, parsed.port or default_port


def public_service_url(request: Request, configured_url: str, default_port: int) -> str:
    parsed = urlparse(configured_url if "://" in configured_url else f"http://{configured_url}")
    request_host = request.url.hostname
    request_scheme = request.url.scheme or "http"
    configured_host = parsed.hostname or request_host or "127.0.0.1"
    public_host = request_host if configured_host in {"127.0.0.1", "localhost", "0.0.0.0"} and request_host else configured_host
    scheme = parsed.scheme or request_scheme
    port = parsed.port or default_port
    return f"{scheme}://{public_host}:{port}"


def normalize_domain_target(target: str) -> str:
    parsed = urlparse(target if "://" in target else f"//{target}")
    host = parsed.hostname or target
    return host.strip().strip(".").lower()


def resolve_domain_ips(domain: str) -> list[str]:
    ips = set()
    try:
        for family, _, _, _, sockaddr in socket.getaddrinfo(domain, None):
            if family in {socket.AF_INET, socket.AF_INET6} and sockaddr:
                ips.add(sockaddr[0])
    except Exception:
        pass
    return sorted(ips)


async def run_tool(cmd: list, timeout: int = 120, stdin_data: bytes = None) -> dict:
    """Ejecuta una herramienta en su propio grupo, evitando procesos huérfanos.

    Nmap se invoca mediante bash, por lo que matar sólo el shell puede dejar el
    escáner y el parser vivos. En timeout/cancelación se detiene todo el grupo.
    """
    proc = None
    async def stop_process_group():
        if proc is None:
            return
        try:
            if os.name == "posix":
                os.killpg(proc.pid, signal.SIGKILL)
            else:
                proc.kill()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(proc.communicate(), timeout=3)
        except (asyncio.TimeoutError, ProcessLookupError):
            pass

    try:
        proc = await asyncio.create_subprocess_exec(
            *cmd,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE if stdin_data else None,
            start_new_session=(os.name == "posix"),
        )
        stdout, stderr = await asyncio.wait_for(
            proc.communicate(input=stdin_data) if stdin_data else proc.communicate(),
            timeout=timeout,
        )
        output = stdout.decode("utf-8", errors="replace").strip()
        err = stderr.decode("utf-8", errors="replace").strip()
        if proc.returncode not in (0, None):
            return {
                "status": "error", "returncode": proc.returncode,
                "error": err or output[:500] or "El comando devolvió un código de error",
                "raw_output": output,
            }
        try:
            decoded = json.loads(output)
            if isinstance(decoded, dict):
                if "status" not in decoded:
                    # CLIs como Trivy/httpx producen JSON estructurado propio.
                    # Preservar campos originales sin omitir el éxito de ejecución.
                    return {**decoded, "status": "ok", "raw_output": output, "returncode": proc.returncode}
                return decoded
            return {"status": "ok", "results": decoded, "raw_output": output, "returncode": proc.returncode}
        except json.JSONDecodeError:
            return {"status": "ok", "raw_output": output, "stderr": err[:500], "returncode": proc.returncode}
    except asyncio.TimeoutError:
        await stop_process_group()
        return {
            "status": "timeout",
            "error": f"Tiempo límite de {timeout}s excedido",
            "timeout_seconds": timeout,
            "detail": "El proceso de escaneo fue detenido. No implica una vulnerabilidad ni ausencia de hallazgos.",
        }
    except asyncio.CancelledError:
        await stop_process_group()
        raise
    except Exception as e:
        await stop_process_group()
        return {"status": "error", "error": str(e)}


# ─── Schemas ─────────────────────────────────────────────────

class NmapRequest(BaseModel):
    target: str
    profile: str = "quick"

class SubdomainRequest(BaseModel):
    domain: str

class WebReconRequest(BaseModel):
    url: str

class OSINTRequest(BaseModel):
    target: str
    type: str = "domain"

class FfufRequest(BaseModel):
    url: str
    wordlist: str = "common"
    extensions: Optional[str] = ""
    threads: int = 50

class NucleiRequest(BaseModel):
    target: str
    severity: str = "medium,high,critical"
    profile: str = "standard"  # standard | pro

class ZapRequest(BaseModel):
    target: str

class HttpxRequest(BaseModel):
    targets: List[str]

class DnsxRequest(BaseModel):
    domain: str

class HarvesterRequest(BaseModel):
    domain: str
    sources: str = "google,bing,crtsh,dnsdumpster"
    limit: int = 200

class SslscanRequest(BaseModel):
    target: str   # host o host:port

class HydraRequest(BaseModel):
    target: str
    service: str   # ssh | ftp | http-get | smtp
    userlist: str = "admin,root,administrator,user"
    passlist: str = "admin,password,123456,root,toor"
    port: Optional[int] = None

class SqlmapRequest(BaseModel):
    url: str
    data: Optional[str] = None        # POST data
    level: int = 1
    risk: int = 1

class BannerRequest(BaseModel):
    host: str
    port: int
    timeout: int = 5

class Enum4linuxRequest(BaseModel):
    target: str
    profile: str = "quick"

class MailSecurityRequest(BaseModel):
    domain: str

class TestsslRequest(BaseModel):
    target: str

class TrivyRequest(BaseModel):
    target: str
    scan_type: str = "image"  # image | fs | repo

class SemgrepRequest(BaseModel):
    target: str = "/app"
    config: str = "p/security-audit"

class GitleaksRequest(BaseModel):
    target: str = "/app"

class KatanaRequest(BaseModel):
    url: str
    depth: int = 2

class ArjunRequest(BaseModel):
    url: str
    method: str = "GET"

class DalfoxRequest(BaseModel):
    url: str


class ShodanLookupRequest(BaseModel):
    target: str
    mode: str = "auto"  # auto | host | internetdb | domain | count
    history: bool = False


# ─── Endpoints ───────────────────────────────────────────────

@router.get("/available")
async def list_available_tools(current_user: User = Depends(get_current_user)):
    import os
    tools = {
        "nmap":        {"available": tool_available("nmap"),        "desc": "Network mapper — puertos y servicios",          "category": "network"},
        "nikto":       {"available": tool_available("nikto"),       "desc": "Escáner de vulnerabilidades web",               "category": "web"},
        "ffuf":        {"available": tool_available("ffuf"),        "desc": "Web fuzzer rápido",                             "category": "web"},
        "gobuster":    {"available": tool_available("gobuster"),    "desc": "Directory/DNS brute force",                     "category": "web"},
        "subfinder":   {"available": tool_available("subfinder"),   "desc": "Subdomain discovery pasivo",                    "category": "recon"},
        "httpx":       {"available": tool_available("httpx"),       "desc": "HTTP probing rápido",                           "category": "recon"},
        "nuclei":      {"available": tool_available("nuclei"),      "desc": "Scanner de vulnerabilidades con templates",     "category": "vuln"},
        "naabu":       {"available": tool_available("naabu"),       "desc": "Port scanner rápido",                           "category": "network"},
        "masscan":     {"available": tool_available("masscan") or tool_available("naabu") or tool_available("nmap"), "desc": "Exposure Discovery: Masscan + Naabu + Nmap con evidencia", "category": "network"},
        "dnsx":        {"available": tool_available("dnsx"),        "desc": "DNS toolkit",                                   "category": "recon"},
        "katana":      {"available": tool_available("katana"),      "desc": "Crawler y descubrimiento web",                  "category": "recon"},
        "theHarvester":{"available": tool_available("theHarvester") or tool_available("subfinder"),"desc": "OSINT — emails, IPs, subdominios",              "category": "osint"},
        "osint":       {"available": os.path.isfile(f"{TOOLS_DIR}/osint.sh"), "desc": "OSINT: DNS, WHOIS y certificados",             "category": "osint"},
        "subdomain":   {"available": os.path.isfile(f"{TOOLS_DIR}/subdomain_enum.sh") and tool_available("subfinder"), "desc": "Descubrimiento de subdominios y resolución", "category": "recon"},
        "shodan":      {"available": True, "desc": "Inteligencia pasiva Shodan: IPs, dominios, banners, CVEs", "category": "osint"},
        "sslscan":     {"available": tool_available("sslscan"),     "desc": "Análisis SSL/TLS completo",                     "category": "crypto"},
        "hydra":       {"available": tool_available("hydra"),       "desc": "Brute force de servicios",                     "category": "exploit"},
        "sqlmap":      {"available": tool_available("sqlmap"),      "desc": "Detección y explotación SQL injection",         "category": "exploit"},
        "web-recon":   {"available": os.path.isfile(f"{TOOLS_DIR}/web_recon.sh"), "desc": "Analisis web defensivo: CDN/WAF, headers, TLS, tecnologias y Nikto", "category": "web"},
        "whatweb":     {"available": tool_available("whatweb"),     "desc": "Fingerprinting avanzado de tecnologías web",    "category": "web"},
        "wafw00f":     {"available": tool_available("wafw00f"),     "desc": "Detección de WAF y protecciones perimetrales",  "category": "web"},
        "searchsploit":{"available": tool_available("searchsploit"),"desc": "Correlación con Exploit-DB offline",            "category": "exploit"},
        "exploit-validation":{"available": tool_available("nuclei") or tool_available("searchsploit"), "desc": "Validación controlada de explotabilidad y evidencia", "category": "exploit"},
        "enum4linux":  {"available": smb_enum_available(),           "desc": "Enumeración SMB/Samba",                         "category": "network"},
        "whois":       {"available": tool_available("whois"),       "desc": "WHOIS lookup",                                  "category": "osint"},
        "dig":         {"available": tool_available("dig"),         "desc": "DNS lookup avanzado",                           "category": "recon"},
        "nc":          {"available": tool_available("nc"),          "desc": "Netcat — banner grabbing",                      "category": "network"},
        "tcpdump":     {"available": tool_available("tcpdump"),     "desc": "Packet analyzer",                               "category": "network"},
        "john":       {"available": tool_available("john"),       "desc": "Cracking de hashes con wordlists",              "category": "cracking"},
        "hashcat":    {"available": tool_available("hashcat"),    "desc": "Cracking acelerado por GPU/CPU",                "category": "cracking"},
        "kerbrute":   {"available": tool_available("kerbrute"),   "desc": "Enumeración Kerberos",                          "category": "ad"},
        "netexec":    {"available": tool_available("netexec") or tool_available("nxc"), "desc": "Movimiento lateral y enumeración AD", "category": "ad"},
        "responder":  {"available": tool_available("responder"),  "desc": "Poisoning y captura de credenciales",          "category": "ad"},
        "commix":     {"available": tool_available("commix"),     "desc": "Explotación de command injection",             "category": "exploit"},
        "xsstrike":   {"available": tool_available("xsstrike"),   "desc": "Pruebas XSS avanzadas",                        "category": "web"},
        "dalfox":     {"available": tool_available("dalfox"),     "desc": "Scanner y fuzzing XSS",                        "category": "web"},
        "chisel":     {"available": tool_available("chisel"),     "desc": "Túneles TCP/UDP sobre HTTP",                   "category": "network"},
        "openvas":    {"available": bool(os.getenv("OPENVAS_URL")) or os.path.exists("/run/secrets/openvas_url"), "desc": "Scanner de vulnerabilidades enterprise (servicio heavy externo)", "category": "vuln"},
        "bloodhound": {"available": bool(os.getenv("BLOODHOUND_URL") or os.getenv("BLOODHOUND_PUBLIC_URL")) or tool_available("bloodhound"), "desc": "Análisis de rutas de ataque Active Directory", "category": "ad"},
        "evil-winrm": {"available": tool_available("evil-winrm"), "desc": "Validación WinRM post-credenciales", "category": "ad"},
        "wpscan":     {"available": tool_available("wpscan"),     "desc": "Auditoría WordPress", "category": "web"},
        "arjun":      {"available": tool_available("arjun"),      "desc": "Descubrimiento de parámetros HTTP", "category": "web"},
        "naabu":      {"available": tool_available("naabu"),      "desc": "Port scanner rápido de ProjectDiscovery", "category": "network"},
        "katana":     {"available": tool_available("katana"),     "desc": "Crawler web moderno", "category": "web"},
        "theharvester":{"available": tool_available("theHarvester") or tool_available("subfinder"),"desc": "OSINT de dominios, emails y hosts", "category": "osint"},
        "cewl":       {"available": tool_available("cewl"),       "desc": "Generación de wordlists desde sitios", "category": "cracking"},
        "medusa":     {"available": tool_available("medusa"),     "desc": "Brute force alternativo multi-servicio", "category": "exploit"},
        "mailsec":    {"available": tool_available("dig"),        "desc": "SPF, DMARC, MTA-STS, TLS-RPT y STARTTLS", "category": "mail"},
        "testssl":    {"available": tool_available("testssl.sh") or os.path.isfile("/opt/testssl.sh/testssl.sh"), "desc": "Auditoría TLS profunda", "category": "crypto"},
        "trivy":      {"available": tool_available("trivy"),      "desc": "Vulnerabilidades en imágenes, filesystem y repos", "category": "supply-chain"},
        "gitleaks":   {"available": tool_available("gitleaks"),   "desc": "Detección de secretos en repositorios", "category": "supply-chain"},
        "semgrep":    {"available": tool_available("semgrep"),    "desc": "SAST multi-lenguaje", "category": "supply-chain"},
        "zap":        {"available": tool_available("zap.sh"), "desc": "OWASP ZAP DAST web con salida estructurada", "category": "web"},
    }
    wordlists = {}
    for k, path in {
        "common":               "/opt/wordlists/common.txt",
        "directory-list-small": "/opt/wordlists/directory-list-medium.txt",
        "directory-list-medium": "/opt/wordlists/directory-list-medium.txt",
        "subdomains-5000":      "/opt/wordlists/subdomains-5000.txt",
        "passwords-top1000":    "/opt/wordlists/passwords-top1000.txt",
    }.items():
        wordlists[k] = {"path": path, "exists": os.path.isfile(path)}

    # Las tarjetas no son prueba de salud de binarios, templates ni servicios.
    # Informar explícitamente qué está integrado y qué sólo fue detectado.
    manual_integrations = {
        "nmap", "subfinder", "subdomain", "osint", "web-recon", "whatweb", "wafw00f", "nuclei",
        "zap", "mailsec", "testssl", "trivy", "sslscan", "hydra",
        "masscan", "ffuf", "httpx", "nc", "sqlmap", "searchsploit",
        "hashcat", "john", "kerbrute", "netexec", "shodan", "gobuster",
        "katana", "arjun", "dalfox", "enum4linux", "semgrep", "gitleaks",
        "theHarvester", "theharvester",
    }
    external_services = {"openvas", "bloodhound"}
    for name, item in tools.items():
        detected = bool(item.get("available"))
        primary_detected = detected
        fallback = None
        if name in {"theHarvester", "theharvester"}:
            primary_detected = tool_available("theHarvester")
            if detected and not primary_detected:
                fallback = "subfinder+crt.sh (solo hosts; no emails)"
        elif name == "enum4linux":
            primary_detected = tool_available("enum4linux-ng") or tool_available("enum4linux")
            if detected and not primary_detected:
                fallback = "smbclient para shares; Nmap NSE para otras comprobaciones"
        item["installed_or_configured"] = primary_detected
        item["fallback"] = fallback
        item["integration"] = (
            "external_service" if name in external_services
            else "manual_workflow" if name in manual_integrations
            else "auxiliary_binary"
        )
        item["readiness"] = (
            "fallback_unverified" if fallback
            else "configured_unverified" if detected and name in external_services
            else "detected_unverified" if primary_detected
            else "not_detected"
        )
        item["requires_live_validation"] = True
    return {"tools": tools, "wordlists": wordlists}


# Herramientas representadas por tarjetas en la interfaz. El diagnóstico es de
# presencia y configuración local; nunca ejecuta pruebas sobre objetivos.
AUDIT_TOOL_CARDS = (
    "nmap", "subdomain", "web-recon", "whatweb", "wafw00f",
    "osint", "nuclei", "zap", "mailsec", "testssl", "trivy",
    "sslscan", "hydra", "masscan", "ffuf", "httpx", "nc",
    "sqlmap", "exploit-validation", "searchsploit", "hashcat",
    "john", "kerbrute", "netexec", "theHarvester", "shodan",
    "gobuster", "katana", "arjun", "dalfox", "enum4linux",
    "semgrep", "gitleaks",
)


@router.get("/diagnostics")
async def local_tool_diagnostics(current_user: User = Depends(get_current_user)):
    """Inventario seguro y autenticado del contenedor; no ejecuta escaneos."""
    available_data = await list_available_tools(current_user=current_user)
    inventory = available_data["tools"]
    name_alias = {"subdomain": "subdomain", "nc": "nc"}
    details = []
    for tool in AUDIT_TOOL_CARDS:
        key = name_alias.get(tool, tool)
        spec = inventory.get(key) or {}
        detected = bool(spec.get("installed_or_configured"))
        available = bool(spec.get("available", detected))
        integration = spec.get("integration") or "manual_workflow"
        details.append({
            "name": tool,
            "detected": detected,
            "available": available,
            "fallback": spec.get("fallback"),
            "integration": integration,
            "state": "fallback_unverified" if available and not detected
                     else "external_unverified" if integration == "external_service" and detected
                     else "detected_unverified" if detected else "missing",
        })
    wrappers = {
        name: os.path.isfile(f"{TOOLS_DIR}/{name}")
        for name in (
            "nmap_scan.sh", "enum4linux_wrap.sh", "web_recon.sh",
            "whatweb_wrap.sh", "wafw00f_wrap.sh", "sslscan_wrap.sh",
            "testssl_wrap.sh", "subdomain_enum.sh", "osint.sh",
            "mailsec_check.sh",
        )
    }
    wordlists = available_data.get("wordlists", {})
    detected_count = sum(item["detected"] for item in details)
    available_count = sum(item["available"] for item in details)
    fallback_count = sum(bool(item["fallback"]) for item in details)
    required_missing = [
        item["name"] for item in details
        if not item["available"] and item["name"] in {"nmap", "nuclei", "zap"}
    ]
    return {
        "status": "inventory_only",
        "counts": {
            "catalog_cards": len(details),
            "detected_or_configured": detected_count,
            "available_with_fallback": available_count,
            "using_fallback": fallback_count,
            "missing": len(details) - available_count,
            "wrappers_present": sum(wrappers.values()),
            "wrappers_expected": len(wrappers),
        },
        "essential_missing": required_missing,
        "tools": details,
        "wrappers": wrappers,
        "wordlists": wordlists,
        "limitations": [
            "La presencia del ejecutable no demuestra que el motor funcione.",
            "No se ejecutaron escaneos ni se contactaron objetivos externos.",
            "Las integraciones OpenVAS/BloodHound requieren pruebas separadas.",
            "Validar herramientas mediante proyectos de laboratorio autorizados.",
        ],
    }


@router.get("/openvas/status")
async def openvas_status(request: Request, current_user: User = Depends(get_current_user)):
    private_url = os.getenv("OPENVAS_URL", "http://openvas:9392")
    public_url = os.getenv("OPENVAS_PUBLIC_URL", "http://127.0.0.1:9392")
    host, port = service_url_parts(private_url, "openvas", 9392)
    reachable = await tcp_reachable(host, port)
    return {
        "service": "OpenVAS/GVM",
        "available": reachable,
        "url": public_service_url(request, public_url, 9392),
        "internal_url": private_url,
        "username": os.getenv("OPENVAS_USERNAME", "admin"),
        "password_configured": bool(os.getenv("OPENVAS_PASSWORD")),
        "profile": "heavy",
        "status": "ready" if reachable else "not_reachable",
        "notes": [
            "OpenVAS vive como servicio pesado separado del panel.",
            "El primer arranque descarga/sincroniza feeds y puede tardar 10-30 minutos.",
            "Si el puerto responde pero la UI no entra, revisar logs hasta ver que gsad/gvmd estén listos.",
        ],
        "commands": {
            "start": "docker compose --profile heavy up -d openvas",
            "logs": "docker compose --profile heavy logs -f openvas",
            "status": "docker compose --profile heavy ps openvas",
            "restart": "docker compose --profile heavy restart openvas",
        },
    }


@router.get("/bloodhound/status")
async def bloodhound_status(request: Request, current_user: User = Depends(get_current_user)):
    private_url = os.getenv("BLOODHOUND_URL", "http://bloodhound:8080")
    public_url = os.getenv("BLOODHOUND_PUBLIC_URL", "http://127.0.0.1:8081")
    host, port = service_url_parts(private_url, "bloodhound", 8080)
    reachable = await tcp_reachable(host, port)
    return {
        "service": "BloodHound CE",
        "available": reachable,
        "url": public_service_url(request, public_url, 8081),
        "internal_url": private_url,
        "username": os.getenv("BLOODHOUND_ADMIN_USER", "admin"),
        "password_configured": bool(os.getenv("BLOODHOUND_ADMIN_PASSWORD")),
        "profile": "heavy",
        "status": "ready" if reachable else "not_reachable",
        "notes": [
            "BloodHound corre como servicio pesado con PostgreSQL y Neo4j.",
            "El primer arranque puede tardar mientras inicializa base, grafo y usuario admin.",
            "Usar para modelar rutas de ataque AD con datos de SharpHound/BloodHound collectors.",
        ],
        "commands": {
            "start": "docker compose --profile heavy up -d bloodhound bloodhound_pg bloodhound_graph",
            "logs": "docker compose --profile heavy logs -f bloodhound",
            "status": "docker compose --profile heavy ps bloodhound bloodhound_pg bloodhound_graph",
            "restart": "docker compose --profile heavy restart bloodhound",
        },
    }


@router.post("/nmap")
async def run_nmap(data: NmapRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("nmap"):
        raise HTTPException(503, "nmap no instalado")
    # El tiempo de una prueba de servicio no es comparable al de todos los puertos,
    # NSE o UDP. Mantener límites finitos y documentados para cada perfil.
    nmap_timeouts = {
        "quick": 420,
        "full": 900,
        "stealth": 600,
        "vuln": 900,
        "udp": 600,
    }
    if data.profile not in nmap_timeouts:
        raise HTTPException(422, "Perfil Nmap no válido")
    result = await run_tool(
        ["bash", f"{TOOLS_DIR}/nmap_scan.sh", data.target, data.profile],
        timeout=nmap_timeouts[data.profile],
    )
    if result.get("status") == "timeout":
        result["profile"] = data.profile
        result["target"] = data.target
        result["advice"] = (
            "La evaluación no finalizó en el plazo asignado. "
            "Revisá conectividad, resolución DNS y alcance autorizado. "
            "Usá Quick para una comprobación inicial y conservá el timeout como evidencia operativa."
        )
    return result


@router.post("/subdomain")
async def run_subdomain(data: SubdomainRequest, current_user: User = Depends(get_current_user)):
    return await run_tool(["bash", f"{TOOLS_DIR}/subdomain_enum.sh", data.domain], timeout=180)


@router.post("/web-recon")
async def run_web_recon(data: WebReconRequest, current_user: User = Depends(get_current_user)):
    return await run_tool(["bash", f"{TOOLS_DIR}/web_recon.sh", data.url], timeout=120)


@router.post("/osint")
async def run_osint(data: OSINTRequest, current_user: User = Depends(get_current_user)):
    return await run_tool(["bash", f"{TOOLS_DIR}/osint.sh", data.target, data.type], timeout=60)


@router.post("/ffuf")
async def run_ffuf(data: FfufRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("ffuf"):
        raise HTTPException(503, "ffuf no instalado")
    wl = {"common": f"{WORDLISTS}/common.txt", "directory-list-small": f"{WORDLISTS}/directory-list-small.txt"}.get(data.wordlist, f"{WORDLISTS}/common.txt")
    cmd = ["ffuf", "-u", data.url, "-w", wl, "-t", str(data.threads), "-o", "-", "-of", "json", "-mc", "200,201,204,301,302,307,401,403", "-silent"]
    if data.extensions:
        cmd += ["-e", data.extensions]
    return await run_tool(cmd, timeout=300)


@router.post("/nuclei")
async def run_nuclei(data: NucleiRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("nuclei"):
        raise HTTPException(503, "nuclei no instalado")
    template_error = await ensure_nuclei_templates()
    if template_error:
        raise HTTPException(503, f"Nuclei instalado, pero faltan templates: {template_error}")
    if data.profile not in {"standard", "pro"}:
        raise HTTPException(422, "Perfil Nuclei no válido")
    # Inventario rápido del directorio: nuclei -tl recorre demasiados templates
    # y había agotado el límite tanto en build como en escaneos.
    filters = ["-severity", data.severity]
    if data.profile == "standard":
        filters += ["-tags", "cve,exposure,misconfig"]
    templates_found = sum(
        name.endswith((".yaml", ".yml"))
        for _, _, names in os.walk(NUCLEI_TEMPLATES)
        for name in names
    )
    if templates_found == 0:
        return {
            "status": "error", "tool": "nuclei", "target": data.target,
            "error": "No hay templates Nuclei instalados",
            "templates_available": 0,
        }

    cmd = [
        "nuclei", "-u", data.target, "-t", NUCLEI_TEMPLATES,
        *filters, "-j", "-duc", "-timeout", "6", "-retries", "1",
        "-rl", "20", "-c", "10",
    ]
    raw = await run_tool(cmd, timeout=600 if data.profile == "pro" else 300)
    if raw.get("status") != "ok":
        return {**raw, "tool": "nuclei", "target": data.target,
                "templates_available": templates_found, "profile": data.profile}

    output = raw.get("raw_output", "")
    findings = []
    diagnostics = []
    for line in output.splitlines():
        candidate = line.strip()
        if not candidate:
            continue
        try:
            item = json.loads(candidate)
            if isinstance(item, dict) and item.get("template-id") and item.get("info"):
                findings.append(item)
            else:
                diagnostics.append(candidate[:400])
        except json.JSONDecodeError:
            diagnostics.append(candidate[:400])
    stderr = raw.get("stderr", "")
    # El proceso puede devolver exit=0 sin evaluar nada si la carga de
    # templates/objetivo falló: no confundir ese caso con 0 findings.
    failure_markers = ("no templates provided", "no templates found",
                       "could not run nuclei", "no templates were loaded",
                       "failed to load templates")
    if any(marker in (stderr + "\n" + "\n".join(diagnostics)).lower()
           for marker in failure_markers):
        return {
            "status": "error", "tool": "nuclei", "target": data.target,
            "error": "Nuclei no pudo ejecutar los templates seleccionados",
            "diagnostics": diagnostics[-30:], "stderr": stderr[-1500:],
            "templates_available": templates_found, "profile": data.profile,
        }

    return {
        "status": "partial" if not findings and not stderr.strip() else "ok",
        "tool": "nuclei",
        "target": data.target,
        "profile": data.profile,
        "templates_available": templates_found,
        "execution_verified": "process_exit_0_templates_installed",
        "results": findings,
        "total_findings": len(findings),
        "diagnostics": diagnostics[-30:],
        "stderr": stderr[-1500:],
        "evidence_metadata": {
            "source": "Nuclei templates",
            "evidence_type": "Validacion tecnica activa",
            "limitation": "Salida con código 0 y templates seleccionados; no certifica que todas las peticiones alcanzaron al objetivo. Cero coincidencias no demuestra ausencia de vulnerabilidades.",
        },
    }


@router.post("/zap")
async def run_zap(data: ZapRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("zap.sh"):
        raise HTTPException(503, "OWASP ZAP no instalado")
    parsed = urlparse(data.target)
    if parsed.scheme not in {"http", "https"} or not parsed.netloc:
        raise HTTPException(422, "ZAP requiere una URL http:// o https:// válida")

    report_path = None
    try:
        with tempfile.NamedTemporaryFile(prefix="auditfabric_zap_", suffix=".json", delete=False) as report:
            report_path = report.name

        result = await run_tool(
            ["zap.sh", "-cmd", "-quickurl", data.target, "-quickout", report_path, "-quickprogress"],
            timeout=900,
        )

        report_data = {}
        if report_path and os.path.isfile(report_path):
            try:
                with open(report_path, "r", encoding="utf-8", errors="replace") as fh:
                    report_data = json.load(fh)
            except Exception as exc:
                report_data = {"parse_error": str(exc)}

        if result.get("status") in {"error", "timeout"}:
            return result
        sites = report_data.get("site") if isinstance(report_data, dict) else None
        if not isinstance(sites, list) or any(
            not isinstance(site, dict) or not isinstance(site.get("alerts", []), list)
            or any(not isinstance(alert, dict) for alert in site.get("alerts", []))
            for site in sites
        ):
            return {"status": "error", "error": "ZAP no produjo un informe JSON válido",
                    "raw_output": result.get("raw_output", ""), "report": report_data}

        alerts = []
        for site in sites:
            alerts.extend(site.get("alerts", []) or [])

        risk_counts = {"informational": 0, "low": 0, "medium": 0, "high": 0}
        severity_by_code = {
            "3": "high",
            "2": "medium",
            "1": "low",
            "0": "informational",
        }

        for alert in alerts:
            risk_code = str(alert.get("riskcode", "")).strip()
            severity = severity_by_code.get(risk_code)

            if severity is None:
                risk_text = str(
                    alert.get("risk")
                    or alert.get("riskdesc")
                    or ""
                ).lower()
                risk_name = risk_text.split("(", 1)[0].strip()

                if risk_name == "high":
                    severity = "high"
                elif risk_name == "medium":
                    severity = "medium"
                elif risk_name == "low":
                    severity = "low"
                else:
                    severity = "informational"

            risk_counts[severity] += 1

        if result.get("status") in {"error", "timeout"} and not alerts:
            return result

        return {
            "status": "ok",
            "tool": "zap",
            "target": data.target,
            "alerts": alerts,
            "risk_counts": risk_counts,
            "total_alerts": len(alerts),
            "report": report_data,
            "raw_output": result.get("raw_output", ""),
            "stderr": result.get("stderr", ""),
            "evidence_metadata": {
                "source": "OWASP ZAP 2.17.0",
                "evidence_type": "DAST web autorizado",
                "limitation": "Los alertas de ZAP requieren revisión humana y validación contextual antes de afirmar impacto o explotabilidad.",
            },
        }
    finally:
        if report_path:
            try:
                os.unlink(report_path)
            except OSError:
                pass


@router.post("/httpx")
async def run_httpx(data: HttpxRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("httpx"):
        raise HTTPException(503, "httpx no instalado")
    if not data.targets:
        raise HTTPException(422, "Debés indicar al menos un objetivo HTTP")
    targets_bytes = "\n".join(data.targets).encode("utf-8")
    raw = await run_tool([
        "httpx", "-json", "-silent", "-title", "-tech-detect",
        "-status-code", "-content-length", "-web-server",
    ], timeout=120, stdin_data=targets_bytes)
    if raw.get("status") != "ok":
        return raw
    results = _parse_json_lines(raw.get("raw_output", ""))
    # El CLI puede terminar en cero con todos los hosts inalcanzables.
    # Sin respuestas no hemos acreditado la evaluación de los objetivos.
    if not results:
        return {
            "status": "partial", "results": [], "target_count": len(data.targets),
            "total": 0, "raw_output": raw.get("raw_output", "")[:12000],
            "stderr": raw.get("stderr", "")[:1200],
            "error": "HTTPX no obtuvo respuestas comprobables. Revisar DNS, TLS, conectividad y alcance.",
        }
    return {
        "status": "ok", "results": results, "target_count": len(data.targets),
        "total": len(results), "raw_output": raw.get("raw_output", "")[:12000],
        "note": "Se registran hosts que respondieron; no equivale a cobertura total de objetivos.",
    }


@router.post("/harvester")
async def run_harvester(data: HarvesterRequest, current_user: User = Depends(get_current_user)):
    # No generar archivos globales compartidos entre auditorías concurrentes.
    if tool_available("theHarvester"):
        with tempfile.TemporaryDirectory(prefix="af-harvester-") as workdir:
            output_file = os.path.join(workdir, "harvester")
            return await run_tool([
                "theHarvester", "-d", data.domain, "-b", data.sources,
                "-l", str(data.limit), "-f", output_file,
            ], timeout=180)
    if not tool_available("subfinder"):
        raise HTTPException(503, "theHarvester/subfinder no instalados")
    subfinder = await run_tool(["subfinder", "-d", data.domain, "-silent"], timeout=120)
    crtsh = await run_tool(["bash", f"{TOOLS_DIR}/crtsh_wrap.sh", data.domain], timeout=45)
    hosts = [line.strip() for line in (subfinder.get("raw_output") or "").splitlines() if line.strip()]
    if crtsh.get("status") == "ok":
        for item in crtsh.get("certificates", []):
            name = item.get("name") if isinstance(item, dict) else None
            if name and name not in hosts:
                hosts.append(name)
    success = any(result.get("status") == "ok" for result in (subfinder, crtsh))
    return {
        "status": "ok" if success and subfinder.get("status") == "ok" and crtsh.get("status") == "ok"
                  else "partial" if success else "error",
        "source": "subfinder+crtsh", "domain": data.domain,
        "hosts": hosts[:data.limit], "emails": [],
        "total": len(hosts[:data.limit]), "raw_output": "\n".join(hosts[:data.limit]),
        "sources": {"subfinder": subfinder.get("status"), "crtsh": crtsh.get("status")},
        "note": "Fallback OSINT acotado: no reemplaza las capacidades completas de theHarvester.",
    }


@router.post("/sslscan")
async def run_sslscan(data: SslscanRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("sslscan"):
        raise HTTPException(503, "sslscan no instalado")
    return await run_tool(["bash", f"{TOOLS_DIR}/sslscan_wrap.sh", data.target], timeout=60)


@router.post("/hydra")
async def run_hydra(data: HydraRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("hydra"):
        raise HTTPException(503, "hydra no instalado")
    return await run_tool(["bash", f"{TOOLS_DIR}/hydra_wrap.sh",
        data.target, data.service,
        data.userlist, data.passlist,
        str(data.port or "")], timeout=300)


@router.post("/sqlmap")
async def run_sqlmap(data: SqlmapRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("sqlmap"):
        raise HTTPException(503, "sqlmap no instalado")
    cmd = ["sqlmap", "-u", data.url, "--level", str(data.level), "--risk", str(data.risk),
           "--batch", "--output-dir", "/tmp/sqlmap_out", "--format=json", "--quiet"]
    if data.data:
        cmd += ["--data", data.data]
    return await run_tool(cmd, timeout=300)


@router.post("/banner")
async def run_banner(data: BannerRequest, current_user: User = Depends(get_current_user)):
    return await run_tool(["bash", f"{TOOLS_DIR}/banner_grab.sh",
        data.host, str(data.port), str(data.timeout)], timeout=30)


@router.post("/enum4linux")
async def run_enum4linux(data: Enum4linuxRequest, current_user: User = Depends(get_current_user)):
    budgets = {"quick": 60, "shares": 135, "users": 135, "full": 255}
    if data.profile not in budgets:
        raise HTTPException(422, "Perfil SMB no válido")
    if not smb_enum_available():
        raise HTTPException(503, "No hay herramienta SMB instalada (enum4linux-ng, enum4linux, smbclient o nmap)")
    result = await run_tool(
        ["bash", f"{TOOLS_DIR}/enum4linux_wrap.sh", data.target, data.profile],
        timeout=budgets[data.profile],
    )
    if result.get("status") == "timeout":
        result.setdefault("target", data.target)
        result.setdefault("profile", data.profile)
        result.setdefault("advice", "SMB no respondió dentro del plazo; comprobá disponibilidad del puerto y permisos. No es una vulnerabilidad confirmada.")
    return result


@router.post("/mailsec")
async def run_mailsec(data: MailSecurityRequest, current_user: User = Depends(get_current_user)):
    return await run_tool(["bash", f"{TOOLS_DIR}/mailsec_check.sh", data.domain], timeout=90)


@router.post("/testssl")
async def run_testssl(data: TestsslRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("testssl.sh") and not __import__("os").path.isfile("/opt/testssl.sh/testssl.sh"):
        raise HTTPException(503, "testssl.sh no instalado")
    return await run_tool(["bash", f"{TOOLS_DIR}/testssl_wrap.sh", data.target], timeout=420)


@router.post("/trivy")
async def run_trivy(data: TrivyRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("trivy"):
        raise HTTPException(503, "trivy no instalado")
    scan_type = data.scan_type if data.scan_type in {"image", "fs", "repo"} else "image"
    return await run_tool(["trivy", scan_type, "--quiet", "--format", "json", data.target], timeout=600)


@router.post("/gitleaks")
async def run_gitleaks(data: GitleaksRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("gitleaks"):
        raise HTTPException(503, "gitleaks no instalado")
    with tempfile.TemporaryDirectory(prefix="af-gitleaks-") as tmp:
        report_path = os.path.join(tmp, "findings.json")
        output = await run_tool([
            "gitleaks", "detect", "--source", data.target, "--no-git",
            "--redact", "--report-format", "json", "--report-path", report_path,
        ], timeout=300)
        if output.get("status") == "timeout":
            return {"status": "timeout", "target": data.target,
                    "error": output.get("error", "Se agotó el tiempo de análisis")}
        findings = []
        if os.path.isfile(report_path) and os.path.getsize(report_path):
            try:
                with open(report_path, "r", encoding="utf-8", errors="replace") as file:
                    findings = json.load(file)
            except (ValueError, OSError) as exc:
                return {"status": "error", "target": data.target,
                        "error": f"Informe Gitleaks inválido: {exc}"}
        if not isinstance(findings, list):
            return {"status": "error", "target": data.target,
                    "error": "Gitleaks devolvió un informe con formato inesperado"}
        # Gitleaks devuelve 1 si encuentra secretos: es un hallazgo, no error.
        # Nunca enviar Secret/Match/Line originales a UI, reportes o base.
        safe = []
        # Lista permitida: no enviar propiedades desconocidas (a veces anidadas)
        # que podrían incluir tokens, URLs autenticadas o texto de código.
        safe_fields = {
            "Description", "File", "StartLine", "EndLine", "StartColumn",
            "EndColumn", "RuleID", "Commit", "Date",
        }
        for item in findings:
            if not isinstance(item, dict):
                continue
            record = {key: item[key] for key in safe_fields
                      if key in item and isinstance(item[key], (str, int, float))}
            record.update({"Secret": "[REDACTADO]", "Match": "[REDACTADO]", "Line": "[REDACTADO]"})
            safe.append(record)
        exit_code = output.get("returncode", 0)
        if output.get("status") == "error" and exit_code != 1:
            return {"status": "error", "target": data.target,
                    "error": "Gitleaks no pudo completar el análisis",
                    "returncode": exit_code, "findings": safe, "total": len(safe)}
        return {
            "status": "ok", "target": data.target, "findings": safe,
            "total": len(safe), "scanner_exit_code": exit_code,
            "note": "Las coincidencias sensibles se entregan redactadas y requieren validación controlada.",
        }


@router.post("/semgrep")
async def run_semgrep(data: SemgrepRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("semgrep"):
        raise HTTPException(503, "semgrep no instalado")
    return await run_tool(["semgrep", "--config", data.config, "--json", data.target], timeout=600)


@router.post("/gobuster/dir")
async def run_gobuster(data: FfufRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("gobuster"):
        raise HTTPException(503, "gobuster no instalado")
    wl = {
        "common": f"{WORDLISTS}/common.txt",
        "directory-list-small": f"{WORDLISTS}/directory-list-medium.txt",
        "directory-list-medium": f"{WORDLISTS}/directory-list-medium.txt",
    }.get(data.wordlist, f"{WORDLISTS}/common.txt")
    if not os.path.isfile(wl):
        wl = f"{WORDLISTS}/common.txt"
    return await run_tool(
        ["gobuster", "dir", "-u", data.url, "-w", wl, "-t", str(data.threads), "--no-error", "-q"],
        timeout=300
    )


@router.post("/katana")
async def run_katana(data: KatanaRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("katana"):
        raise HTTPException(503, "katana no instalado")
    depth = max(1, min(data.depth, 5))
    raw = await run_tool(["katana", "-u", data.url, "-d", str(depth), "-j", "-silent"], timeout=300)
    if raw.get("status") != "ok":
        return {**raw, "target": data.url}
    items = _parse_json_lines(raw.get("raw_output", ""))
    return {
        "status": "ok" if items else "partial", "target": data.url,
        "total": len(items), "results": items[:500],
        "raw_output": raw.get("raw_output", "")[:12000],
        "stderr": raw.get("stderr", "")[:1200],
        "note": "Katana no devolvió URLs: no se puede acreditar cobertura de crawling."
                if not items else "URLs descubiertas; cobertura no necesariamente completa.",
    }


@router.post("/arjun")
async def run_arjun(data: ArjunRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("arjun"):
        raise HTTPException(503, "arjun no instalado")
    method = data.method.upper() if data.method.upper() in {"GET", "POST"} else "GET"
    with tempfile.NamedTemporaryFile(prefix="arjun_", suffix=".json", delete=False) as fp:
        report_path = fp.name
    try:
        result = await run_tool(["arjun", "-u", data.url, "-m", method, "-oJ", report_path, "-q"], timeout=300)
        payload = {}
        if os.path.exists(report_path) and os.path.getsize(report_path) > 0:
            try:
                with open(report_path, "r", encoding="utf-8", errors="replace") as fh:
                    payload = json.load(fh)
            except Exception:
                with open(report_path, "r", encoding="utf-8", errors="replace") as fh:
                    payload = {"raw_report": fh.read()[:5000]}
        if result.get("status") != "ok":
            return {**result, "target": data.url, "method": method}
        return {
            "status": "ok" if payload else "partial",
            "target": data.url,
            "method": method,
            "parameters": payload,
            "raw_output": result.get("raw_output", ""),
            "note": "Sin informe JSON de Arjun: el resultado no confirma una evaluación."
                    if not payload else "El informe contiene las observaciones reportadas por Arjun.",
        }
    finally:
        try:
            os.unlink(report_path)
        except OSError:
            pass


@router.post("/dalfox")
async def run_dalfox(data: DalfoxRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("dalfox"):
        raise HTTPException(503, "dalfox no instalado")
    return await run_tool(["dalfox", "url", data.url, "--format", "json", "--silence"], timeout=300)


async def lookup_internetdb(target: str) -> dict:
    """Enriquecimiento pasivo gratuito por IPv4 pública, sin escaneo activo."""
    import httpx
    try:
        ip = ipaddress.ip_address(target)
    except ValueError:
        raise HTTPException(400, "InternetDB requiere una IP pública IPv4 válida")
    if not isinstance(ip, ipaddress.IPv4Address) or not ip.is_global:
        raise HTTPException(400, "InternetDB solo admite IP públicas IPv4")
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            response = await client.get(f"https://internetdb.shodan.io/{ip}")
    except httpx.TimeoutException:
        raise HTTPException(504, "InternetDB no respondió a tiempo")
    except httpx.RequestError:
        raise HTTPException(502, "No se pudo conectar con InternetDB")
    if response.status_code == 404:
        return {
            "status": "ok", "source": "internetdb", "mode": "host",
            "target": str(ip), "ip": str(ip), "found": False,
            "ports": [], "hostnames": [], "vulns": [], "cpes": [],
            "tags": [], "services": [],
            "message": "InternetDB no tiene datos indexados para esta IP.",
            "limitation": "Datos pasivos; no equivalen a una verificación actual.",
        }
    if response.status_code != 200:
        raise HTTPException(502, f"InternetDB devolvió HTTP {response.status_code}")
    try:
        payload = response.json()
    except ValueError:
        raise HTTPException(502, "InternetDB devolvió una respuesta no válida")
    if not isinstance(payload, dict):
        raise HTTPException(502, "InternetDB devolvió un formato inesperado")
    return {
        "status": "ok", "source": "internetdb", "mode": "host",
        "target": str(ip), "ip": payload.get("ip", str(ip)), "found": True,
        "ports": payload.get("ports") or [],
        "hostnames": payload.get("hostnames") or [],
        "vulns": payload.get("vulns") or [],
        "cpes": payload.get("cpes") or [],
        "tags": payload.get("tags") or [],
        "services": [],
        "message": "Consulta gratuita realizada con Shodan InternetDB (sin API key).",
        "limitation": "Puertos y CVEs indexados; las CVEs pueden ser no verificadas. No constituye un escaneo activo.",
    }


async def lookup_internetdb_domain(target: str) -> dict:
    """Enriquece las IPv4 públicas que DNS resuelve actualmente para un dominio."""
    domain = normalize_domain_target(target)
    if (
        len(domain) > 253 or "." not in domain or
        not all(label and len(label) <= 63 and label.replace("-", "").isalnum()
                and not label.startswith("-") and not label.endswith("-")
                for label in domain.split("."))
    ):
        raise HTTPException(400, "Ingresá un nombre de dominio DNS válido")

    resolved = await asyncio.to_thread(resolve_domain_ips, domain)
    public_ips = [
        ip for ip in resolved
        if isinstance(ipaddress.ip_address(ip), ipaddress.IPv4Address)
        and ipaddress.ip_address(ip).is_global
    ][:4]

    hosts = []
    errors = []
    for ip in public_ips:
        try:
            item = await lookup_internetdb(ip)
            if item.get("found"):
                hosts.append({
                    "ip": item["ip"],
                    "ports": item.get("ports", []),
                    "hostnames": item.get("hostnames", []),
                    "vulns": item.get("vulns", []),
                    "cpes": item.get("cpes", []),
                    "tags": item.get("tags", []),
                    "source": "internetdb",
                })
        except HTTPException as exc:
            errors.append({"ip": ip, "status": exc.status_code})

    if errors and not hosts and len(errors) == len(public_ips):
        raise HTTPException(502, "InternetDB no pudo consultar las direcciones públicas resueltas")

    return {
        "status": "ok", "source": "internetdb", "mode": "domain",
        "target": domain, "domain": domain, "found": bool(hosts),
        "resolved_ips": public_ips, "hosts": hosts,
        "total": len(hosts), "records": [],
        "partial_errors": errors,
        "message": (
            "Consulta DNS + InternetDB gratuita. Se consultan hasta 4 IPv4 públicas "
            "resueltas actualmente, sin API key."
        ),
        "limitation": (
            "No equivale al inventario DNS de Shodan: solo IPs actualmente resueltas; "
            "pueden pertenecer a CDN o proxies. Puertos y CVE indexados no están validados."
        ),
    }


@router.post("/shodan/lookup")
async def shodan_lookup(
    data: ShodanLookupRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    target = data.target.strip()
    if not target:
        raise HTTPException(400, "Target requerido")

    mode = (data.mode or "auto").lower()
    if mode == "auto":
        try:
            ipaddress.ip_address(target)
            mode = "host"
        except ValueError:
            normalized = normalize_domain_target(target)
            mode = "domain" if " " not in target and (normalized == target.lower().strip() or "." in normalized) else "count"
            target = normalized if mode == "domain" else target

    if mode == "internetdb":
        return await lookup_internetdb(target)

    key = (await get_setting(db, "shodan_api_key", os.getenv("SHODAN_API_KEY", ""))).strip()
    if not key:
        if mode == "host":
            return await lookup_internetdb(target)
        if mode == "domain":
            return await lookup_internetdb_domain(target)
        raise HTTPException(403, "Esta consulta requiere permisos de Shodan API; InternetDB gratuito no admite búsquedas avanzadas.")

    try:
        import httpx
        async with httpx.AsyncClient(timeout=20) as client:
            if mode == "host":
                try:
                    ipaddress.ip_address(target)
                except ValueError:
                    raise HTTPException(400, "Modo host requiere una IP válida")
                r = await client.get(
                    f"https://api.shodan.io/shodan/host/{target}",
                    params={"key": key, "history": str(bool(data.history)).lower(), "minify": "false"},
                )
            elif mode == "domain":
                target = normalize_domain_target(target)
                r = await client.get(
                    f"https://api.shodan.io/dns/domain/{target}",
                    params={"key": key},
                )
            elif mode == "count":
                r = await client.get(
                    "https://api.shodan.io/shodan/host/count",
                    params={"key": key, "query": target, "facets": "port,org,country"},
                )
            else:
                raise HTTPException(400, "Modo inválido. Usá auto, host, domain o count.")

        if r.status_code in {401, 403}:
            if mode == "host":
                return await lookup_internetdb(target)
            if mode == "domain":
                return await lookup_internetdb_domain(target)
            raise HTTPException(
                r.status_code,
                "Tu cuenta de Shodan no tiene permisos para esta consulta. "
                "Probá InternetDB gratuito con una IP pública."
            )
        if r.status_code == 404 and mode != "domain":
            return {"status": "ok", "source": "shodan", "mode": mode, "target": target, "found": False, "message": "Shodan no tiene datos para el objetivo"}
        if r.status_code >= 400 and mode != "domain":
            raise HTTPException(r.status_code, f"Shodan respondió error: {r.text[:300]}")

        payload = r.json() if r.status_code < 400 else {}
        if mode == "host":
            services = payload.get("data", [])
            vulns = sorted(list((payload.get("vulns") or {}).keys()))
            return {
                "status": "ok",
                "source": "shodan",
                "mode": mode,
                "target": target,
                "found": True,
                "ip": payload.get("ip_str"),
                "org": payload.get("org"),
                "isp": payload.get("isp"),
                "hostnames": payload.get("hostnames", []),
                "ports": payload.get("ports", []),
                "vulns": vulns,
                "services": [
                    {
                        "port": item.get("port"),
                        "transport": item.get("transport"),
                        "product": item.get("product"),
                        "version": item.get("version"),
                        "hostnames": item.get("hostnames", []),
                        "ssl": bool(item.get("ssl")),
                        "timestamp": item.get("timestamp"),
                        "banner": (item.get("data") or "")[:700],
                    }
                    for item in services[:50]
                ],
            }
        if mode == "domain":
            records = payload.get("data", [])
            resolved_ips = resolve_domain_ips(target)
            host_results = []
            for ip in resolved_ips[:8]:
                hr = await client.get(
                    f"https://api.shodan.io/shodan/host/{ip}",
                    params={"key": key, "history": "false", "minify": "false"},
                )
                if hr.status_code == 200:
                    hp = hr.json()
                    host_results.append({
                        "ip": hp.get("ip_str", ip),
                        "org": hp.get("org"),
                        "isp": hp.get("isp"),
                        "hostnames": hp.get("hostnames", []),
                        "ports": hp.get("ports", []),
                        "vulns": sorted(list((hp.get("vulns") or {}).keys())),
                        "services": [
                            {
                                "port": item.get("port"),
                                "transport": item.get("transport"),
                                "product": item.get("product"),
                                "version": item.get("version"),
                                "timestamp": item.get("timestamp"),
                                "banner": (item.get("data") or "")[:500],
                            }
                            for item in (hp.get("data") or [])[:20]
                        ],
                    })
            count_payload = {}
            count_query = f"hostname:{target}"
            cr = await client.get(
                "https://api.shodan.io/shodan/host/count",
                params={"key": key, "query": count_query, "facets": "port,org"},
            )
            if cr.status_code == 200:
                count_payload = cr.json()
            return {
                "status": "ok",
                "source": "shodan",
                "mode": mode,
                "target": target,
                "domain": payload.get("domain", target),
                "tags": payload.get("tags", []),
                "total": len(records),
                "records": records[:150],
                "resolved_ips": resolved_ips,
                "hosts": host_results,
                "query": count_query,
                "query_total": count_payload.get("total"),
                "facets": count_payload.get("facets", {}),
            }
        return {
            "status": "ok",
            "source": "shodan",
            "mode": mode,
            "target": target,
            "total": payload.get("total", 0),
            "facets": payload.get("facets", {}),
        }
    except HTTPException:
        raise
    except Exception as exc:
        raise HTTPException(502, f"No se pudo consultar Shodan: {str(exc)}")


# ─── Nuevas herramientas ──────────────────────────────────────

class WhatWebRequest(BaseModel):
    url: str

class Wafw00fRequest(BaseModel):
    url: str

class SearchsploitRequest(BaseModel):
    query: str
    type: str = "all"   # all | webapps | local | remote

class ExploitValidationRequest(BaseModel):
    target: str
    finding: str
    cve_id: Optional[str] = None
    service: Optional[str] = None
    mode: str = "safe"  # safe | controlled

class HashcatRequest(BaseModel):
    hash: str
    mode: str = "0"     # 0=MD5 100=SHA1 1000=NTLM 1800=sha512crypt 3200=bcrypt
    wordlist: str = "/opt/wordlists/rockyou.txt"

class JohnRequest(BaseModel):
    hash: str
    format: str = "auto"
    wordlist: str = "/opt/wordlists/rockyou.txt"

class MasscanRequest(BaseModel):
    target: str
    ports: str = "1-10000"
    rate: int = 1000

class KerbruteRequest(BaseModel):
    domain: str
    dc_ip: str
    action: str = "userenum"   # userenum | bruteuser | passwordspray
    wordlist: Optional[str] = None
    user: Optional[str] = None
    password: Optional[str] = None

class ImpacketRequest(BaseModel):
    tool: str     # secretsdump | getuserspns | getnpusers | lookupsid
    target: str
    domain: str
    username: str
    password: str

class CrtshRequest(BaseModel):
    domain: str


@router.post("/whatweb")
async def run_whatweb(data: WhatWebRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("whatweb"):
        raise HTTPException(503, "whatweb no instalado")
    return await run_tool(["bash", f"{TOOLS_DIR}/whatweb_wrap.sh", data.url], timeout=30)


@router.post("/wafw00f")
async def run_wafw00f(data: Wafw00fRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("wafw00f"):
        raise HTTPException(503, "wafw00f no instalado")
    return await run_tool(["bash", f"{TOOLS_DIR}/wafw00f_wrap.sh", data.url], timeout=30)


@router.post("/searchsploit")
async def run_searchsploit(data: SearchsploitRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("searchsploit"):
        raise HTTPException(503, "searchsploit no instalado")
    return await run_tool(["bash", f"{TOOLS_DIR}/searchsploit_wrap.sh", data.query, data.type], timeout=30)


def _is_http_target(target: str) -> bool:
    parsed = urlparse(target if "://" in target else f"http://{target}")
    return parsed.scheme in {"http", "https"} and bool(parsed.netloc)


def _normalize_http_target(target: str) -> str:
    return target if "://" in target else f"http://{target}"


def _extract_http_headers(raw: str) -> dict:
    headers = {}
    status_line = ""
    for line in raw.splitlines():
        if line.startswith("HTTP/"):
            status_line = line.strip()
            continue
        if not line.strip():
            if status_line:
                break
            continue
        if ":" in line:
            key, value = line.split(":", 1)
            headers[key.strip().lower()] = value.strip()
    return {"status_line": status_line, "headers": headers}


def _parse_json_lines(raw: str) -> list:
    items = []
    for line in (raw or "").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            items.append(json.loads(line))
        except json.JSONDecodeError:
            pass
    return items


def _controlled_playbook(target: str, finding: str, cve_id: str, service: str) -> list:
    text = f"{finding} {cve_id} {service}".lower()
    http_target = _normalize_http_target(target) if _is_http_target(target) else target
    steps = [
        {
            "title": "Confirmar alcance y ventana",
            "risk": "control",
            "command": "Validar proyecto, RoE, target en scope, exclusiones y ventana horaria antes de ejecutar PoC.",
            "executes_automatically": False,
        },
        {
            "title": "Congelar evidencia base",
            "risk": "low",
            "command": f"curl -k -i -sS --max-time 8 {http_target}",
            "executes_automatically": True,
        },
    ]
    if "sql" in text or "sqli" in text or "injection" in text:
        steps.append({
            "title": "Validar SQLi con bajo riesgo",
            "risk": "medium",
            "command": f"sqlmap -u '{target}' --batch --risk=1 --level=1 --smart --threads=1 --delay=0.5",
            "executes_automatically": False,
        })
    if "apache" in text and ("cve-2021-41773" in text or "path traversal" in text or "traversal" in text):
        steps.append({
            "title": "PoC Apache path traversal con archivo canario",
            "risk": "medium",
            "command": f"curl -k --path-as-is '{http_target}/cgi-bin/.%2e/.%2e/.%2e/.%2e/AUTHORIZED_CANARY.txt'",
            "executes_automatically": False,
            "note": "Usar un archivo canario autorizado, nunca archivos sensibles del sistema.",
        })
    if "default" in text or "credential" in text or "login" in text or "password" in text:
        steps.append({
            "title": "Validar credenciales con listas autorizadas",
            "risk": "high",
            "command": "hydra -L authorized_users.txt -P authorized_passwords.txt -f -u -t 4 TARGET SERVICE",
            "executes_automatically": False,
        })
    if cve_id:
        steps.append({
            "title": "Reproducir template CVE especifico",
            "risk": "low",
            "command": f"nuclei -u '{http_target}' -id {cve_id.lower()} -j -silent",
            "executes_automatically": True,
        })
    steps.append({
        "title": "Criterio de salida",
        "risk": "control",
        "command": "Detener si aparece error 5xx sostenido, degradacion, credenciales reales no autorizadas o dato sensible inesperado.",
        "executes_automatically": False,
    })
    return steps


@router.post("/exploit-validation")
async def validate_exploitability(data: ExploitValidationRequest, current_user: User = Depends(get_current_user)):
    target = data.target.strip()
    finding = data.finding.strip()
    cve_id = (data.cve_id or "").strip().upper()
    service = (data.service or "").strip()
    mode = "controlled" if (data.mode or "").strip().lower() == "controlled" else "safe"
    if not target or not finding:
        raise HTTPException(400, "target y finding son obligatorios")

    query = " ".join(part for part in [cve_id, service, finding] if part).strip()
    evidence = {
        "public_exploits": [],
        "nuclei_matches": [],
        "http_probe": None,
        "controlled_checks": [],
        "version_signals": [],
    }
    commands = []
    manual_playbook = _controlled_playbook(target, finding, cve_id, service) if mode == "controlled" else []

    if tool_available("searchsploit"):
        search = await run_tool(["bash", f"{TOOLS_DIR}/searchsploit_wrap.sh", query, "remote"], timeout=30)
        evidence["public_exploits"] = search.get("exploits", [])[:8] if search.get("status") == "ok" else []
        commands.append(f"searchsploit {query}")

    if cve_id and _is_http_target(target) and tool_available("nuclei"):
        template_error = await ensure_nuclei_templates()
        if not template_error:
            nuclei_cmd = [
                "nuclei", "-u", _normalize_http_target(target),
                "-id", cve_id.lower(),
                "-j", "-silent", "-timeout", "6", "-retries", "1",
            ]
            nuclei = await run_tool(nuclei_cmd, timeout=180)
            evidence["nuclei_matches"] = _parse_json_lines(nuclei.get("raw_output", ""))[:10]
            commands.append(f"nuclei -u {_normalize_http_target(target)} -id {cve_id.lower()} -j -silent")

    if _is_http_target(target):
        http_target = _normalize_http_target(target)
        curl = await run_tool(["curl", "-k", "-i", "-sS", "--max-time", "8", "-X", "GET", http_target], timeout=15)
        raw = curl.get("raw_output", "")
        parsed = _extract_http_headers(raw)
        headers = parsed["headers"]
        server = headers.get("server", "")
        powered = headers.get("x-powered-by", "")
        if server:
            evidence["version_signals"].append(f"Server: {server}")
        if powered:
            evidence["version_signals"].append(f"X-Powered-By: {powered}")
        evidence["http_probe"] = {
            "status_line": parsed["status_line"],
            "server": server,
            "x_powered_by": powered,
            "sample": raw[:1200],
            "error": curl.get("error") if curl.get("status") == "error" else None,
        }
        commands.append(f"curl -k -i -sS --max-time 8 {http_target}")

        if mode == "controlled":
            options = await run_tool(["curl", "-k", "-i", "-sS", "--max-time", "8", "-X", "OPTIONS", http_target], timeout=15)
            evidence["controlled_checks"].append({
                "name": "HTTP OPTIONS",
                "status": options.get("status"),
                "summary": _extract_http_headers(options.get("raw_output", "")).get("status_line") or options.get("error") or "sin respuesta",
                "sample": options.get("raw_output", "")[:800],
            })
            commands.append(f"curl -k -i -sS --max-time 8 -X OPTIONS {http_target}")

            if tool_available("whatweb"):
                fingerprint = await run_tool(["bash", f"{TOOLS_DIR}/whatweb_wrap.sh", http_target], timeout=30)
                evidence["controlled_checks"].append({
                    "name": "WhatWeb fingerprint",
                    "status": fingerprint.get("status"),
                    "summary": f"{len(fingerprint.get('results', []))} resultado(s)" if isinstance(fingerprint.get("results"), list) else fingerprint.get("error", "fingerprint ejecutado"),
                    "sample": json.dumps(fingerprint, ensure_ascii=False)[:1000],
                })
                commands.append(f"whatweb {http_target}")

    confirmed = bool(evidence["nuclei_matches"])
    correlated = bool(evidence["public_exploits"] or evidence["version_signals"])
    validation_level = "confirmed" if confirmed else "candidate" if correlated else "not_enough_evidence"
    summary_map = {
        "confirmed": "Hay evidencia tecnica reproducible de explotabilidad controlada.",
        "candidate": "Hay correlacion de version/CVE o PoC publica; falta PoC especifica no destructiva para confirmar impacto.",
        "not_enough_evidence": "No alcanza para afirmar explotabilidad; solo queda como hallazgo potencial hasta ampliar evidencia.",
    }
    proof_lines = [
        f"Target: {target}",
        f"Hallazgo: {finding}",
        f"CVE: {cve_id or 'No informado'}",
        f"Nivel de validacion: {validation_level}",
        f"Resumen: {summary_map[validation_level]}",
    ]
    if evidence["http_probe"]:
        proof_lines.append(f"HTTP: {evidence['http_probe'].get('status_line') or 'sin status'}")
    if evidence["version_signals"]:
        proof_lines.append("Banners: " + " | ".join(evidence["version_signals"]))
    if evidence["nuclei_matches"]:
        ids = [m.get("template-id", "") for m in evidence["nuclei_matches"] if m.get("template-id")]
        proof_lines.append("Nuclei templates: " + ", ".join(ids[:5]))
    if evidence["public_exploits"]:
        titles = [e.get("title", "") for e in evidence["public_exploits"] if e.get("title")]
        proof_lines.append("PoCs publicas correlacionadas: " + " | ".join(titles[:3]))
    if evidence["controlled_checks"]:
        proof_lines.append("Pruebas controladas: " + ", ".join(item["name"] for item in evidence["controlled_checks"]))

    return {
        "status": "ok",
        "mode": mode,
        "automation_level": "PoC controlada" if mode == "controlled" else "Seguro / evidencia pasiva",
        "target": target,
        "finding": finding,
        "cve_id": cve_id or None,
        "validation_level": validation_level,
        "summary": summary_map[validation_level],
        "evidence": evidence,
        "commands": commands,
        "manual_playbook": manual_playbook,
        "report_block": "\n".join(proof_lines),
        "next_actions": [
            "Adjuntar esta salida como evidencia del hallazgo.",
            "Si el nivel es candidate, validar parche/configuracion exacta antes de afirmar explotacion.",
            "Ejecutar pasos manuales del playbook solo si estan autorizados por RoE y con criterio de rollback.",
        ],
        "guardrails": [
            "No ejecuta payloads destructivos ni obtiene shells automaticamente.",
            "No modifica datos del objetivo.",
            "Las pruebas automaticas se limitan a lectura, fingerprinting y templates Nuclei acotados por CVE.",
            "Los pasos de impacto medio/alto quedan como comandos asistidos, no ejecucion ciega.",
        ],
    }


@router.post("/hashcat")
async def run_hashcat(data: HashcatRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("hashcat"):
        raise HTTPException(503, "hashcat no instalado")
    return await run_tool(
        ["bash", f"{TOOLS_DIR}/hashcat_wrap.sh", data.hash, data.mode, data.wordlist],
        timeout=300
    )


@router.post("/john")
async def run_john(data: JohnRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("john"):
        raise HTTPException(503, "john no instalado")
    return await run_tool(
        ["bash", f"{TOOLS_DIR}/john_wrap.sh", data.hash, data.format, data.wordlist],
        timeout=300
    )


@router.post("/masscan")
async def run_masscan(data: MasscanRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("masscan"):
        raise HTTPException(503, "masscan no instalado")
    return await run_tool(
        ["bash", f"{TOOLS_DIR}/masscan_wrap.sh", data.target, data.ports, str(data.rate)],
        timeout=300
    )


@router.post("/kerbrute")
async def run_kerbrute(data: KerbruteRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("kerbrute"):
        raise HTTPException(503, "kerbrute no instalado")
    return await run_tool([
        "bash", f"{TOOLS_DIR}/kerbrute_wrap.sh",
        data.domain, data.dc_ip, data.action,
        data.wordlist or "", data.user or "", data.password or ""
    ], timeout=300)


@router.post("/impacket")
async def run_impacket(data: ImpacketRequest, current_user: User = Depends(get_current_user)):
    return await run_tool([
        "bash", f"{TOOLS_DIR}/impacket_wrap.sh",
        data.tool, data.target, data.domain, data.username, data.password
    ], timeout=120)


@router.post("/crtsh")
async def run_crtsh(data: CrtshRequest, current_user: User = Depends(get_current_user)):
    return await run_tool(["bash", f"{TOOLS_DIR}/crtsh_wrap.sh", data.domain], timeout=30)


# ─── Exploit suggester ───────────────────────────────────────

class ExploitSuggestRequest(BaseModel):
    query: str   # "apache 2.4.49" | "ssh openssh 7.4" | "wordpress 5.8"

class RevShellRequest(BaseModel):
    ip: str
    port: int
    shell_type: str = "all"  # bash | python3 | php | netcat | powershell | all

class TorStatusRequest(BaseModel):
    pass


@router.post("/exploit-suggest")
async def exploit_suggest(data: ExploitSuggestRequest, current_user: User = Depends(get_current_user)):
    return await run_tool(["bash", f"{TOOLS_DIR}/exploit_suggest.sh", data.query], timeout=30)


@router.post("/revshell")
async def revshell_gen(data: RevShellRequest, current_user: User = Depends(get_current_user)):
    return await run_tool(
        ["bash", f"{TOOLS_DIR}/revshell_gen.sh", data.ip, str(data.port), data.shell_type],
        timeout=10
    )


@router.post("/netexec")
async def run_netexec(data: ImpacketRequest, current_user: User = Depends(get_current_user)):
    if not tool_available("netexec") and not tool_available("nxc"):
        raise HTTPException(503, "netexec no instalado")
    cmd_tool = "netexec" if tool_available("netexec") else "nxc"
    return await run_tool(
        [cmd_tool, "smb", data.target, "-u", data.username, "-p", data.password, "--shares"],
        timeout=60
    )
