"""Router de Auditoría guiada.

Genera un plan recomendado para auditorías internas o externas y puede
bootstrapear un proyecto con tareas iniciales, notas metodológicas y entregables.
"""

from __future__ import annotations

import asyncio
import base64
import json
import ipaddress
import os
import re
from datetime import date, datetime, timezone, timedelta
from typing import Optional, List
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, Field
from sqlalchemy.ext.asyncio import AsyncSession

from auth import get_current_user, get_project_for_user, User
from database import get_db, AsyncSessionLocal
from sqlalchemy import select, text

from models import Project, Scan, Note, Vulnerability
from routers.tools import run_tool, tool_available
from routers.results import ensure_asset, ensure_vulnerability, ensure_alert

router = APIRouter()


def smb_enum_available() -> bool:
    return tool_available("enum4linux") or tool_available("enum4linux-ng") or tool_available("smbclient") or tool_available("nmap")


def netexec_available() -> bool:
    return tool_available("netexec") or tool_available("nxc")


def extract_cve_id(*values) -> Optional[str]:
    for value in values:
        if not value:
            continue
        if isinstance(value, str):
            match = re.search(r"\bCVE-\d{4}-\d{4,7}\b", value, re.IGNORECASE)
            if match:
                return match.group(0).upper()
        elif isinstance(value, list):
            found = extract_cve_id(*value)
            if found:
                return found
        elif isinstance(value, dict):
            found = extract_cve_id(*value.values())
            if found:
                return found
    return None


def extract_cvss_score(*values) -> Optional[float]:
    for value in values:
        if value is None:
            continue
        if isinstance(value, (int, float)) and 0 <= float(value) <= 10:
            return round(float(value), 1)
        if isinstance(value, str):
            match = re.search(r"\bCVSS(?:\s*v[23](?:\.\d)?)?\s*[:=]?\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)\b", value, re.I)
            if match:
                return round(float(match.group(1)), 1)
        elif isinstance(value, list):
            found = extract_cvss_score(*value)
            if found is not None:
                return found
        elif isinstance(value, dict):
            for key in ("cvss-score", "cvss_score", "cvss", "score", "baseScore"):
                if key in value:
                    found = extract_cvss_score(value[key])
                    if found is not None:
                        return found
            found = extract_cvss_score(*value.values())
            if found is not None:
                return found
    return None


def exploitation_guidance(service: str = "", target: str = "", cve_id: Optional[str] = None, context: str = "") -> str:
    text_l = f"{service} {context}".lower()
    lines = []
    if cve_id:
        lines.append(f"Validar {cve_id} en entorno autorizado con template Nuclei específico y búsqueda en Exploit-DB/Metasploit antes de cualquier PoC.")
    if "smb" in text_l or "445" in text_l:
        lines.append(f"Explotación controlada: enumerar shares/usuarios con enum4linux-ng o smbclient -L {target} -N; luego validar signing, null sessions y CVE SMB con nmap --script smb-vuln* {target}.")
        lines.append("Remediación: deshabilitar acceso anónimo/guest, exigir SMB signing, segmentar 445/139 y revisar permisos de shares.")
    elif "ssh" in text_l or "22" in text_l:
        lines.append(f"Explotación controlada: probar credenciales autorizadas o listas acotadas con hydra -L users.txt -P passwords.txt ssh://{target}; no ejecutar fuerza bruta fuera de ventana aprobada.")
        lines.append("Remediación: MFA, bloqueo por intentos, deshabilitar password auth si es posible y limitar origen por ACL/VPN.")
    elif "rdp" in text_l or "3389" in text_l:
        lines.append(f"Explotación controlada: verificar NLA y exposición con nmap --script rdp-enum-encryption,rdp-vuln-ms12-020 {target}.")
        lines.append("Remediación: exponer RDP solo por VPN/bastion, NLA obligatorio, MFA y políticas de lockout.")
    elif any(s in text_l for s in ["http", "https", "web", "nuclei"]):
        lines.append(f"Explotación controlada: reproducir el hallazgo con curl/nuclei contra {target}, capturando request/response y evitando payloads destructivos.")
        lines.append("Remediación: aplicar parche/configuración recomendada, endurecer headers/WAF y retestar el endpoint afectado.")
    elif any(s in text_l for s in ["redis", "mongodb", "mysql", "mssql", "postgres", "elasticsearch"]):
        lines.append(f"Explotación controlada: validar acceso no autenticado y versión del servicio en {target} con cliente nativo o nmap scripts de auditoría.")
        lines.append("Remediación: cerrar exposición, exigir autenticación, restringir bind/listen y rotar credenciales.")
    else:
        lines.append(f"Explotación controlada: confirmar versión y configuración en {target}, buscar CVE por producto/versión y probar solo PoC no destructiva autorizada.")
        lines.append("Remediación: reducir exposición, aplicar parche o hardening del servicio y documentar retest.")
    return "\n".join(lines)


class AuditWizardRequest(BaseModel):
    audit_type: str = Field(default="external", pattern="^(internal|external)$")
    project_name: Optional[str] = None
    company_name: str
    auditor_name: str
    technical_reference: str
    objective: str
    scope: str
    logo_url: Optional[str] = None
    additional_notes: Optional[str] = None
    include_web: bool = True
    include_identity: bool = True


def build_audit_plan(data: AuditWizardRequest) -> dict:
    is_internal = data.audit_type == "internal"
    phases = [
        {
            "name": "Kickoff y alcance",
            "description": "Validar objetivo, alcance, ventanas autorizadas, contactos y criterios de éxito.",
            "output": "Acta de inicio, alcance confirmado y reglas de ejecución.",
        },
        {
            "name": "Inventario y superficie",
            "description": "Enumerar activos, servicios, dominios, subdominios y dependencias visibles.",
            "output": "Mapa inicial de superficie y activos priorizados.",
        },
        {
            "name": "Validación técnica controlada",
            "description": "Probar exposición, configuraciones débiles y vectores de riesgo con foco en evidencia.",
            "output": "Hallazgos preliminares con evidencia y severidad estimada.",
        },
        {
            "name": "Análisis de impacto",
            "description": "Cruzar explotación posible, sensibilidad del activo y exposición real para priorizar remediación.",
            "output": "Matriz de riesgo y orden de remediación.",
        },
        {
            "name": "Cierre y entregables",
            "description": "Preparar informe ejecutivo, técnico, anexos de evidencia y plan de retest.",
            "output": "Paquete de entrega final listo para cliente.",
        },
    ]
    if is_internal:
        phases.insert(
            2,
            {
                "name": "Enumeración interna",
                "description": "Revisar SMB, LDAP, Kerberos, shares, hosts y rutas de identidad relevantes.",
                "output": "Contexto de exposición interna e identidad.",
            },
        )
    else:
        phases.insert(
            2,
            {
                "name": "Reconocimiento externo",
                "description": "Descubrir DNS, IPs, TLS, headers, WAF y servicios expuestos hacia internet.",
                "output": "Superficie externa documentada.",
            },
        )

    recommended_scans = [
        {
            "name": "Descubrimiento inicial",
            "type": "recon",
            "target": data.scope,
            "description": "Base para descubrir activos y priorizar la auditoría.",
        },
        {
            "name": "Puertos y servicios",
            "type": "nmap",
            "target": data.scope,
            "description": "Mapa de exposición y servicios publicados.",
        },
    ]
    if data.include_web:
        recommended_scans.extend([
            {
                "name": "Fingerprint web",
                "type": "web",
                "target": data.scope,
                "description": "Tecnologías, WAF, headers y contenido expuesto.",
            },
            {
                "name": "TLS y certificados",
                "type": "tls",
                "target": data.scope,
                "description": "Verificación de cifrado, certificados y errores de configuración.",
            },
        ])
    if is_internal and data.include_identity:
        recommended_scans.extend([
            {
                "name": "Enumeración identidad",
                "type": "ad_enum",
                "target": data.scope,
                "description": "Validación de SMB, LDAP, Kerberos y exposición de identidad.",
            },
            {
                "name": "Revisión de hardening",
                "type": "hardening",
                "target": data.company_name,
                "description": "Chequeo de postura básica de seguridad en activos internos.",
            },
        ])

    deliverables = [
        "Resumen ejecutivo con riesgo global",
        "Informe técnico con evidencia y remediación",
        "Anexo de activos y superficie",
        "Matriz de severidad y priorización",
        "Checklist de retest y cierre",
        "Documentación metodológica explicativa",
    ]

    return {
        "audit_type": data.audit_type,
        "title": f"Auditoría {'Interna' if is_internal else 'Externa'} - {data.company_name}",
        "phases": phases,
        "deliverables": deliverables,
        "recommended_scans": recommended_scans,
        "step_by_step": [
            "1. Confirmar alcance, autorizaciones y contactos.",
            "2. Levantar inventario de superficie y activos críticos.",
            "3. Ejecutar validaciones técnicas controladas.",
            "4. Consolidar evidencia y priorización de riesgos.",
            "5. Emitir entregables y plan de retest.",
        ],
        "summary": (
            f"Auditoría {data.audit_type} para {data.company_name}. "
            f"Auditor: {data.auditor_name}. Referente técnico: {data.technical_reference}. "
            f"Objetivo: {data.objective}."
        ),
    }


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def split_scope_items(scope: str) -> list[str]:
    items: list[str] = []
    for piece in re.split(r"[\n,;]+", scope or ""):
        cleaned = piece.strip()
        if cleaned:
            items.append(cleaned)
    return items or ([scope.strip()] if scope and scope.strip() else [])


def classify_scope_item(item: str) -> dict:
    value = item.strip()
    if not value:
        return {"kind": "text", "value": value}
    try:
        network = ipaddress.ip_network(value, strict=False)
        return {"kind": "cidr" if network.num_addresses > 1 else "ip", "value": value}
    except Exception:
        pass
    if value.startswith("http://") or value.startswith("https://"):
        parsed = urlparse(value)
        return {
            "kind": "url",
            "value": value,
            "host": parsed.hostname or value,
            "scheme": parsed.scheme or "https",
        }
    if re.fullmatch(r"[A-Za-z0-9.-]+", value) and "." in value:
        return {"kind": "domain", "value": value}
    return {"kind": "text", "value": value}


def normalize_url(value: str) -> str:
    if value.startswith("http://") or value.startswith("https://"):
        return value
    return f"https://{value}"


def is_probable_domain(value: str) -> bool:
    if not value or "://" in value:
        return False
    try:
        ipaddress.ip_network(value, strict=False)
        return False
    except Exception:
        return bool(re.fullmatch(r"[A-Za-z0-9.-]+\.[A-Za-z]{2,}", value.strip()))


def summarize_tool_result(task: dict, result: dict) -> str:
    tool_name = task["name"]
    target = task["target"]
    if result.get("status") == "timeout":
        return f"{tool_name} sobre {target} excedio el tiempo maximo"
    if result.get("status") == "error":
        error = str(result.get("error") or result.get("stderr") or "error desconocido")
        return f"{tool_name} sobre {target} fallo: {error[:240]}"
    raw = str(result.get("raw_output") or "")
    if raw:
        return f"{tool_name} sobre {target} completo con salida: {raw[:240]}"
    return f"{tool_name} sobre {target} completo"


def build_audit_automation(data: AuditWizardRequest) -> list[dict]:
    items = split_scope_items(data.scope)
    tasks: list[dict] = []

    def add_task(name: str, type_: str, target: str, command: list[str], timeout: int, description: str, available: bool = True):
        tasks.append({
            "name": name,
            "type": type_,
            "target": target,
            "command": command,
            "timeout": timeout,
            "description": description,
            "available": available,
        })

    def add_internal_identity_tasks(value: str):
        add_task("Hydra SSH", "hydra", value, ["bash", "/opt/scripts/hydra_wrap.sh", value, "ssh", "admin,root,administrator,user", "admin,password,123456,root,toor", "22"], 120, "Validación de credenciales débiles en SSH si el servicio está expuesto.", tool_available("hydra"))
        add_task("Hydra SMB", "hydra", value, ["bash", "/opt/scripts/hydra_wrap.sh", value, "smb", "admin,administrator,user", "admin,password,Password123,123456", "445"], 120, "Validación de credenciales débiles en SMB si el servicio está expuesto.", tool_available("hydra"))
        add_task("SMB vuln scripts", "nmap_smb_vuln", value, ["nmap", "-Pn", "-p", "139,445", "--script", "smb-vuln*,smb-enum-shares,smb-enum-users", value], 360, "Validación de CVE y exposición SMB con NSE.", tool_available("nmap"))
        add_task("Enumeracion SMB", "enum4linux", value, ["bash", "/opt/scripts/enum4linux_wrap.sh", value], 75, "Enumeracion de shares, usuarios y metadatos SMB/Samba.", smb_enum_available())
        add_task("Movimiento lateral", "netexec", value, ["bash", "-lc", f"(nxc smb '{value}' -u '' -p '' || netexec smb '{value}' -u '' -p '')"], 180, "Enumeración básica de SMB/AD.", netexec_available())

    for raw_item in items[:3]:
        scope = classify_scope_item(raw_item)
        kind = scope["kind"]
        value = scope["value"]

        if kind == "url":
            host = scope.get("host") or value
            add_task("Recon web", "web_recon", value, ["bash", "/opt/scripts/web_recon.sh", value], 150, "Fingerprint web, cabeceras, WAF y tecnologia detectada.", tool_available("whatweb") or tool_available("wafw00f") or tool_available("nikto"))
            add_task("HTTPX", "httpx", value, ["bash", "-lc", f"printf '%s\\n' '{value}' | httpx -json -silent -title -tech-detect -status-code -content-length -web-server || true"], 120, "Probing HTTP y fingerprint rápido.", tool_available("httpx"))
            add_task("WhatWeb", "whatweb", value, ["bash", "-lc", f"whatweb {normalize_url(value)} || true"], 60, "Tecnologías y metadatos web.", tool_available("whatweb"))
            add_task("WAFW00F", "wafw00f", value, ["bash", "-lc", f"wafw00f {normalize_url(value)} || true"], 60, "Detección de WAF y protecciones perimetrales.", tool_available("wafw00f"))
            add_task("Nuclei web", "nuclei", value, ["bash", "-lc", f"nuclei -u {normalize_url(value)} -severity medium,high,critical -tags cve,exposure,misconfig,default-login,takeover,ssl,tech,vuln -j -silent -timeout 6 -retries 1 || true"], 600, "Templates pro de CVE, exposición, misconfiguración y takeover.", tool_available("nuclei"))
            add_task("Gobuster", "gobuster", value, ["bash", "-lc", f"gobuster dir -u {normalize_url(value)} -w /opt/wordlists/common.txt -q || true"], 180, "Enumeración de rutas y contenido web.", tool_available("gobuster"))
            add_task("ffuf", "ffuf", value, ["bash", "-lc", f"ffuf -u {normalize_url(value)}/FUZZ -w /opt/wordlists/common.txt -t 30 -of json -mc 200,201,204,301,302,307,401,403 -silent || true"], 240, "Fuzzing rápido de rutas.", tool_available("ffuf"))
            add_task("SSL/TLS", "sslscan", f"{host}:443", ["bash", "/opt/scripts/sslscan_wrap.sh", f"{host}:443"], 90, "Valida TLS, certificados y cifrados publicados.", tool_available("sslscan"))
        elif kind == "domain":
            if data.audit_type == "internal" and data.include_identity:
                add_task("Descubrimiento inicial", "nmap", value, ["bash", "/opt/scripts/nmap_scan.sh", value, "quick"], 420, "Mapa de puertos y servicios expuestos.", tool_available("nmap"))
                add_internal_identity_tasks(value)
            else:
                add_task("Seguridad de correo", "mailsec", value, ["bash", "/opt/scripts/mailsec_check.sh", value], 90, "SPF, DMARC, MTA-STS, TLS-RPT y STARTTLS de MX.", tool_available("dig"))
                add_task("Subdominios", "subfinder", value, ["bash", "-lc", f"subfinder -d {value} -silent || true"], 240, "Descubrimiento de subdominios y superficie asociada.", tool_available("subfinder"))
                add_task("DNSX", "dnsx", value, ["bash", "-lc", f"printf '%s\\n' '{value}' | dnsx -silent -a -resp || true"], 120, "Resolución DNS y validación de hostnames.", tool_available("dnsx"))
                web_target = normalize_url(value)
                add_task("HTTPX", "httpx", web_target, ["bash", "-lc", f"printf '%s\\n' '{web_target}' | httpx -json -silent -title -tech-detect -status-code -content-length -web-server || true"], 120, "Probing HTTP y fingerprint rápido.", tool_available("httpx"))
                add_task("Recon web", "web_recon", web_target, ["bash", "/opt/scripts/web_recon.sh", web_target], 150, "Fingerprint web, cabeceras, WAF y tecnologia detectada.", tool_available("whatweb") or tool_available("wafw00f") or tool_available("nikto"))
                add_task("WhatWeb", "whatweb", web_target, ["bash", "-lc", f"whatweb {web_target} || true"], 60, "Tecnologías y metadatos web.", tool_available("whatweb"))
                add_task("WAFW00F", "wafw00f", web_target, ["bash", "-lc", f"wafw00f {web_target} || true"], 60, "Detección de WAF y protecciones perimetrales.", tool_available("wafw00f"))
                add_task("Nuclei web", "nuclei", web_target, ["bash", "-lc", f"nuclei -u {web_target} -severity medium,high,critical -tags cve,exposure,misconfig,default-login,takeover,ssl,tech,vuln -j -silent -timeout 6 -retries 1 || true"], 600, "Templates pro de CVE, exposición, misconfiguración y takeover.", tool_available("nuclei"))
                add_task("Gobuster", "gobuster", web_target, ["bash", "-lc", f"gobuster dir -u {web_target} -w /opt/wordlists/common.txt -q || true"], 180, "Enumeración de rutas y contenido web.", tool_available("gobuster"))
                add_task("SSL/TLS", "sslscan", f"{value}:443", ["bash", "/opt/scripts/sslscan_wrap.sh", f"{value}:443"], 90, "Valida TLS, certificados y cifrados publicados.", tool_available("sslscan"))
                add_task("OSINT", "osint", value, ["bash", "/opt/scripts/osint.sh", value, "domain"], 90, "Contexto OSINT básico para dominio.", True)
        elif kind in {"ip", "cidr"}:
            add_task("Descubrimiento inicial", "nmap", value, ["bash", "/opt/scripts/nmap_scan.sh", value, "quick"], 420, "Mapa de puertos y servicios expuestos.", tool_available("nmap"))
            if data.audit_type == "internal" and data.include_identity:
                add_internal_identity_tasks(value)
            add_task("Masscan", "masscan", value, ["masscan", value, "--ports", "1-1000", "--rate", "5000", "-oJ", "/tmp/masscan.json"], 240, "Barrido rápido de puertos abiertos.", tool_available("masscan"))
            add_task("Banner grabbing", "banner", f"{value}:443", ["bash", "/opt/scripts/banner_grab.sh", value, "443"], 60, "Validacion de banners y servicio en 443.", tool_available("nc"))
            add_task("SSL/TLS", "sslscan", f"{value}:443", ["bash", "/opt/scripts/sslscan_wrap.sh", f"{value}:443"], 90, "Valida TLS, certificados y cifrados publicados.", tool_available("sslscan"))
        else:
            add_task("Descubrimiento inicial", "nmap", value, ["bash", "/opt/scripts/nmap_scan.sh", value, "quick"], 420, "Mapa de puertos y servicios expuestos.", tool_available("nmap"))

    if not tasks:
        add_task("Descubrimiento inicial", "nmap", data.scope, ["bash", "/opt/scripts/nmap_scan.sh", data.scope, "quick"], 420, "Mapa de puertos y servicios expuestos.", tool_available("nmap"))

    return tasks[:12]


def _slugify(value: str) -> str:
    value = re.sub(r"[^a-zA-Z0-9._-]+", "_", value or "")
    return value.strip("_")[:80] or "scan"


def _parse_jsonish(value):
    if isinstance(value, (dict, list)):
        return value
    if isinstance(value, str):
        try:
            return json.loads(value)
        except Exception:
            return value
    return value


async def _store_evidence(db: AsyncSession, project_id: str, vuln_id: Optional[str], filename: str, description: str, evidence_type: str, payload) -> None:
    blob = base64.b64encode(json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")).decode("ascii")
    await db.execute(text("""
        INSERT INTO evidences (project_id, vuln_id, filename, description, evidence_type, data, size_bytes, uploaded_by)
        VALUES (:pid, :vid, :fn, :desc, :etype, :data, :size, :uid)
    """), {
        "pid": project_id,
        "vid": vuln_id,
        "fn": filename,
        "desc": description,
        "etype": evidence_type,
        "data": blob,
        "size": len(blob),
        "uid": None,
    })


async def _create_retest_if_needed(db: AsyncSession, project_id: str, vuln_title: str, vuln_id: Optional[str], severity: str, current_user_id: str) -> None:
    if severity not in {"critical", "high"} or not vuln_id:
        return
    exists = await db.execute(text("""
        SELECT id FROM retests WHERE project_id = :pid AND vuln_id = :vid LIMIT 1
    """), {"pid": project_id, "vid": vuln_id})
    if exists.fetchone():
        return
    notes = f"Retest automático para validar remediación de {vuln_title}."
    await db.execute(text("""
        INSERT INTO retests (vuln_id, project_id, requested_by, scheduled_date, notes)
        VALUES (:vid, :pid, :uid, :sd, :notes)
    """), {
        "vid": vuln_id,
        "pid": project_id,
        "uid": current_user_id,
        "sd": (date.today() + timedelta(days=7)).isoformat(),
        "notes": notes,
    })


async def _ingest_result(db: AsyncSession, project_id: str, task: dict, result: dict, current_user_id: str) -> dict:
    created = {"assets": 0, "vulnerabilities": 0, "alerts": 0, "retests": 0}
    now = datetime.now(timezone.utc)
    tool = task["type"]
    target = task["target"]
    raw_output = str(result.get("raw_output") or result.get("raw") or "")
    parsed = _parse_jsonish(result.get("results") or result.get("data") or result.get("hosts") or result.get("subdomains") or result)

    await _store_evidence(
        db,
        project_id,
        None,
        f"{_slugify(tool)}-{_slugify(target)}-{now.strftime('%Y%m%d%H%M%S')}.json",
        f"Evidencia generada por {tool} sobre {target}",
        "automation",
        result,
    )

    async def asset(asset_type: str, value: str, notes: str = "", tags: Optional[list] = None):
        if not value:
            return
        was_created = await ensure_asset(db, project_id, asset_type, value, notes=notes, tags=tags or [])
        if was_created:
            created["assets"] += 1

    async def vuln(title: str, severity: str, description: str = "", proof: Optional[str] = None, remediation: Optional[str] = None, cve_id: Optional[str] = None, cvss_score: Optional[float] = None):
        was_created = await ensure_vulnerability(
            db, project_id,
            title=title,
            severity=severity,
            description=description,
            proof=proof,
            remediation=remediation or "Validar, corregir y retestar el hallazgo.",
            cve_id=cve_id,
            cvss_score=cvss_score,
            discovered_at=now,
        )
        if was_created:
            created["vulnerabilities"] += 1
            await db.flush()
            row = await db.execute(text("""
                SELECT id FROM vulnerabilities
                WHERE project_id = :pid AND title = :title
                ORDER BY created_at DESC LIMIT 1
            """), {"pid": project_id, "title": title})
            vuln_row = row.fetchone()
            vuln_id = str(vuln_row[0]) if vuln_row else None
            if severity in {"critical", "high"} and vuln_id:
                alert_created = await ensure_alert(
                    db,
                    project_id,
                    title=f"ALERTA: {title}",
                    message=description[:240] or title,
                    severity=severity,
                )
                if alert_created:
                    created["alerts"] += 1
                await _create_retest_if_needed(db, project_id, title, vuln_id, severity, current_user_id)
                created["retests"] += 1

    if tool == "nmap":
        hosts = []
        if isinstance(parsed, dict):
            hosts = parsed.get("hosts", []) or []
        elif isinstance(parsed, list):
            hosts = parsed
        for host in hosts:
            ip = host.get("ip", "")
            hostname = host.get("hostname", "")
            await asset("ip", ip, notes=f"Hostname: {hostname}" if hostname else "", tags=["audit", "nmap"])
            if hostname:
                await asset("host", hostname, notes=f"IP: {ip}", tags=["audit", "nmap"])
            for port in host.get("ports", []):
                svc = port.get("service", "unknown")
                pnum = port.get("port", "")
                proto = port.get("protocol", "tcp")
                product = port.get("product", "")
                version = port.get("version", "")
                severity = "high" if svc.lower() in {"smb", "rdp", "redis", "mongodb", "elasticsearch", "vnc", "ftp", "telnet"} or str(pnum) in {"21", "23", "445", "3389", "6379", "9200", "27017"} else "medium"
                title = f"Puerto {pnum}/{proto} abierto — {svc}"
                if product:
                    title += f" ({product} {version})".strip()
                await vuln(
                    title,
                    severity,
                    description=f"Servicio {svc} expuesto en {ip}:{pnum}. Producto: {product} {version}".strip(),
                    proof=f"Host: {ip}\nPuerto: {pnum}/{proto}\nServicio: {svc}\nProducto: {product} {version}".strip(),
                    remediation=exploitation_guidance(svc, ip or target, context=f"{pnum} {product} {version}"),
                    cve_id=extract_cve_id(port),
                    cvss_score=extract_cvss_score(port),
                )

    elif tool in {"subfinder", "subdomain"} and isinstance(parsed, (list, dict)):
        subs = parsed.get("subdomains") if isinstance(parsed, dict) else parsed
        for sub in subs or []:
            if isinstance(sub, dict):
                value = sub.get("subdomain") or sub.get("host") or sub.get("domain") or ""
                ips = sub.get("ips") or []
            else:
                value = str(sub)
                ips = []
            await asset("domain", value, notes=f"IPs: {', '.join(ips)}" if ips else "", tags=["audit", "subdomain"])

    elif tool == "dnsx":
        if isinstance(parsed, list):
            for row in parsed:
                if isinstance(row, dict):
                    host = row.get("host") or row.get("input") or ""
                    await asset("domain", host, notes=str(row)[:240], tags=["audit", "dnsx"])
        else:
            await asset("domain", target, notes=raw_output[:240], tags=["audit", "dnsx"])

    elif tool == "httpx":
        if isinstance(parsed, list):
            for row in parsed:
                if isinstance(row, dict):
                    url = row.get("url") or row.get("input") or target
                    await asset("url", url, notes=f"Status: {row.get('status_code', '')} | Tech: {row.get('technologies', '')}", tags=["audit", "httpx"])
        else:
            await asset("url", target, notes=raw_output[:240], tags=["audit", "httpx"])

    elif tool == "web_recon":
        results = parsed if isinstance(parsed, dict) else {}
        findings = results.get("findings", [])
        await asset("url", target, notes=f"Server: {results.get('server','')} | Status: {results.get('status_code','')}", tags=["audit", "web"])
        for finding in findings:
            sev = str(finding.get("severity", "medium")).lower()
            detail = finding.get("detail") or finding.get("title") or "Hallazgo web"
            await vuln(
                f"[Web] {detail}",
                sev if sev in {"critical", "high", "medium", "low"} else "medium",
                description=detail,
                proof=json.dumps(finding, ensure_ascii=False),
                remediation="Corregir la configuración o debilidad web detectada y retestar.",
            )

    elif tool == "nuclei":
        items = []
        if isinstance(parsed, list):
            items = parsed
        elif raw_output:
            for line in raw_output.splitlines():
                try:
                    items.append(json.loads(line))
                except Exception:
                    continue
        for item in items:
            if not isinstance(item, dict):
                continue
            info = item.get("info", {})
            sev = str(info.get("severity", "medium")).lower()
            name = info.get("name") or item.get("template-id") or "Hallazgo nuclei"
            await vuln(
                f"[Nuclei] {name}",
                sev if sev in {"critical", "high", "medium", "low", "info"} else "medium",
                description=info.get("description", "") or f"Vulnerabilidad detectada en {item.get('matched-at', target)}",
                proof=f"Target: {item.get('matched-at', target)}\nTemplate: {item.get('template-id', '')}",
                remediation=exploitation_guidance("nuclei web", item.get("matched-at", target), extract_cve_id(item), name),
                cve_id=extract_cve_id(item),
                cvss_score=extract_cvss_score(item),
            )

    elif tool == "hydra":
        creds = parsed.get("credentials_found", []) if isinstance(parsed, dict) else []
        if creds:
            cred_list = ", ".join([f"{c.get('username')}:{c.get('password')}" for c in creds if isinstance(c, dict)])
            await vuln(
                f"Credenciales débiles encontradas en {parsed.get('service', 'servicio') if isinstance(parsed, dict) else 'servicio'}",
                "critical",
                description=f"Brute force exitoso contra {target}",
                proof=f"Credenciales: {cred_list}",
                remediation=exploitation_guidance(parsed.get("service", "ssh") if isinstance(parsed, dict) else "ssh", target, context="credenciales debiles hydra"),
            )

    elif tool == "sslscan":
        ssl_results = parsed if isinstance(parsed, dict) else {}
        vulns = ssl_results.get("vulnerabilities", []) if isinstance(ssl_results, dict) else []
        if vulns:
            await asset("url" if "://" in target else "host", target, notes="Resultados SSLScan disponibles", tags=["audit", "sslscan"])
            for item in vulns:
                if isinstance(item, dict):
                    title = item.get("title") or item.get("description") or "Configuración TLS/SSL débil"
                    severity = str(item.get("severity", "medium")).lower()
                    await vuln(
                        f"[TLS] {title}",
                        severity if severity in {"critical", "high", "medium", "low"} else "medium",
                        description=item.get("description", title),
                        proof=json.dumps(item, ensure_ascii=False),
                        remediation="Endurecer la configuración TLS y revisar certificados.",
                    )
        else:
            raw_l = raw_output.lower()
            weakness = None
            if any(flag in raw_l for flag in ["sslv3", "tlsv1.0", "tlsv1.1", "rc4", "3des", "expired", "self-signed"]):
                weakness = "Configuración TLS/SSL débil o certificado problemático"
            if weakness:
                await vuln(
                    f"[TLS] {weakness}",
                    "medium",
                    description=f"Hallazgo detectado en {target}",
                    proof=raw_output[:1200],
                    remediation="Deshabilitar protocolos inseguros, renovar certificados y endurecer la configuración TLS.",
                )

    elif tool in {"enum4linux", "netexec", "nmap_smb_vuln"}:
        raw_l = raw_output.lower()
        cve_id = extract_cve_id(raw_output, parsed)
        if any(flag in raw_l for flag in ["anonymous", "guest", "signing disabled", "null session", "shares", "pwned"]):
            await vuln(
                f"[AD/SMB] Exposición de enumeración en {target}",
                "high",
                description="La enumeración interna devolvió exposición relevante en SMB/AD.",
                proof=raw_output[:1500],
                remediation=exploitation_guidance("smb", target, cve_id, raw_output[:400]),
                cve_id=cve_id,
                cvss_score=extract_cvss_score(raw_output, parsed),
            )
        elif cve_id:
            await vuln(
                f"[AD/SMB] {cve_id} potencial en {target}",
                "high",
                description=f"Los scripts SMB detectaron referencia a {cve_id}.",
                proof=raw_output[:1500],
                remediation=exploitation_guidance("smb", target, cve_id),
                cve_id=cve_id,
                cvss_score=extract_cvss_score(raw_output, parsed),
            )

    elif tool == "masscan":
        raw_l = raw_output.lower()
        if "open" in raw_l:
            await vuln(
                f"[Masscan] Puertos abiertos en {target}",
                "medium",
                description="Barrido rápido detectó superficie expuesta.",
                proof=raw_output[:1500],
                remediation="Priorizar revisión de los puertos expuestos y validar necesidad de publicación.",
            )

    elif tool == "mailsec":
        await asset("domain", target, notes=json.dumps(result.get("records", {}), ensure_ascii=False)[:400], tags=["audit", "mail"])
        for finding in result.get("findings", []):
            if not isinstance(finding, dict):
                continue
            sev = str(finding.get("severity", "medium")).lower()
            await vuln(
                f"[Mail] {finding.get('title', 'Hallazgo de correo')}",
                sev if sev in {"critical", "high", "medium", "low", "info"} else "medium",
                description=finding.get("detail", ""),
                proof=json.dumps(result.get("records", {}), ensure_ascii=False),
                remediation="Publicar y endurecer SPF, DMARC, DKIM, MTA-STS y TLS-RPT. Exigir STARTTLS en MX y retestar entrega/recepción.",
            )

    elif tool in {"gobuster", "ffuf", "whatweb", "wafw00f", "osint"}:
        await asset("url" if "http" in target else "domain", target, notes=raw_output[:400], tags=["audit", tool])

    if raw_output:
        summary_note = {
            "tool": tool,
            "target": target,
            "output": raw_output[:4000],
        }
        await db.execute(text("""
            INSERT INTO notes (project_id, author_id, title, content, note_type)
            VALUES (:pid, :uid, :title, :content, :ntype)
        """), {
            "pid": project_id,
            "uid": current_user_id,
            "title": f"Salida {tool}",
            "content": json.dumps(summary_note, ensure_ascii=False, indent=2),
            "ntype": "audit_tool",
        })

    return created


async def run_audit_automation(project_id: str, data: AuditWizardRequest, plan: dict, current_user_id: str) -> list[dict]:
    executed: list[dict] = []
    tasks = build_audit_automation(data)
    total = len(tasks) or 1
    async with AsyncSessionLocal() as db:
        for index, task in enumerate(tasks, start=1):
            existing = await db.execute(
                select(Scan).where(
                    Scan.project_id == project_id,
                    Scan.name == task["name"],
                    Scan.type == task["type"],
                    Scan.target == task["target"],
                ).order_by(Scan.created_at.desc())
            )
            scan = existing.scalars().first()
            if not scan:
                scan = Scan(
                    project_id=project_id,
                    name=task["name"],
                    type=task["type"],
                    target=task["target"],
                    config={
                        "audit_type": data.audit_type,
                        "description": task["description"],
                        "automation": True,
                    },
                )
                db.add(scan)
            scan.config = {
                **(scan.config or {}),
                "audit_type": data.audit_type,
                "description": task["description"],
                "automation": True,
            }
            scan.status = "running" if task["available"] else "skipped"
            scan.started_at = utcnow()
            db.add(scan)
            await db.flush()

            stage_payload = {
                "phase": task["name"],
                "step": index,
                "total": total,
                "percent": round(((index - 1) / total) * 100, 1),
                "task": task["type"],
                "target": task["target"],
                "status": scan.status,
                "message": task["description"],
            }
            db.add(Note(
                project_id=project_id,
                author_id=current_user_id,
                title=f"Progreso auditoria {index}/{total}",
                content=json.dumps(stage_payload, ensure_ascii=False, indent=2),
                note_type="audit_progress",
            ))
            await db.flush()
            await db.commit()

            if not task["available"]:
                result = {"status": "skipped", "error": f"Herramienta no disponible para {task['type']}"}
                scan.results = [result]
                scan.summary = summarize_tool_result(task, result)
                scan.completed_at = utcnow()
                executed.append({"task": task, "result": result})
                await db.commit()
                continue

            result = await run_tool(task["command"], timeout=task["timeout"])
            scan.results = [result]
            scan.status = "completed" if result.get("status") not in {"error", "timeout"} else "failed"
            scan.summary = summarize_tool_result(task, result)
            scan.completed_at = utcnow()
            await _ingest_result(db, project_id, task, result, current_user_id)
            executed.append({"task": task, "result": result})

            db.add(Note(
                project_id=project_id,
                author_id=current_user_id,
                title=f"Progreso auditoria {index}/{total}",
                content=json.dumps({
                    "phase": task["name"],
                    "step": index,
                    "total": total,
                    "percent": round((index / total) * 100, 1),
                    "task": task["type"],
                    "target": task["target"],
                    "status": scan.status,
                    "result_status": result.get("status"),
                }, ensure_ascii=False, indent=2),
                note_type="audit_progress",
            ))
            await db.flush()
            await db.commit()

        db.add(Note(
            project_id=project_id,
            author_id=current_user_id,
            title="Ejecucion automatica de auditoria",
            content=json.dumps({
                "audit_type": data.audit_type,
                "scope": data.scope,
                "executed": [
                    {
                        "name": item["task"]["name"],
                        "type": item["task"]["type"],
                        "target": item["task"]["target"],
                        "status": item["result"].get("status"),
                    }
                    for item in executed
                ],
                "plan": plan,
            }, ensure_ascii=False, indent=2),
            note_type="audit_run",
        ))
        db.add(Note(
            project_id=project_id,
            author_id=current_user_id,
            title="Auditoria completada",
            content=json.dumps({
                "status": "completed",
                "percent": 100,
                "total_tasks": total,
                "executed_tasks": len(executed),
            }, ensure_ascii=False, indent=2),
            note_type="audit_complete",
        ))
        await db.commit()

    return executed


@router.post("/plan")
async def audit_plan(
    data: AuditWizardRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return build_audit_plan(data)


@router.post("/bootstrap")
async def bootstrap_audit(
    data: AuditWizardRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    plan = build_audit_plan(data)
    project_name = data.project_name or plan["title"]

    project = Project(
        name=project_name,
        description="\n".join([
            plan["summary"],
            f"Objetivo: {data.objective}",
            f"Referente técnico: {data.technical_reference}",
            f"Auditor: {data.auditor_name}",
            f"Notas adicionales: {data.additional_notes or '-'}",
        ]),
        client=data.company_name,
        scope=data.scope,
        status="active",
        risk_level="high" if data.audit_type == "external" else "medium",
        owner_id=current_user.id,
    )
    db.add(project)
    await db.flush()

    audit_note = {
        "audit_type": data.audit_type,
        "company_name": data.company_name,
        "auditor_name": data.auditor_name,
        "technical_reference": data.technical_reference,
        "objective": data.objective,
        "scope": data.scope,
        "logo_url": data.logo_url,
        "phases": plan["phases"],
        "deliverables": plan["deliverables"],
        "step_by_step": plan["step_by_step"],
    }
    db.add(Note(
        project_id=project.id,
        author_id=current_user.id,
        title="Plan de auditoría",
        content=json.dumps(audit_note, ensure_ascii=False, indent=2),
        note_type="audit_plan",
    ))

    deliverables_note = "\n".join([f"- {item}" for item in plan["deliverables"]])
    db.add(Note(
        project_id=project.id,
        author_id=current_user.id,
        title="Entregables de auditoría",
        content=deliverables_note,
        note_type="audit_deliverables",
    ))
    db.add(Note(
        project_id=project.id,
        author_id=current_user.id,
        title="Scans iniciales recomendados",
        content=json.dumps(plan["recommended_scans"], ensure_ascii=False, indent=2),
        note_type="audit_plan_scans",
    ))

    await db.commit()
    await db.refresh(project)

    asyncio.create_task(run_audit_automation(str(project.id), data, plan, str(current_user.id)))

    return {
        "message": "Auditoría iniciada",
        "project": {
            "id": str(project.id),
            "name": project.name,
            "client": project.client,
            "scope": project.scope,
            "risk_level": project.risk_level,
        },
        "plan": plan,
        "automation": {
            "status": "running",
            "message": "La auditoría se está ejecutando en segundo plano",
            "total_tasks": len(build_audit_automation(data)),
        },
    }


@router.get("/project/{project_id}")
async def audit_project_plan(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    project = await get_project_for_user(db, project_id, current_user)
    result = await db.execute(
        select(Note).where(Note.project_id == project.id, Note.note_type == "audit_plan").order_by(Note.created_at.desc())
    )
    row = result.scalars().first()
    if not row:
        raise HTTPException(404, "No se encontró un plan de auditoría para este proyecto")
    try:
        plan = json.loads(row.content)
    except Exception:
        plan = {"raw": row.content}
    return {
        "project_id": project_id,
        "project_name": project.name,
        "client": project.client,
        "plan": plan,
    }
