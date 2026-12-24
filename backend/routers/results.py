"""
Router para guardar resultados de herramientas en proyectos
Convierte hallazgos de nmap/nuclei/subfinder/etc en vulns/activos
"""

from typing import Optional, List
import json
import re
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, text
from sqlalchemy.exc import SQLAlchemyError
from pydantic import BaseModel
from datetime import datetime, timezone

from database import get_db
from models import Project, Vulnerability, Asset, Scan, Alert
from auth import get_current_user, get_project_for_user, User

router = APIRouter()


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
    keys = {"cvss-score", "cvss_score", "cvss", "score", "baseScore"}
    for value in values:
        if value is None:
            continue
        if isinstance(value, (int, float)):
            if 0 <= float(value) <= 10:
                return round(float(value), 1)
        elif isinstance(value, str):
            match = re.search(r"\bCVSS(?:\s*v[23](?:\.\d)?)?\s*[:=]?\s*(10(?:\.0)?|[0-9](?:\.[0-9])?)\b", value, re.I)
            if match:
                return round(float(match.group(1)), 1)
        elif isinstance(value, list):
            found = extract_cvss_score(*value)
            if found is not None:
                return found
        elif isinstance(value, dict):
            for key, item in value.items():
                if str(key) in keys:
                    found = extract_cvss_score(item)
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
        lines.append(f"Validar {cve_id} con PoC no destructiva autorizada, template Nuclei específico y búsqueda en Exploit-DB/Metasploit.")
    if "smb" in text_l or "445" in text_l:
        lines.append(f"Validación: enum4linux-ng/smbclient -L {target} -N y nmap --script smb-vuln* {target}.")
        lines.append("Remediación: deshabilitar guest/null sessions, exigir SMB signing, segmentar 139/445 y revisar shares.")
    elif "ssh" in text_l or "22" in text_l:
        lines.append(f"Validación: Hydra con listas acotadas y autorizadas contra ssh://{target}; capturar solo evidencia mínima.")
        lines.append("Remediación: MFA, lockout, deshabilitar password auth si aplica y filtrar origen por ACL/VPN.")
    elif any(s in text_l for s in ["http", "https", "web", "nuclei"]):
        lines.append(f"Validación: reproducir con curl/nuclei sobre {target}, preservando request/response y evitando payloads destructivos.")
        lines.append("Remediación: parche/configuración recomendada, endurecimiento web y retest dirigido.")
    else:
        lines.append("Remediación: validar necesidad del servicio, restringir acceso, aplicar parche/hardening y retestar.")
    return "\n".join(lines)


TOOL_EVIDENCE_META = {
    "shodan": {
        "source": "Shodan",
        "evidence_type": "Fuente pasiva / indexada",
        "limitation": "Puede incluir datos historicos o vistos por Shodan; no confirma por si solo que el registro exista hoy en el DNS autoritativo.",
    },
    "subdomain": {
        "source": "Subfinder + brute DNS + resolucion local",
        "evidence_type": "Mixta: pasiva y DNS actual",
        "limitation": "Confirmar hallazgos criticos contra NS autoritativos, especialmente si vienen de fuentes pasivas.",
    },
    "subfinder": {
        "source": "Subfinder + fuentes pasivas",
        "evidence_type": "OSINT / fuente pasiva",
        "limitation": "Puede incluir subdominios historicos o vistos por terceros; no implica que el registro exista hoy.",
    },
    "harvester": {
        "source": "theHarvester o fallback subfinder + crt.sh",
        "evidence_type": "OSINT / fuente pasiva",
        "limitation": "Puede incluir nombres de buscadores, CT logs u otras fuentes historicas; no implica servicio activo.",
    },
    "osint": {
        "source": "Consultas OSINT y resolucion publica",
        "evidence_type": "Contexto externo",
        "limitation": "La informacion externa puede estar cacheada o desactualizada; validar impacto con una prueba actual autorizada.",
    },
    "mailsec": {
        "source": "DNS publico actual",
        "evidence_type": "Registros MX/TXT consultados al momento del analisis",
        "limitation": "Para disputa tecnica confirmar contra NS autoritativos, ya que resolvers intermedios pueden cachear respuestas.",
    },
    "nmap": {
        "source": "Escaneo activo",
        "evidence_type": "Observacion directa del objetivo",
        "limitation": "Representa el estado visible desde el origen del escaneo durante la ventana de prueba.",
    },
    "nuclei": {
        "source": "Nuclei templates",
        "evidence_type": "Validacion tecnica activa",
        "limitation": "Revisar request/response y alcance autorizado antes de afirmar explotabilidad.",
    },
    "zap": {
        "source": "OWASP ZAP",
        "evidence_type": "DAST web autorizado",
        "limitation": "Los alertas de ZAP requieren revision humana y validacion contextual antes de afirmar impacto o explotabilidad.",
    },
    "web-recon": {"source": "Reconocimiento web combinado", "evidence_type": "Observacion activa y fingerprinting", "limitation": "Representa el estado HTTP visible durante la ventana de prueba."},
    "whatweb": {"source": "WhatWeb", "evidence_type": "Fingerprinting web activo", "limitation": "Tecnologias inferidas por banners, HTML y respuestas; validar versiones antes de asociar CVEs."},
    "wafw00f": {"source": "Wafw00f", "evidence_type": "Deteccion activa de WAF/CDN", "limitation": "Resultado heuristico; confirmar con pruebas controladas y cabeceras/respuestas."},
    "testssl": {"source": "testssl.sh", "evidence_type": "Validacion activa TLS/SSL", "limitation": "Representa la configuracion TLS observada al momento del analisis."},
    "sslscan": {"source": "sslscan", "evidence_type": "Validacion activa TLS/SSL", "limitation": "Representa certificados/cifrados visibles al momento del analisis."},
    "trivy": {"source": "Trivy vulnerability DB", "evidence_type": "Analisis local de dependencias/contenedores", "limitation": "Correlaciona paquetes/versiones con bases de vulnerabilidades; validar explotabilidad en contexto."},
    "hydra": {"source": "Hydra", "evidence_type": "Validacion activa de credenciales", "limitation": "Debe ejecutarse solo con autorizacion, listas acotadas y evidencia minima."},
    "masscan": {"source": "Masscan", "evidence_type": "Escaneo activo de puertos", "limitation": "Detecta puertos abiertos de forma rapida; confirmar servicios con Nmap/banner grabbing."},
    "ffuf": {"source": "ffuf", "evidence_type": "Fuzzing activo de rutas/hosts", "limitation": "Resultados dependen de wordlist, filtros y respuestas diferenciales del servidor."},
    "httpx": {"source": "httpx", "evidence_type": "Sondeo HTTP activo", "limitation": "Muestra estado web visible al momento del analisis; tecnologias son inferidas."},
    "banner": {"source": "Banner grabbing", "evidence_type": "Observacion activa de servicio", "limitation": "Los banners pueden ser incompletos, falsos o estar detras de proxies."},
    "sqlmap": {"source": "SQLMap", "evidence_type": "Validacion activa de inyeccion SQL", "limitation": "Revisar payloads, parametros y RoE antes de afirmar impacto."},
    "exploit-validation": {"source": "Validacion controlada AuditFabric", "evidence_type": "Correlacion de evidencia activa y pasiva", "limitation": "Puede producir candidatos si no hay prueba confirmatoria; revisar nivel de validacion."},
    "searchsploit": {"source": "Exploit-DB / SearchSploit", "evidence_type": "Fuente publica de exploits", "limitation": "La existencia de PoC publica no confirma explotabilidad del objetivo."},
    "hashcat": {"source": "Hashcat", "evidence_type": "Validacion local de hashes", "limitation": "Impacto depende de origen del hash, politicas de contrasena y autorizacion."},
    "john": {"source": "John the Ripper", "evidence_type": "Validacion local de hashes", "limitation": "Impacto depende de origen del hash, politicas de contrasena y autorizacion."},
    "kerbrute": {"source": "Kerbrute", "evidence_type": "Validacion activa Kerberos/AD", "limitation": "Ejecutar con cuidado por lockouts y ventana autorizada."},
    "netexec": {"source": "NetExec", "evidence_type": "Enumeracion/validacion activa Windows/AD", "limitation": "Resultados dependen de credenciales, permisos y visibilidad de red."},
    "gobuster": {"source": "Gobuster", "evidence_type": "Discovery activo por wordlist", "limitation": "Resultados dependen de wordlist, codigos HTTP y filtros configurados."},
    "katana": {"source": "Katana", "evidence_type": "Crawling activo/pasivo web", "limitation": "Cobertura depende de enlaces visibles, JS renderizado y alcance permitido."},
    "arjun": {"source": "Arjun", "evidence_type": "Discovery activo de parametros", "limitation": "Parametros candidatos deben validarse funcionalmente antes de elevar hallazgos."},
    "dalfox": {"source": "Dalfox", "evidence_type": "Validacion activa XSS", "limitation": "Revisar payload, contexto de reflejo/ejecucion y evidencia reproducible."},
    "enum4linux": {"source": "Enum4linux / SMB", "evidence_type": "Enumeracion activa SMB/Windows", "limitation": "Resultados dependen de permisos anonimos/credenciales y configuracion SMB."},
    "semgrep": {"source": "Semgrep rules", "evidence_type": "Analisis estatico de codigo", "limitation": "Hallazgos SAST requieren revision de contexto y flujo para confirmar impacto."},
    "gitleaks": {"source": "Gitleaks rules", "evidence_type": "Analisis local de secretos", "limitation": "Confirmar vigencia del secreto y rotar sin exponer valores sensibles en el informe."},
}


def evidence_metadata(tool: str, results: Optional[dict] = None) -> dict:
    results = results or {}
    embedded = results.get("evidence_metadata") or results.get("evidence_meta")
    if isinstance(embedded, dict):
        return {
            "source": embedded.get("source") or results.get("source") or tool,
            "evidence_type": embedded.get("evidence_type") or embedded.get("evidenceType") or "Salida de herramienta",
            "limitation": embedded.get("limitation") or embedded.get("note") or "Interpretar junto con alcance, momento de ejecucion y permisos de la prueba.",
        }
    meta = TOOL_EVIDENCE_META.get(tool, {})
    return {
        "source": meta.get("source") or results.get("source") or tool,
        "evidence_type": meta.get("evidence_type") or "Salida de herramienta",
        "limitation": meta.get("limitation") or "Interpretar junto con alcance, momento de ejecucion y permisos de la prueba.",
    }


def evidence_note(tool: str, results: Optional[dict] = None) -> str:
    meta = evidence_metadata(tool, results)
    return (
        "Procedencia de evidencia:\n"
        f"- Fuente: {meta['source']}\n"
        f"- Tipo: {meta['evidence_type']}\n"
        f"- Limitacion: {meta['limitation']}"
    )


def append_evidence_note(text: Optional[str], tool: str, results: Optional[dict] = None) -> str:
    base = (text or "").strip()
    note = evidence_note(tool, results)
    return f"{note}\n\n{base}" if base else note


class SaveResultsRequest(BaseModel):
    project_id: str
    tool: str
    target: str
    results: dict
    scan_name: Optional[str] = ""
    existing_scan_id: Optional[str] = None
    # Opciones de qué guardar
    save_as_assets: bool = True
    save_as_vulnerabilities: bool = True
    create_alert_if_critical: bool = True


def nmap_severity(port_info: dict) -> str:
    """Determina severidad según el servicio detectado."""
    service = port_info.get("service", "").lower()
    port    = str(port_info.get("port", ""))
    risky   = {"telnet": "high", "ftp": "medium", "rpc": "medium",
                "vnc": "high", "rdp": "high", "smb": "high",
                "ms-sql": "high", "mysql": "medium", "redis": "high",
                "mongodb": "high", "elasticsearch": "high"}
    for svc, sev in risky.items():
        if svc in service:
            return sev
    if port in ["21", "23", "2049", "6379", "9200", "27017"]:
        return "high"
    return "low"


async def ensure_asset(
    db: AsyncSession,
    project_id: str,
    asset_type: str,
    value: str,
    notes: str = "",
    tags: Optional[list] = None,
) -> bool:
    exists = await db.execute(
        select(Asset.id)
        .where(
            Asset.project_id == project_id,
            Asset.type == asset_type,
            Asset.value == value,
        )
        .limit(1)
    )
    if exists.scalar_one_or_none() is not None:
        return False

    db.add(
        Asset(
            project_id=project_id,
            type=asset_type,
            value=value,
            notes=notes,
            tags=tags or [],
        )
    )
    await db.flush()
    return True


async def ensure_vulnerability(
    db: AsyncSession,
    project_id: str,
    title: str,
    severity: str,
    description: str = "",
    proof: Optional[str] = None,
    remediation: Optional[str] = None,
    cve_id: Optional[str] = None,
    cvss_score: Optional[float] = None,
    discovered_at=None,
    source_scan_id=None,
) -> bool:
    exists = await db.execute(
        select(Vulnerability.id)
        .where(
            Vulnerability.project_id == project_id,
            Vulnerability.title == title,
            Vulnerability.status != "resolved",
        )
        .limit(1)
    )
    if exists.scalar_one_or_none() is not None:
        return False

    db.add(
        Vulnerability(
            project_id=project_id,
            title=title,
            description=description,
            severity=severity,
            status="open",
            proof=proof,
            remediation=remediation,
            cve_id=cve_id,
            cvss_score=cvss_score,
            discovered_at=discovered_at,
            source_scan_id=source_scan_id,
        )
    )
    await db.flush()
    return True


async def ensure_alert(
    db: AsyncSession,
    project_id: str,
    title: str,
    message: str,
    severity: str,
) -> bool:
    exists = await db.execute(
        select(Alert.id)
        .where(
            Alert.project_id == project_id,
            Alert.title == title,
            Alert.status == "open",
        )
        .limit(1)
    )
    if exists.scalar_one_or_none() is not None:
        return False

    db.add(
        Alert(
            project_id=project_id,
            title=title,
            message=message,
            severity=severity,
            source="scan",
            status="open",
        )
    )
    await db.flush()
    return True



async def get_vulnerability_id(
    db: AsyncSession,
    project_id: str,
    title: str,
):
    result = await db.execute(
        select(Vulnerability.id)
        .where(
            Vulnerability.project_id == project_id,
            Vulnerability.title == title,
            Vulnerability.status != "resolved",
        )
        .limit(1)
    )
    return result.scalar_one_or_none()


async def link_vulnerability_to_scan(
    db: AsyncSession,
    project_id: str,
    scan_id,
    vulnerability_id,
) -> bool:
    """
    Registra que una vulnerabilidad fue observada en un scan concreto.
    No modifica source_scan_id de vulnerabilidades ya existentes:
    ese campo conserva la primera detección/origen.
    """
    if vulnerability_id is None:
        return False

    trace_table = await db.execute(
        text("SELECT to_regclass('public.audit_trace_links')")
    )
    if trace_table.scalar_one_or_none() is None:
        return False

    try:
        async with db.begin_nested():
            await db.execute(
                text("""
                    INSERT INTO audit_trace_links (
                        project_id,
                        scan_id,
                        vulnerability_id,
                        link_method
                    )
                    SELECT
                        CAST(:project_id AS uuid),
                        CAST(:scan_id AS uuid),
                        CAST(:vulnerability_id AS uuid),
                        'save_to_project'
                    WHERE NOT EXISTS (
                        SELECT 1
                        FROM audit_trace_links
                        WHERE project_id = CAST(:project_id AS uuid)
                          AND scan_id = CAST(:scan_id AS uuid)
                          AND vulnerability_id = CAST(:vulnerability_id AS uuid)
                          AND link_method = 'save_to_project'
                    )
                """),
                {
                    "project_id": str(project_id),
                    "scan_id": str(scan_id),
                    "vulnerability_id": str(vulnerability_id),
                },
            )
        return True
    except SQLAlchemyError:
        # source_scan_id y el JSON original del Scan conservan la trazabilidad
        # mínima aunque la tabla secundaria necesite mantenimiento.
        return False


async def ensure_proof_validation(
    db: AsyncSession,
    project_id: str,
    vulnerability_id,
    title: str,
    claim: str,
    target: str,
    tool: str,
    scan_id,
    validation_level: str = "v0",
    confidence: str = "low",
    status: str = "candidate",
    expected_result: Optional[str] = None,
    observed_result: Optional[str] = None,
    limitations: Optional[str] = None,
    reproduction: Optional[str] = None,
):
    """Crea el expediente Proof mínimo para hallazgos/observaciones del MVP sin duplicarlo."""
    proof_table = await db.execute(
        text("SELECT to_regclass('public.proof_validations')")
    )
    if proof_table.scalar_one_or_none() is None:
        return None, False

    if vulnerability_id is None:
        existing = await db.execute(
            text("""
                SELECT id
                FROM proof_validations
                WHERE project_id = CAST(:project_id AS uuid)
                  AND vulnerability_id IS NULL
                  AND source = :source
                  AND metadata->>'source_scan_id' = :scan_id
                  AND title = :title
                  AND target = :target
                ORDER BY created_at DESC
                LIMIT 1
            """),
            {
                "project_id": str(project_id),
                "source": tool,
                "scan_id": str(scan_id),
                "title": title,
                "target": target,
            },
        )
    else:
        existing = await db.execute(
            text("""
                SELECT id
                FROM proof_validations
                WHERE project_id = CAST(:project_id AS uuid)
                  AND vulnerability_id = CAST(:vulnerability_id AS uuid)
                  AND source = :source
                ORDER BY created_at DESC
                LIMIT 1
            """),
            {
                "project_id": str(project_id),
                "vulnerability_id": str(vulnerability_id),
                "source": tool,
            },
        )
    existing_id = existing.scalar_one_or_none()
    if existing_id is not None:
        return existing_id, False

    metadata = json.dumps(
        {
            "automatic": True,
            "origin": "save_to_project",
            "source_tool": tool,
            "source_scan_id": str(scan_id),
        }
    )

    created = await db.execute(
        text("""
            INSERT INTO proof_validations (
                project_id,
                vulnerability_id,
                title,
                claim,
                target,
                validation_level,
                confidence,
                status,
                source,
                expected_result,
                observed_result,
                limitations,
                reproduction,
                metadata
            )
            VALUES (
                CAST(:project_id AS uuid),
                CAST(:vulnerability_id AS uuid),
                :title,
                :claim,
                :target,
                :validation_level,
                :confidence,
                :status,
                :source,
                :expected_result,
                :observed_result,
                :limitations,
                :reproduction,
                CAST(:metadata AS jsonb)
            )
            RETURNING id
        """),
        {
            "project_id": str(project_id),
            "vulnerability_id": str(vulnerability_id) if vulnerability_id else None,
            "title": title,
            "claim": claim,
            "target": target,
            "validation_level": validation_level,
            "confidence": confidence,
            "status": status,
            "source": tool,
            "expected_result": expected_result,
            "observed_result": observed_result,
            "limitations": limitations,
            "reproduction": reproduction,
            "metadata": metadata,
        },
    )
    return created.scalar_one(), True


async def attach_validation_to_trace(
    db: AsyncSession,
    project_id: str,
    scan_id,
    vulnerability_id,
    validation_id,
) -> None:
    """Completa la trazabilidad scan -> hallazgo -> validación cuando la tabla existe."""
    if not validation_id or not vulnerability_id:
        return
    trace_table = await db.execute(
        text("SELECT to_regclass('public.audit_trace_links')")
    )
    if trace_table.scalar_one_or_none() is None:
        return
    await db.execute(
        text("""
            UPDATE audit_trace_links
            SET validation_id = CAST(:validation_id AS uuid)
            WHERE id = (
                SELECT id
                FROM audit_trace_links
                WHERE project_id = CAST(:project_id AS uuid)
                  AND scan_id = CAST(:scan_id AS uuid)
                  AND vulnerability_id = CAST(:vulnerability_id AS uuid)
                ORDER BY created_at DESC
                LIMIT 1
            )
        """),
        {
            "project_id": str(project_id),
            "scan_id": str(scan_id),
            "vulnerability_id": str(vulnerability_id),
            "validation_id": str(validation_id),
        },
    )


@router.post("/save-to-project")
async def save_results_to_project(
    data: SaveResultsRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """
    Guarda resultados de cualquier herramienta en un proyecto.
    Crea activos, vulnerabilidades y un scan record automáticamente.
    """
    # Verificar que el proyecto existe
    project = await get_project_for_user(db, data.project_id, current_user)

    created = {"assets": 0, "vulnerabilities": 0, "validations": 0, "scan_id": None, "alerts": 0}
    # Cantidades observadas son distintas de las filas nuevas (deduplicadas).
    # Un segundo guardado puede crear 0 activos sin perder el resultado Nmap.
    observed = None
    if data.tool == "nmap" and isinstance(data.results.get("hosts"), list):
        hosts = [h for h in data.results["hosts"] if isinstance(h, dict)]
        observed = {
            "hosts": len(hosts),
            "open_ports": sum(
                1 for h in hosts for p in (h.get("ports") or [])
                if isinstance(p, dict) and p.get("state", "open") == "open"
            ),
            "note": "Observaciones Nmap, no vulnerabilidades confirmadas",
        }
    now = datetime.now(timezone.utc)
    if isinstance(data.results, dict) and not data.results.get("evidence_metadata"):
        data.results["evidence_metadata"] = evidence_metadata(data.tool, data.results)
    provenance = evidence_note(data.tool, data.results)

    # Crear o reutilizar el registro de scan. El executor delegado crea
    # el Scan antes de normalizar resultados; reutilizarlo evita duplicar
    # ejecuciones/evidencia en reportes y métricas.
    scan = None
    if data.existing_scan_id:
        scan_result = await db.execute(
            select(Scan).where(
                Scan.id == data.existing_scan_id,
                Scan.project_id == data.project_id,
            )
        )
        scan = scan_result.scalars().first()

    if scan is None:
        scan_name = data.scan_name or f"{data.tool} — {data.target} — {now.strftime('%d/%m/%Y %H:%M')}"
        scan = Scan(
            project_id=data.project_id,
            name=scan_name,
            type=data.tool,
            target=data.target,
            config={},
            status="completed",
            results=[data.results],
            summary=f"Scan completado. Tool: {data.tool}. Target: {data.target}\n\n{provenance}",
            started_at=now,
            completed_at=now,
        )
        db.add(scan)
        await db.flush()
    else:
        scan.results = [data.results]
        scan.status = "completed"
        scan.summary = f"Scan completado. Tool: {data.tool}. Target: {data.target}\n\n{provenance}"
        scan.completed_at = now

    created["scan_id"] = str(scan.id)

    # Conservar salidas incompletas como evidencia de ejecución, sin transformar
    # datos parciales/errores en activos, vulnerabilidades o alertas confirmadas.
    source_state = data.results.get("status")
    if source_state in {"partial", "error", "timeout", "failed"}:
        scan.status = "partial" if source_state == "partial" else "failed"
        scan.summary = (
            f"Evaluación {source_state}: {data.tool} sobre {data.target}. "
            "Salida preservada para revisión humana; no normalizada como hallazgo.\\n\\n"
            f"{provenance}"
        )
        await db.commit()
        return {
            "message": "Evidencia de evaluación incompleta preservada sin generar hallazgos",
            "project_id": data.project_id,
            "project_name": project.name,
            "created": created,
            "status": source_state,
        }

    # ─── NMAP ────────────────────────────────────────────────
    if data.tool == "nmap" and "hosts" in data.results:
        for host in data.results["hosts"]:
            ip = host.get("ip", "")
            hostname = host.get("hostname", "")

            # Guardar IP como activo
            if data.save_as_assets and ip:
                was_created = await ensure_asset(
                    db, data.project_id, "ip", ip,
                    notes=append_evidence_note(f"Hostname: {hostname}" if hostname else "", data.tool, data.results),
                    tags=["nmap", "discovered"],
                )
                if was_created:
                    created["assets"] += 1

                # Guardar hostname como activo
                if hostname:
                    host_created = await ensure_asset(
                        db, data.project_id, "host", hostname,
                        notes=append_evidence_note(f"IP: {ip}", data.tool, data.results),
                        tags=["nmap", "discovered"],
                    )
                    if host_created:
                        created["assets"] += 1

            # Nmap confirma presencia de servicios, no vulnerabilidad por sí solo.
            # Cada puerto abierto crea una observación Proof V1. Sólo se crea una
            # Vulnerability si existe una señal explícita de riesgo (CVE o servicio
            # conocido de alto/medio riesgo según la política local).
            for port in host.get("ports", []):
                svc = (port.get("service") or "unknown").strip()
                product = (port.get("product") or "").strip()
                version = (port.get("version") or "").strip()
                pnum = str(port.get("port", "")).strip()
                proto = port.get("protocol", "tcp")
                cve = extract_cve_id(port)
                severity = nmap_severity(port)
                explicit_risk = bool(cve) or severity in {"medium", "high", "critical"}

                observation_title = f"Observación Nmap — {ip}:{pnum}/{proto} abierto"
                observation_claim = (
                    f"Nmap observó el puerto {pnum}/{proto} abierto en {ip}. "
                    f"Servicio reportado={svc}; producto={product or 'no identificado'} "
                    f"{version}".strip()
                )

                vulnerability_id = None
                vuln_created = False
                if data.save_as_vulnerabilities and explicit_risk:
                    title = f"Exposición de servicio de riesgo — {pnum}/{proto} — {svc}"
                    if product:
                        title += f" ({product} {version})".strip()

                    vuln_created = await ensure_vulnerability(
                        db,
                        data.project_id,
                        title=title,
                        description=(
                            f"Servicio de riesgo {svc} expuesto en {ip}:{pnum}. "
                            f"Producto: {product or 'no identificado'} {version}".strip()
                        ),
                        severity=severity,
                        proof=append_evidence_note(
                            f"Host: {ip}\nPuerto: {pnum}/{proto}\nServicio: {svc}\n"
                            f"Producto: {product or 'no identificado'} {version}".strip(),
                            data.tool,
                            data.results,
                        ),
                        remediation=exploitation_guidance(
                            svc,
                            ip or data.target,
                            cve,
                            f"{pnum} {product} {version}",
                        ),
                        cve_id=cve,
                        cvss_score=None,
                        discovered_at=now,
                        source_scan_id=scan.id,
                    )
                    if vuln_created:
                        created["vulnerabilities"] += 1

                    vulnerability_id = await get_vulnerability_id(
                        db, data.project_id, title
                    )
                    await link_vulnerability_to_scan(
                        db, data.project_id, scan.id, vulnerability_id
                    )

                    if vuln_created and data.create_alert_if_critical and severity in ["critical", "high"]:
                        alert_created = await ensure_alert(
                            db,
                            data.project_id,
                            title=f"Servicio de alto riesgo expuesto: {svc} en {ip}:{pnum}",
                            message=f"Puerto {pnum} con servicio {svc} detectado por Nmap. Requiere revisión.",
                            severity=severity,
                        )
                        if alert_created:
                            created["alerts"] += 1

                validation_id, validation_created = await ensure_proof_validation(
                    db,
                    data.project_id,
                    vulnerability_id,
                    title=observation_title if vulnerability_id is None else title,
                    claim=observation_claim,
                    target=ip or data.target,
                    tool=data.tool,
                    scan_id=scan.id,
                    validation_level="v1",
                    confidence="high",
                    status="review",
                    expected_result=f"Confirmar presencia del servicio en {ip}:{pnum}/{proto}.",
                    observed_result=observation_claim,
                    limitations=(
                        evidence_metadata(data.tool, data.results)["limitation"]
                        + " V1 confirma presencia observada; no demuestra vulnerabilidad ni impacto."
                    ),
                    reproduction=f"Repetir un escaneo Nmap dirigido al puerto {pnum} durante una ventana autorizada.",
                )
                if validation_created:
                    created["validations"] += 1
                await attach_validation_to_trace(
                    db, data.project_id, scan.id, vulnerability_id, validation_id
                )

    # ─── NUCLEI ──────────────────────────────────────────────
    elif data.tool == "nuclei":
        findings = data.results.get("results", data.results.get("raw_output", ""))
        if isinstance(findings, str):
            import json
            items = []
            for line in findings.split("\n"):
                try:
                    items.append(json.loads(line))
                except:
                    pass
        elif isinstance(findings, list):
            items = findings
        else:
            items = []

        for item in items:
            severity = item.get("info", {}).get("severity", "medium").lower()
            name     = item.get("info", {}).get("name", item.get("template-id", "Hallazgo nuclei"))
            desc     = item.get("info", {}).get("description", "")
            matched  = item.get("matched-at", data.target)
            tags     = item.get("info", {}).get("tags", [])
            cve      = extract_cve_id(item, tags, name, desc)

            # Nuclei puede incluir CVSS explícito en info.classification.
            # No inferirlo recorriendo otros valores numéricos del JSON.
            classification = item.get("info", {}).get("classification", {}) or {}
            cvss = None
            explicit_cvss = (
                classification.get("cvss-score")
                if isinstance(classification, dict)
                else None
            )
            if explicit_cvss is None and isinstance(classification, dict):
                explicit_cvss = classification.get("cvss_score")

            try:
                if explicit_cvss is not None:
                    candidate = float(explicit_cvss)
                    if 0 <= candidate <= 10:
                        cvss = round(candidate, 1)
            except (TypeError, ValueError):
                cvss = None

            if data.save_as_vulnerabilities:
                vuln_title = f"[Nuclei] {name}"

                vuln_created = await ensure_vulnerability(
                    db,
                    data.project_id,
                    title=vuln_title,
                    description=desc or f"Vulnerabilidad detectada por nuclei en {matched}",
                    severity=severity if severity in ["critical","high","medium","low","info"] else "medium",
                    cve_id=cve,
                    cvss_score=cvss,
                    proof=append_evidence_note(
                        f"Target: {matched}\nTemplate: {item.get('template-id', '')}",
                        data.tool,
                        data.results,
                    ),
                    remediation=exploitation_guidance("nuclei web", matched, cve, name),
                    discovered_at=now,
                    source_scan_id=scan.id,
                )

                if vuln_created:
                    created["vulnerabilities"] += 1

                vulnerability_id = await get_vulnerability_id(
                    db,
                    data.project_id,
                    vuln_title,
                )

                await link_vulnerability_to_scan(
                    db,
                    data.project_id,
                    scan.id,
                    vulnerability_id,
                )

                validation_id, validation_created = await ensure_proof_validation(
                    db,
                    data.project_id,
                    vulnerability_id,
                    title=vuln_title,
                    claim=f"El comportamiento reportado por Nuclei debe confirmarse en {matched}.",
                    target=matched or data.target,
                    tool=data.tool,
                    scan_id=scan.id,
                    validation_level="v0",
                    confidence="medium",
                    status="candidate",
                    expected_result="Reproducir de forma segura el comportamiento indicado por la template y conservar request/response.",
                    observed_result=f"Nuclei reportó la template {item.get('template-id', '')} sobre {matched}.",
                    limitations=evidence_metadata(data.tool, data.results)["limitation"],
                    reproduction="Repetir la template Nuclei específica y revisar manualmente la evidencia antes de promover el nivel.",
                )
                if validation_created:
                    created["validations"] += 1
                await attach_validation_to_trace(
                    db,
                    data.project_id,
                    scan.id,
                    vulnerability_id,
                    validation_id,
                )

                if vuln_created and data.create_alert_if_critical and severity in ["critical", "high"]:
                    alert_created = await ensure_alert(
                        db,
                        data.project_id,
                        title=f"[Nuclei Critical] {name}",
                        message=f"Vulnerabilidad {severity} detectada en {matched}: {desc[:200]}",
                        severity=severity,
                    )
                    if alert_created:
                        created["alerts"] += 1

    # ─── OWASP ZAP ───────────────────────────────────────────
    elif data.tool == "zap":
        alerts = data.results.get("alerts", [])
        if not isinstance(alerts, list):
            alerts = []

        if data.save_as_assets and data.target and data.tool != "nmap":
            was_created = await ensure_asset(
                db,
                data.project_id,
                "url",
                data.target,
                notes=append_evidence_note(
                    "Aplicacion web evaluada con OWASP ZAP.",
                    data.tool,
                    data.results,
                ),
                tags=["zap", "web", "dast"],
            )
            if was_created:
                created["assets"] += 1

        for alert in alerts:
            if not isinstance(alert, dict):
                continue

            # ZAP riskcode:
            # 3 = High, 2 = Medium, 1 = Low, 0 = Informational.
            # riskdesc puede incluir la confianza entre paréntesis,
            # por ejemplo "Medium (High)", y no debe usarse buscando
            # simplemente la palabra "High".
            risk_code = str(alert.get("riskcode", "")).strip()
            severity_by_code = {
                "3": "high",
                "2": "medium",
                "1": "low",
                "0": "info",
            }
            severity = severity_by_code.get(risk_code)

            if severity is None:
                risk_text = str(
                    alert.get("risk")
                    or alert.get("riskdesc")
                    or "medium"
                ).lower()
                risk_name = risk_text.split("(", 1)[0].strip()

                if risk_name.startswith("high"):
                    severity = "high"
                elif risk_name.startswith("medium"):
                    severity = "medium"
                elif risk_name.startswith("low"):
                    severity = "low"
                else:
                    severity = "info"

            title = (
                alert.get("name")
                or alert.get("alert")
                or "Hallazgo OWASP ZAP"
            )
            description = (
                alert.get("desc")
                or alert.get("description")
                or ""
            )
            confidence = (
                alert.get("confidence")
                or alert.get("confidenceDesc")
                or ""
            )
            reference = alert.get("reference") or ""
            solution = (
                alert.get("solution")
                or "Revisar el hallazgo, corregir la debilidad y ejecutar un retest dirigido."
            )

            # En la salida real de ZAP la evidencia concreta normalmente
            # está dentro de instances[].
            instances = alert.get("instances", [])
            if not isinstance(instances, list):
                instances = []

            primary_instance = (
                instances[0]
                if instances and isinstance(instances[0], dict)
                else {}
            )

            uri = (
                alert.get("uri")
                or alert.get("url")
                or primary_instance.get("uri")
                or data.target
            )

            evidence = (
                alert.get("evidence")
                or primary_instance.get("evidence")
                or ""
            )

            instance_lines = []
            for idx, instance in enumerate(instances[:20], start=1):
                if not isinstance(instance, dict):
                    continue

                instance_lines.append(
                    "\n".join(
                        [
                            f"Instancia {idx}:",
                            f"  URI: {instance.get('uri', '')}",
                            f"  Metodo: {instance.get('method', '')}",
                            f"  Parametro: {instance.get('param', '')}",
                            f"  Ataque: {instance.get('attack', '')}",
                            f"  Evidencia: {instance.get('evidence', '')}",
                        ]
                    )
                )

            if len(instances) > 20:
                instance_lines.append(
                    f"... {len(instances) - 20} instancia(s) adicional(es) "
                    "conservadas en la salida original del scan."
                )

            cve = extract_cve_id(
                alert,
                title,
                description,
                reference,
            )
            # El informe JSON rápido de ZAP no proporciona un CVSS
            # confiable. No inferirlo desde campos numéricos internos
            # como riskcode, confidence o count.
            cvss = None

            if data.save_as_vulnerabilities:
                proof_parts = [
                    f"URL principal: {uri}",
                    f"Risk code ZAP: {risk_code}",
                    f"Risk description: {alert.get('riskdesc', '')}",
                    f"Confianza: {confidence}",
                    f"Evidencia principal: {evidence}",
                    f"Referencia: {reference}",
                    f"Cantidad reportada: {alert.get('count', '')}",
                ]

                if instance_lines:
                    proof_parts.append(
                        "Instancias observadas:\n"
                        + "\n\n".join(instance_lines)
                    )

                proof = "\n".join(proof_parts).strip()

                vuln_title = f"[ZAP] {title}"

                vuln_created = await ensure_vulnerability(
                    db,
                    data.project_id,
                    title=vuln_title,
                    description=description
                    or f"Alerta detectada por OWASP ZAP en {uri}",
                    severity=severity,
                    cve_id=cve,
                    cvss_score=cvss,
                    proof=append_evidence_note(
                        proof,
                        data.tool,
                        data.results,
                    ),
                    remediation=solution,
                    discovered_at=now,
                    source_scan_id=scan.id,
                )

                if vuln_created:
                    created["vulnerabilities"] += 1

                # Aunque la vulnerabilidad ya exista por deduplicación,
                # este scan debe quedar relacionado con el hallazgo.
                vulnerability_id = await get_vulnerability_id(
                    db,
                    data.project_id,
                    vuln_title,
                )

                # Si el hallazgo ya existía por deduplicación, conservar
                # source_scan_id como primera detección, pero refrescar
                # la observación normalizada con los datos del scan actual.
                if not vuln_created and vulnerability_id is not None:
                    existing_vuln = await db.get(
                        Vulnerability,
                        vulnerability_id,
                    )

                    if existing_vuln is not None:
                        existing_vuln.severity = severity
                        existing_vuln.description = (
                            description
                            or f"Alerta detectada por OWASP ZAP en {uri}"
                        )
                        existing_vuln.proof = append_evidence_note(
                            proof,
                            data.tool,
                            data.results,
                        )

                        if solution:
                            existing_vuln.remediation = solution
                        if cve is not None:
                            existing_vuln.cve_id = cve
                        # En ZAP, ausencia de CVSS explícito debe
                        # mantenerse como NULL y limpiar valores
                        # inferidos incorrectamente de ejecuciones previas.
                        existing_vuln.cvss_score = cvss

                        await db.flush()

                await link_vulnerability_to_scan(
                    db,
                    data.project_id,
                    scan.id,
                    vulnerability_id,
                )

                validation_id, validation_created = await ensure_proof_validation(
                    db,
                    data.project_id,
                    vulnerability_id,
                    title=vuln_title,
                    claim=f"El hallazgo reportado por OWASP ZAP debe confirmarse en {uri}.",
                    target=uri or data.target,
                    tool=data.tool,
                    scan_id=scan.id,
                    validation_level="v0",
                    confidence="medium",
                    status="candidate",
                    expected_result="Confirmar manualmente el comportamiento y conservar evidencia reproducible sin afirmar impacto prematuramente.",
                    observed_result=f"OWASP ZAP reportó '{title}' con riskcode={risk_code} en {uri}.",
                    limitations=evidence_metadata(data.tool, data.results)["limitation"],
                    reproduction="Repetir una prueba dirigida y segura sobre la instancia reportada por ZAP; revisar request/response y contexto.",
                )
                if validation_created:
                    created["validations"] += 1
                await attach_validation_to_trace(
                    db,
                    data.project_id,
                    scan.id,
                    vulnerability_id,
                    validation_id,
                )

                # Solo crear alerta Audit Fabric cuando ZAP realmente
                # informa riesgo High (riskcode 3).
                if (
                    vuln_created
                    and data.create_alert_if_critical
                    and severity == "high"
                ):
                    alert_created = await ensure_alert(
                        db,
                        data.project_id,
                        title=f"[ZAP High] {title}",
                        message=(
                            f"Alerta de severidad alta detectada en {uri}. "
                            "Requiere revision tecnica."
                        ),
                        severity="high",
                    )
                    if alert_created:
                        created["alerts"] += 1

    # ─── SUBDOMAIN ───────────────────────────────────────────
    elif data.tool in ["subdomain", "subfinder"]:
        subdomains = data.results.get("subdomains", [])
        for sub in subdomains:
            if data.save_as_assets:
                value = sub.get("subdomain", sub) if isinstance(sub, dict) else str(sub)
                ips   = sub.get("ips", []) if isinstance(sub, dict) else []
                was_created = await ensure_asset(
                    db, data.project_id, "domain", value,
                    notes=append_evidence_note(f"IPs: {', '.join(ips)}" if ips else "", data.tool, data.results),
                    tags=["subdomain", "discovered"],
                )
                if was_created:
                    created["assets"] += 1

    # ─── WEB RECON ───────────────────────────────────────────
    elif data.tool == "web-recon":
        results = data.results.get("results", {})
        findings = results.get("findings", [])

        if data.save_as_assets:
            was_created = await ensure_asset(
                db,
                data.project_id,
                "url",
                data.target,
                notes=append_evidence_note(f"Server: {results.get('server','')} | Status: {results.get('status_code','')}", data.tool, data.results),
                tags=["web", "discovered"] + [t.get("name","") for t in results.get("tech",[])],
            )
            if was_created:
                created["assets"] += 1

        if data.save_as_vulnerabilities:
            for finding in findings:
                sev = finding.get("severity", "medium")
                vuln_created = await ensure_vulnerability(
                    db,
                    data.project_id,
                    title=f"[Web] {finding.get('detail', 'Hallazgo web')}",
                    description=finding.get("detail", ""),
                    severity=sev,
                    proof=append_evidence_note("", data.tool, data.results),
                    remediation="Corregir la configuración o debilidad web detectada y volver a validar con retest dirigido.",
                    discovered_at=now,
                )
                if vuln_created:
                    created["vulnerabilities"] += 1

    # ─── OSINT ───────────────────────────────────────────────
    elif data.tool == "osint":
        target_data = data.results.get("data", {})
        if data.save_as_assets:
            was_created = await ensure_asset(
                db,
                data.project_id,
                data.results.get("type", "domain"),
                data.target,
                notes=append_evidence_note(str(target_data)[:500], data.tool, data.results),
                tags=["osint", "discovered"],
            )
            if was_created:
                created["assets"] += 1

    # ─── MAIL SECURITY ───────────────────────────────────────
    elif data.tool == "mailsec":
        if data.save_as_assets:
            was_created = await ensure_asset(
                db,
                data.project_id,
                "domain",
                data.target,
                notes=append_evidence_note(str(data.results.get("records", {}))[:500], data.tool, data.results),
                tags=["mail", "mx", "spf", "dmarc"],
            )
            if was_created:
                created["assets"] += 1
        for finding in data.results.get("findings", []):
            sev = str(finding.get("severity", "medium")).lower()
            vuln_created = await ensure_vulnerability(
                db,
                data.project_id,
                title=f"[Mail] {finding.get('title', 'Hallazgo de correo')}",
                description=finding.get("detail", ""),
                severity=sev if sev in ["critical", "high", "medium", "low", "info"] else "medium",
                proof=append_evidence_note(str(data.results.get("records", {}))[:1200], data.tool, data.results),
                remediation="Publicar y endurecer SPF, DMARC, DKIM, MTA-STS y TLS-RPT. Exigir STARTTLS en MX y retestar entrega/recepción.",
                discovered_at=now,
            )
            if vuln_created:
                created["vulnerabilities"] += 1

    # ─── HYDRA (credenciales encontradas) ────────────────────
    elif data.tool == "hydra":
        creds = data.results.get("credentials_found", [])
        if creds and data.save_as_vulnerabilities:
            cred_list = ", ".join([f"{c['username']}:{c['password']}" for c in creds])
            vuln_created = await ensure_vulnerability(
                db,
                data.project_id,
                title=f"Credenciales débiles encontradas en {data.results.get('service','servicio')}",
                description=f"Brute force exitoso contra {data.target}",
                severity="critical",
                proof=append_evidence_note(f"Credenciales: {cred_list}", data.tool, data.results),
                remediation="Cambiar contraseñas inmediatamente. Implementar MFA, bloqueo por intentos fallidos y revisión de cuentas expuestas.",
                discovered_at=now,
            )
            if vuln_created:
                created["vulnerabilities"] += 1

            if vuln_created and data.create_alert_if_critical:
                alert_created = await ensure_alert(
                    db,
                    data.project_id,
                    title=f"⚠️ CRÍTICO: Credenciales comprometidas en {data.target}",
                    message=f"Hydra encontró {len(creds)} credencial(es) válida(s): {cred_list[:200]}",
                    severity="critical",
                )
                if alert_created:
                    created["alerts"] += 1

    # Toda recolección exitosa conserva, como mínimo, el objetivo y la salida
    # original en el scan. Esto cubre fingerprinting y herramientas genéricas
    # aunque no exista todavía un parser especializado para sus hallazgos.
    if data.save_as_assets and data.target and data.tool != "nmap":
        target = data.target.strip()
        if "://" in target:
            asset_type = "url"
        elif "/" in target and re.match(r"^[0-9a-fA-F:.]+/\d+$", target):
            asset_type = "network"
        elif re.match(r"^[0-9a-fA-F:.]+$", target):
            asset_type = "ip"
        else:
            asset_type = "domain"
        asset_created = await ensure_asset(
            db, data.project_id, asset_type, target,
            notes=append_evidence_note(f"Resultado completo conservado en scan {scan.id}.", data.tool, data.results),
            tags=[data.tool, "collected"],
        )
        if asset_created:
            created["assets"] += 1

    await db.commit()
    return {
        "message": "Resultados guardados correctamente",
        "project_id": data.project_id,
        "project_name": project.name,
        "created": created,
        "observed": observed,
    }
