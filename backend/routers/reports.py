"""
Router de Informes — Genera reportes PDF ejecutivo, técnico y de cumplimiento
"""

import os
import io
import json
import csv
import html
import re
from datetime import datetime
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import StreamingResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, text
from pydantic import BaseModel

from database import get_db
from models import Project, Vulnerability, Scan, Asset, Alert, Note
from auth import get_current_user, get_project_for_user, User
from routers.settings import get_setting
from routers.frameworks import FRAMEWORKS_KB, compliance_for_findings

router = APIRouter()


class ReportRequest(BaseModel):
    project_id: str
    report_type: str = "executive"   # executive | technical | compliance | full
    include_evidence: bool = True
    include_frameworks: bool = True
    include_assets: bool = True
    include_methodology: bool = True
    include_recommendations: bool = True
    framework_id: Optional[str] = None
    classification: Optional[str] = None
    report_title: Optional[str] = None
    prepared_for: Optional[str] = None
    prepared_by: Optional[str] = None
    document_version: Optional[str] = None
    executive_message: Optional[str] = None
    methodology: Optional[str] = "cyber_kill_chain"
    custom_notes: Optional[str] = None


def safe_text(value: Optional[str]) -> str:
    if value is None:
        return ""
    text = str(value)
    # Eliminar secuencias ANSI/VT100 antes de limpiar controles, para que
    # salidas como WhatWeb no dejen residuos visibles tipo "[1m[34m" en PDF.
    text = re.sub(r"\x1B\[[0-?]*[ -/]*[@-~]", "", text)
    return re.sub(r"[\x00-\x08\x0b\x0c\x0e-\x1f]", "", text)



def normalize_report_markdown(value: Optional[str]) -> str:
    """Conserva el contenido de informes y quita solo delimitadores Markdown.

    Importante: las regex usan una sola barra de escape. Una expresión como
    r"\\*\\*" puede coincidir con cadenas vacías y corromper el PDF entero.
    """
    value = safe_text(value)
    value = re.sub(r"(?m)^\s{0,3}#{1,6}\s+", "", value)
    value = re.sub(r"\*\*([^*\n]+)\*\*", r"\1", value)
    value = re.sub(r"(?m)^\s*[-*]\s+", "• ", value)
    return value


def xml_text(value: Optional[str]) -> str:
    return html.escape(safe_text(value), quote=False)


def wrap_pdf_text(value: Optional[str], chunk: int = 36) -> str:
    """Inserta puntos de quiebre en tokens largos para evitar desbordes en PDF."""
    text = safe_text(value)
    if not text:
        return ""

    def split_token(match):
        token = match.group(0)
        return "\u200b".join(token[i:i + chunk] for i in range(0, len(token), chunk))

    return re.sub(r"\S{%d,}" % (chunk + 8), split_token, text)


def evidence_meta_from_text(title: str = "", proof: str = "") -> dict:
    meta = {"source": "", "type": "", "limitation": ""}
    for line in safe_text(proof).splitlines():
        clean = line.strip()
        if clean.startswith("- Fuente:"):
            meta["source"] = clean.split(":", 1)[1].strip()
        elif clean.startswith("- Tipo:"):
            meta["type"] = clean.split(":", 1)[1].strip()
        elif clean.startswith("- Limitacion:"):
            meta["limitation"] = clean.split(":", 1)[1].strip()
    title_l = safe_text(title).lower()
    if not meta["source"]:
        if title_l.startswith("[nuclei]"):
            meta = {"source": "Nuclei templates", "type": "Validacion tecnica activa", "limitation": "Revisar request/response y alcance autorizado antes de afirmar explotabilidad."}
        elif title_l.startswith("[mail]"):
            meta = {"source": "DNS publico actual", "type": "Registros MX/TXT consultados al momento del analisis", "limitation": "Para disputa tecnica confirmar contra NS autoritativos."}
        elif title_l.startswith("[web]"):
            meta = {"source": "Reconocimiento web", "type": "Observacion tecnica de herramienta", "limitation": "Representa el estado visible durante la ventana de prueba."}
        elif "puerto" in title_l and "abierto" in title_l:
            meta = {"source": "Nmap", "type": "Escaneo activo", "limitation": "Representa el estado visible desde el origen del escaneo durante la ventana de prueba."}
        elif "credenciales" in title_l:
            meta = {"source": "Hydra / validacion de credenciales", "type": "Prueba activa autorizada", "limitation": "Debe conservarse evidencia minima y respetar el RoE."}
    if not meta["source"]:
        meta["source"] = "No especificada en el hallazgo"
        meta["type"] = "Evidencia registrada sin metadatos de procedencia"
        meta["limitation"] = "Hallazgo creado antes de incorporar trazabilidad; revisar scan original o volver a guardar el resultado."
    return meta


TOOL_EVIDENCE_META = {
    "shodan": {
        "source": "Shodan DNSDB / Shodan Host",
        "type": "Fuente pasiva / indexada",
        "limitation": "Puede incluir DNS historico o visto por Shodan; no confirma que el registro exista hoy en el DNS autoritativo.",
    },
    "subdomain": {
        "source": "Subfinder + brute DNS + resolucion local",
        "type": "Mixta: pasiva y DNS actual",
        "limitation": "Confirmar hallazgos criticos contra NS autoritativos.",
    },
    "subfinder": {
        "source": "Subfinder",
        "type": "OSINT / fuente pasiva",
        "limitation": "Puede incluir subdominios historicos o vistos por terceros.",
    },
    "harvester": {
        "source": "theHarvester / subfinder / crt.sh",
        "type": "OSINT / fuente pasiva",
        "limitation": "Puede incluir nombres de buscadores, CT logs u otras fuentes historicas.",
    },
    "mailsec": {
        "source": "DNS publico actual",
        "type": "Registros MX/TXT consultados al momento del analisis",
        "limitation": "Para disputa tecnica confirmar contra NS autoritativos.",
    },
    "nmap": {
        "source": "Nmap",
        "type": "Escaneo activo",
        "limitation": "Representa el estado visible desde el origen del escaneo durante la ventana de prueba.",
    },
    "nuclei": {
        "source": "Nuclei templates",
        "type": "Validacion tecnica activa",
        "limitation": "Revisar request/response y alcance autorizado antes de afirmar explotabilidad.",
    },
    "zap": {
        "source": "OWASP ZAP",
        "type": "DAST web autorizado",
        "limitation": "Los alertas de ZAP requieren revision humana y validacion contextual antes de afirmar impacto o explotabilidad.",
    },
    "web-recon": {
        "source": "Reconocimiento web combinado",
        "type": "Observacion activa y fingerprinting",
        "limitation": "Representa el estado HTTP visible durante la ventana de prueba.",
    },
    "whatweb": {
        "source": "WhatWeb",
        "type": "Fingerprinting web activo",
        "limitation": "Tecnologias inferidas por banners, HTML y respuestas; validar versiones antes de asociar CVEs.",
    },
    "wafw00f": {
        "source": "Wafw00f",
        "type": "Deteccion activa de WAF/CDN",
        "limitation": "Resultado heuristico; confirmar con pruebas controladas y cabeceras/respuestas.",
    },
    "testssl": {
        "source": "testssl.sh",
        "type": "Validacion activa TLS/SSL",
        "limitation": "Representa la configuracion TLS observada al momento del analisis.",
    },
    "sslscan": {
        "source": "sslscan",
        "type": "Validacion activa TLS/SSL",
        "limitation": "Representa certificados/cifrados visibles al momento del analisis.",
    },
    "trivy": {
        "source": "Trivy vulnerability DB",
        "type": "Analisis local de dependencias/contenedores",
        "limitation": "Correlaciona paquetes/versiones con bases de vulnerabilidades; validar explotabilidad en contexto.",
    },
    "hydra": {
        "source": "Hydra",
        "type": "Validacion activa de credenciales",
        "limitation": "Debe ejecutarse solo con autorizacion, listas acotadas y evidencia minima.",
    },
    "masscan": {
        "source": "Masscan",
        "type": "Escaneo activo de puertos",
        "limitation": "Detecta puertos abiertos de forma rapida; confirmar servicios con Nmap/banner grabbing.",
    },
    "ffuf": {
        "source": "ffuf",
        "type": "Fuzzing activo de rutas/hosts",
        "limitation": "Resultados dependen de wordlist, filtros y respuestas diferenciales del servidor.",
    },
    "httpx": {
        "source": "httpx",
        "type": "Sondeo HTTP activo",
        "limitation": "Muestra estado web visible al momento del analisis; tecnologias son inferidas.",
    },
    "banner": {
        "source": "Banner grabbing",
        "type": "Observacion activa de servicio",
        "limitation": "Los banners pueden ser incompletos, falsos o estar detras de proxies.",
    },
    "sqlmap": {
        "source": "SQLMap",
        "type": "Validacion activa de inyeccion SQL",
        "limitation": "Revisar payloads, parametros y RoE antes de afirmar impacto.",
    },
    "exploit-validation": {
        "source": "Validacion controlada AuditFabric",
        "type": "Correlacion de evidencia activa y pasiva",
        "limitation": "Puede producir candidatos si no hay prueba confirmatoria; revisar nivel de validacion.",
    },
    "searchsploit": {
        "source": "Exploit-DB / SearchSploit",
        "type": "Fuente publica de exploits",
        "limitation": "La existencia de PoC publica no confirma explotabilidad del objetivo.",
    },
    "hashcat": {
        "source": "Hashcat",
        "type": "Validacion local de hashes",
        "limitation": "Impacto depende de origen del hash, politicas de contrasena y autorizacion.",
    },
    "john": {
        "source": "John the Ripper",
        "type": "Validacion local de hashes",
        "limitation": "Impacto depende de origen del hash, politicas de contrasena y autorizacion.",
    },
    "kerbrute": {
        "source": "Kerbrute",
        "type": "Validacion activa Kerberos/AD",
        "limitation": "Ejecutar con cuidado por lockouts y ventana autorizada.",
    },
    "netexec": {
        "source": "NetExec",
        "type": "Enumeracion/validacion activa Windows/AD",
        "limitation": "Resultados dependen de credenciales, permisos y visibilidad de red.",
    },
    "gobuster": {
        "source": "Gobuster",
        "type": "Discovery activo por wordlist",
        "limitation": "Resultados dependen de wordlist, codigos HTTP y filtros configurados.",
    },
    "katana": {
        "source": "Katana",
        "type": "Crawling activo/pasivo web",
        "limitation": "Cobertura depende de enlaces visibles, JS renderizado y alcance permitido.",
    },
    "arjun": {
        "source": "Arjun",
        "type": "Discovery activo de parametros",
        "limitation": "Parametros candidatos deben validarse funcionalmente antes de elevar hallazgos.",
    },
    "dalfox": {
        "source": "Dalfox",
        "type": "Validacion activa XSS",
        "limitation": "Revisar payload, contexto de reflejo/ejecucion y evidencia reproducible.",
    },
    "enum4linux": {
        "source": "Enum4linux / SMB",
        "type": "Enumeracion activa SMB/Windows",
        "limitation": "Resultados dependen de permisos anonimos/credenciales y configuracion SMB.",
    },
    "semgrep": {
        "source": "Semgrep rules",
        "type": "Analisis estatico de codigo",
        "limitation": "Hallazgos SAST requieren revision de contexto y flujo para confirmar impacto.",
    },
    "gitleaks": {
        "source": "Gitleaks rules",
        "type": "Analisis local de secretos",
        "limitation": "Confirmar vigencia del secreto y rotar sin exponer valores sensibles en el informe.",
    },
}


def evidence_meta_from_scan(scan) -> dict:
    result = {}
    if isinstance(getattr(scan, "results", None), list) and scan.results:
        first = scan.results[0]
        if isinstance(first, dict):
            result = first
    embedded = result.get("evidence_metadata") or result.get("evidence_meta") if isinstance(result, dict) else None
    if isinstance(embedded, dict):
        return {
            "source": embedded.get("source") or result.get("source") or getattr(scan, "type", ""),
            "type": embedded.get("evidence_type") or embedded.get("evidenceType") or "Salida de herramienta",
            "limitation": embedded.get("limitation") or embedded.get("note") or "Interpretar junto con alcance, momento de ejecucion y permisos de la prueba.",
        }
    tool = (getattr(scan, "type", "") or "").lower()
    meta = TOOL_EVIDENCE_META.get(tool, {})
    return {
        "source": meta.get("source") or (result.get("source") if isinstance(result, dict) else "") or tool or "No especificada",
        "type": meta.get("type") or "Salida de herramienta",
        "limitation": meta.get("limitation") or "Interpretar junto con alcance, momento de ejecucion y permisos de la prueba.",
    }


def summarize_scan_evidence(scan, max_items: int = 8) -> str:
    if not isinstance(getattr(scan, "results", None), list) or not scan.results:
        return safe_text(getattr(scan, "summary", "") or "")[:500]
    result = scan.results[0]
    if not isinstance(result, dict):
        return safe_text(result)[:500]
    tool = (getattr(scan, "type", "") or "").lower()
    if tool == "shodan" and result.get("mode") == "domain":
        lines = []
        for rec in (result.get("records") or [])[:max_items]:
            if not isinstance(rec, dict):
                continue
            host = f"{rec.get('subdomain')}.{result.get('domain')}" if rec.get("subdomain") else result.get("domain", getattr(scan, "target", ""))
            lines.append(f"{host} {rec.get('type', '')} {rec.get('value', '')}".strip())
        if result.get("resolved_ips"):
            lines.insert(0, "Resolucion actual del dominio base: " + ", ".join(result.get("resolved_ips", [])[:8]))
        if result.get("query_total") is not None:
            lines.insert(0, f"Coincidencias Shodan para {result.get('query')}: {result.get('query_total')}")
        return "\n".join(lines) or "Consulta Shodan DNS sin registros detallados en el resultado guardado."
    if tool in {"subdomain", "subfinder"}:
        lines = []
        for item in (result.get("subdomains") or [])[:max_items]:
            if isinstance(item, dict):
                ips = ", ".join(item.get("ips") or [])
                lines.append(f"{item.get('subdomain', '')}" + (f" -> {ips}" if ips else ""))
            else:
                lines.append(str(item))
        return "\n".join(lines) or safe_text(getattr(scan, "summary", "") or "")[:500]
    if tool == "mailsec":
        return json.dumps(result.get("records", {}), ensure_ascii=False)[:700]
    if result.get("raw_output"):
        return safe_text(result.get("raw_output"))[:700]
    return json.dumps(result, ensure_ascii=False)[:700]


async def get_project_data(project_id: str, db: AsyncSession, current_user: User) -> dict:
    """Recopila todos los datos del proyecto para el informe."""
    project = await get_project_for_user(db, project_id, current_user)

    # Vulnerabilidades
    vs = await db.execute(
        select(Vulnerability).where(Vulnerability.project_id == project_id)
        .order_by(Vulnerability.severity, Vulnerability.created_at)
    )
    vulns = vs.scalars().all()

    # Scans
    sc = await db.execute(select(Scan).where(Scan.project_id == project_id))
    scans = sc.scalars().all()

    # Activos
    ast = await db.execute(select(Asset).where(Asset.project_id == project_id))
    assets = ast.scalars().all()

    # Notas
    nt = await db.execute(select(Note).where(Note.project_id == project_id))
    notes = nt.scalars().all()
    risk_rows = (await db.execute(text("SELECT * FROM enterprise_risks WHERE project_id=:id ORDER BY inherent_likelihood*inherent_impact DESC,updated_at DESC"), {"id": project_id})).mappings().all()
    enterprise_risks = []
    for row in risk_rows:
        risk = dict(row)
        risk["inherent_score"] = risk["inherent_likelihood"] * risk["inherent_impact"]
        risk["residual_score"] = risk["residual_likelihood"] * risk["residual_impact"]
        enterprise_risks.append(risk)
    suppliers = [dict(x) for x in (await db.execute(text("SELECT * FROM security_suppliers WHERE project_id=:id ORDER BY criticality DESC"),{"id":project_id})).mappings().all()]
    culture = [dict(x) for x in (await db.execute(text("SELECT * FROM culture_activities WHERE project_id=:id ORDER BY scheduled_date DESC NULLS LAST"),{"id":project_id})).mappings().all()]
    executive_reviews = [dict(x) for x in (await db.execute(text("SELECT * FROM executive_reviews WHERE project_id=:id ORDER BY review_date DESC"),{"id":project_id})).mappings().all()]
    remediation_actions = [dict(x) for x in (await db.execute(text("""
        SELECT p.id AS plan_id, p.title AS plan_title, p.status AS plan_status,
               p.approval_status, p.priority AS plan_priority, p.owner AS plan_owner,
               i.id AS action_id, i.title AS action_title, i.status AS action_status,
               i.priority AS action_priority, i.acceptance_criteria, i.completion_evidence,
               i.validation_status
        FROM action_plans p LEFT JOIN action_items i ON i.plan_id=p.id
        WHERE p.project_id=:id
        ORDER BY p.created_at DESC, i.position NULLS LAST, i.id
        LIMIT 120
    """), {"id": project_id})).mappings().all()]

    # Stats
    sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    status_counts = {"open": 0, "in_progress": 0, "resolved": 0, "accepted": 0}
    for v in vulns:
        sev_counts[v.severity] = sev_counts.get(v.severity, 0) + 1
        status_counts[v.status] = status_counts.get(v.status, 0) + 1

    return {
        "project": project,
        "vulns": vulns,
        "scans": scans,
        "assets": assets,
        "notes": notes,
        "sev_counts": sev_counts,
        "status_counts": status_counts,
        "total_vulns": len(vulns),
        "total_scans": len(scans),
        "total_assets": len(assets),
        "enterprise_risks": enterprise_risks,
        "suppliers": suppliers, "culture": culture, "executive_reviews": executive_reviews,
        "remediation_actions": remediation_actions,
    }


def build_pdf(data: dict, report_type: str, settings: dict, run_context: Optional[dict] = None) -> bytes:
    """Genera el PDF usando reportlab."""
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.units import mm, cm
    from reportlab.lib.colors import (
        HexColor, white, black, Color
    )
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, LongTable, TableStyle,
        HRFlowable, PageBreak, KeepTogether, Image
    )
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT, TA_JUSTIFY
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    project   = data["project"]
    vulns     = data["vulns"]
    scans     = data["scans"]
    assets    = data["assets"]
    notes     = data["notes"]
    sev_c     = data["sev_counts"]
    fw_report = data.get("framework_report")
    enterprise_risks = data.get("enterprise_risks", [])
    remediation_actions = data.get("remediation_actions", [])
    suppliers=data.get("suppliers",[]); culture=data.get("culture",[]); executive_reviews=data.get("executive_reviews",[])
    company   = safe_text(settings.get("report_company", "AuditFabric"))
    classif   = safe_text(settings.get("report_classification", "CONFIDENCIAL"))
    logo_url  = safe_text(settings.get("report_logo_url", ""))
    report_title = safe_text(settings.get("report_title", "")).strip()
    prepared_for = safe_text(settings.get("prepared_for", "")).strip()
    prepared_by = safe_text(settings.get("prepared_by", "")).strip() or company
    document_version = safe_text(settings.get("document_version", "1.0")).strip() or "1.0"
    executive_message = safe_text(settings.get("executive_message", "")).strip()
    methodology_mode = safe_text(settings.get("methodology", "cyber_kill_chain")).strip()
    custom_notes = safe_text(settings.get("custom_notes", "")).strip()
    include_evidence = bool(settings.get("include_evidence", True))
    include_frameworks = bool(settings.get("include_frameworks", True))
    include_assets = bool(settings.get("include_assets", True))
    include_methodology = bool(settings.get("include_methodology", True))
    include_recommendations = bool(settings.get("include_recommendations", True))

    # Palette corporativa
    C_BG      = HexColor("#f5f7fb")
    C_PANEL   = white
    C_ACCENT  = HexColor("#1f5aa6")
    C_DARK    = HexColor("#102a43")
    C_CARD    = HexColor("#eef2f7")
    C_BORDER  = HexColor("#d7dee8")
    C_TEXT    = HexColor("#1f2937")
    C_MUTED   = HexColor("#667085")
    C_CRIT    = HexColor("#b42318")
    C_HIGH    = HexColor("#b54708")
    C_MED     = HexColor("#6d28d9")
    C_LOW     = HexColor("#067647")
    C_INFO    = HexColor("#0369a1")
    C_WHITE   = white

    SEV_COLOR = {
        "critical": C_CRIT, "high": C_HIGH,
        "medium": C_MED, "low": C_LOW, "info": C_INFO
    }

    def remediation_sla(severity: str) -> str:
        return {
            "critical": "48-72 horas; validar mitigacion compensatoria el mismo dia.",
            "high": "7 dias; priorizar activos expuestos a Internet o con credenciales.",
            "medium": "30 dias; agrupar por tecnologia y ventana de mantenimiento.",
            "low": "90 dias; corregir dentro del ciclo normal de hardening.",
            "info": "Backlog de mejora continua; revisar en el siguiente assessment.",
        }.get((severity or "").lower(), "Definir SLA segun criticidad del activo.")

    def exploitation_validation(v) -> str:
        sev = (getattr(v, "severity", "") or "").lower()
        cve = safe_text(getattr(v, "cve_id", "") or "")
        if sev in {"critical", "high"}:
            base = "Validar explotabilidad solo dentro del RoE: PoC controlada, alcance acotado, evidencia reproducible y sin persistencia."
        else:
            base = "Validar con pruebas no destructivas y evidencia suficiente para confirmar exposicion real."
        if cve:
            base += f" Correlacionar {cve} con version exacta, parche aplicado y exposicion del servicio."
        return base

    def remediation_plan(v) -> str:
        return (
            f"SLA recomendado: {remediation_sla(getattr(v, 'severity', ''))} "
            "Orden de trabajo: contener exposicion, aplicar fix o cambio de configuracion, "
            "retest dirigido, actualizar evidencia y cerrar con aprobacion del owner."
        )

    audit_note = None
    for n in notes:
        if getattr(n, "note_type", "") == "audit_plan":
            try:
                audit_note = json.loads(n.content)
            except Exception:
                audit_note = {"raw": n.content}
            break
    if not logo_url and audit_note:
        logo_url = safe_text(audit_note.get("logo_url", ""))

    buf = io.BytesIO()
    W, H = A4

    doc = SimpleDocTemplate(
        buf, pagesize=A4,
        leftMargin=20*mm, rightMargin=20*mm,
        topMargin=24*mm, bottomMargin=24*mm,
    )

    styles = getSampleStyleSheet()

    font_regular = "Helvetica"
    font_bold = "Helvetica-Bold"
    font_mono = "Courier"
    try:
        pdfmetrics.registerFont(TTFont("DejaVuSans", "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"))
        pdfmetrics.registerFont(TTFont("DejaVuSans-Bold", "/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf"))
        pdfmetrics.registerFont(TTFont("DejaVuSansMono", "/usr/share/fonts/truetype/dejavu/DejaVuSansMono.ttf"))
        font_regular = "DejaVuSans"
        font_bold = "DejaVuSans-Bold"
        font_mono = "DejaVuSansMono"
    except Exception:
        pass

    def S(name, **kw):
        return ParagraphStyle(name, **kw)

    sTitle    = S("sTitle",    fontSize=28, textColor=C_DARK,   alignment=TA_CENTER, spaceAfter=6, fontName=font_bold)
    sSub      = S("sSub",      fontSize=14, textColor=C_ACCENT, alignment=TA_CENTER, spaceAfter=4, fontName=font_bold)
    sH1       = S("sH1",       fontSize=16, textColor=C_DARK,   fontName=font_bold, spaceBefore=14, spaceAfter=6)
    sH2       = S("sH2",       fontSize=12, textColor=C_ACCENT, fontName=font_bold, spaceBefore=10, spaceAfter=4)
    sBody     = S("sBody",     fontSize=9,  textColor=C_TEXT,   spaceAfter=4, leading=14, fontName=font_regular, splitLongWords=1)
    sBodyJ    = S("sBodyJ",    fontSize=9,  textColor=C_TEXT,   spaceAfter=4, leading=14, alignment=TA_JUSTIFY, fontName=font_regular, splitLongWords=1)
    sMono     = S("sMono",     fontSize=7,  textColor=C_ACCENT, fontName=font_mono, spaceAfter=2, leading=10, splitLongWords=1)
    sSmall    = S("sSmall",    fontSize=7.5,  textColor=C_MUTED,  spaceAfter=2, leading=10, fontName=font_regular, splitLongWords=1)
    sCenter   = S("sCenter",   fontSize=9,  textColor=C_TEXT,   alignment=TA_CENTER, fontName=font_regular)
    sClassif  = S("sClassif",  fontSize=10, textColor=C_CRIT,   alignment=TA_CENTER, fontName=font_bold)

    def P(value, style=sBody, limit=1600):
        value = normalize_report_markdown(value)
        text = xml_text(wrap_pdf_text(value))[:limit].replace("\n", "<br/>")
        text = (
            text.replace("&lt;b&gt;", "<b>")
            .replace("&lt;/b&gt;", "</b>")
            .replace("&lt;br/&gt;", "<br/>")
            .replace("&lt;br /&gt;", "<br/>")
        )
        return Paragraph(text, style)

    def cell(value, style=sSmall, limit=700):
        return P(value, style, limit)

    def table(data_rows, col_widths, repeat_rows=0):
        return LongTable(data_rows, colWidths=col_widths, repeatRows=repeat_rows, splitByRow=1)

    def evidence_meta_from_vuln(v) -> dict:
        return evidence_meta_from_text(getattr(v, "title", "") or "", getattr(v, "proof", "") or "")

    story = []
    logo_flowable = None
    if logo_url.startswith(("http://", "https://")):
        try:
            import httpx
            from reportlab.lib.utils import ImageReader

            resp = httpx.get(logo_url, timeout=5)
            resp.raise_for_status()
            logo_flowable = Image(io.BytesIO(resp.content), width=40*mm, height=18*mm)
            logo_flowable.hAlign = "CENTER"
        except Exception:
            logo_flowable = None

    def add_page_decorations(canvas, doc):
        canvas.saveState()
        canvas.setFillColor(C_DARK)
        canvas.rect(0, H - 16 * mm, W, 16 * mm, stroke=0, fill=1)
        canvas.setFillColor(C_ACCENT)
        canvas.rect(0, H - 18 * mm, W, 2 * mm, stroke=0, fill=1)
        canvas.setFillColor(white)
        canvas.setFont(font_bold, 9)
        canvas.drawString(doc.leftMargin, H - 11 * mm, company)
        canvas.setFont(font_regular, 8)
        canvas.drawRightString(W - doc.rightMargin, H - 11 * mm, f"{classif} | AuditFabric")
        canvas.setStrokeColor(C_BORDER)
        canvas.line(doc.leftMargin, 14 * mm, W - doc.rightMargin, 14 * mm)
        canvas.setFillColor(C_MUTED)
        canvas.setFont(font_regular, 7)
        canvas.drawString(doc.leftMargin, 9 * mm, f"Generado {datetime.now().strftime('%d/%m/%Y %H:%M')}")
        canvas.drawRightString(W - doc.rightMargin, 9 * mm, f"Pagina {canvas.getPageNumber()}")
        canvas.restoreState()

    def cover_decorations(canvas, doc):
        canvas.saveState()
        safe_left = doc.leftMargin
        safe_right = W - doc.rightMargin
        safe_width = safe_right - safe_left

        canvas.setFillColor(C_BG)
        canvas.rect(0, 0, W, H, stroke=0, fill=1)

        # La portada respeta la misma caja segura de 20 mm que el contenido.
        # Franja superior decorativa: queda por encima del contenido de la portada
        # para que títulos, cliente y proyecto nunca se superpongan con ella.
        canvas.setFillColor(C_DARK)
        canvas.roundRect(safe_left, H - 29 * mm, safe_width, 21 * mm, 4 * mm, stroke=0, fill=1)
        canvas.setFillColor(C_ACCENT)
        canvas.rect(safe_left, H - 33 * mm, safe_width, 3 * mm, stroke=0, fill=1)

        canvas.setFillColor(C_PANEL)
        canvas.roundRect(safe_left, 20 * mm, safe_width, 30 * mm, 4 * mm, stroke=0, fill=1)

        canvas.setStrokeColor(C_BORDER)
        canvas.setLineWidth(0.7)
        canvas.roundRect(safe_left, 16 * mm, safe_width, H - 32 * mm, 4 * mm, stroke=1, fill=0)

        canvas.setFillColor(C_MUTED)
        canvas.setFont(font_regular, 7)
        canvas.drawRightString(safe_right, 10 * mm, f"{classif}")
        canvas.restoreState()

    def hr(color=C_BORDER, thickness=1):
        return HRFlowable(width="100%", thickness=thickness, color=color, spaceAfter=8, spaceBefore=4)

    def section(title):
        story.append(Spacer(1, 8))
        story.append(Paragraph(title, sH1))
        story.append(hr(C_ACCENT, 2))

    # ── PORTADA ──────────────────────────────────────────────────
    story.append(Spacer(1, 12*mm))
    if logo_flowable is not None:
        story.append(logo_flowable)
        story.append(Spacer(1, 6*mm))
    story.append(Paragraph(company.upper(), S("sBrand", fontSize=12, textColor=C_ACCENT, fontName=font_bold, alignment=TA_CENTER, spaceAfter=6)))
    story.append(Paragraph("INFORME DE SEGURIDAD", S("sTopic", fontSize=12, textColor=C_MUTED, fontName=font_bold, alignment=TA_CENTER, spaceAfter=5)))

    type_label = {
        "executive":  "INFORME EJECUTIVO",
        "technical":  "INFORME TÉCNICO DE PENTEST",
        "compliance": "INFORME DE CUMPLIMIENTO",
        "full":       "INFORME COMPLETO",
        "audit":      "INFORME DE AUDITORÍA GUIADA",
    }.get(report_type, "INFORME DE SEGURIDAD")

    story.append(P(report_title or type_label, S("sCoverTitle", fontSize=19, leading=23, textColor=C_DARK, alignment=TA_CENTER, spaceAfter=7, fontName=font_bold, splitLongWords=1), 300))
    if report_title:
        story.append(P(type_label, S("sCoverType", fontSize=12, textColor=C_MUTED, alignment=TA_CENTER, spaceAfter=8, fontName=font_bold), 160))
    story.append(Spacer(1, 5*mm))
    story.append(P(project.name, S("sCoverProject", fontSize=17, leading=21, textColor=C_DARK, fontName=font_bold, alignment=TA_CENTER, spaceAfter=5, splitLongWords=1), 240))
    if project.client:
        story.append(Paragraph(f"Cliente: {xml_text(safe_text(project.client))}", S("sCoverClient", fontSize=9.5, textColor=C_MUTED, alignment=TA_CENTER, spaceAfter=7, fontName=font_regular)))
    # El scope ya figura en la tabla de metadatos. No se repite como párrafo suelto
    # para evitar portadas desbalanceadas o desbordes con alcances extensos.

    cover_summary = [
        [P("Hallazgos", S("sCoverMetricLabel", fontSize=8, textColor=C_MUTED, alignment=TA_CENTER)), P("Críticas + Altas", S("sCoverMetricLabel", fontSize=8, textColor=C_MUTED, alignment=TA_CENTER)), P("Activos", S("sCoverMetricLabel", fontSize=8, textColor=C_MUTED, alignment=TA_CENTER))],
        [P(str(len(vulns)), S("sCoverMetricValue", fontSize=22, leading=27, textColor=C_DARK, alignment=TA_CENTER, fontName=font_bold)), P(str(sev_c.get("critical", 0) + sev_c.get("high", 0)), S("sCoverMetricValue", fontSize=22, leading=27, textColor=C_CRIT, alignment=TA_CENTER, fontName=font_bold)), P(str(len(assets)), S("sCoverMetricValue", fontSize=22, leading=27, textColor=C_ACCENT, alignment=TA_CENTER, fontName=font_bold))],
    ]
    cover_col = doc.width / 3.0
    cover_t = table(cover_summary, [cover_col, cover_col, cover_col])
    cover_t.setStyle(TableStyle([
        ("BACKGROUND",   (0,0), (-1,0), C_PANEL),
        ("BACKGROUND",   (0,1), (0,1), C_PANEL),
        ("BACKGROUND",   (1,1), (1,1), C_PANEL),
        ("BACKGROUND",   (2,1), (2,1), C_PANEL),
        ("BOX",          (0,0), (-1,-1), 0.8, C_BORDER),
        ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
        ("TOPPADDING",   (0,0), (-1,-1), 6),
        ("BOTTOMPADDING",(0,0), (-1,-1), 8),
        ("LEFTPADDING",  (0,0), (-1,-1), 8),
        ("RIGHTPADDING", (0,0), (-1,-1), 8),
    ]))
    story.append(cover_t)
    story.append(Spacer(1, 4*mm))

    meta = [
        [cell("Fecha"), cell(datetime.now().strftime("%d/%m/%Y"))],
        [cell("Preparado por"), cell(prepared_by)],
        [cell("Preparado para"), cell(prepared_for or safe_text(project.client or "-"))],
        [cell("Versión"), cell(document_version)],
        [cell("Clasificación"), cell(classif)],
        [cell("Estado"), cell(safe_text(project.status).upper())],
    ]
    if project.scope:
        meta.append([cell("Scope"), cell(safe_text(project.scope), sSmall, 350)])
    meta_label_width = 42 * mm
    meta_t = table(meta, [meta_label_width, doc.width - meta_label_width])
    meta_t.setStyle(TableStyle([
        ("BACKGROUND",   (0,0), (0,-1), C_CARD),
        ("BACKGROUND",   (1,0), (1,-1), C_PANEL),
        ("TEXTCOLOR",    (0,0), (0,-1), C_ACCENT),
        ("TEXTCOLOR",    (1,0), (1,-1), C_TEXT),
        ("FONTNAME",     (0,0), (-1,-1), font_bold),
        ("FONTSIZE",     (0,0), (-1,-1), 8.5),
        ("BOX",          (0,0), (-1,-1), 1, C_BORDER),
        ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
        ("TOPPADDING",   (0,0), (-1,-1), 4),
        ("BOTTOMPADDING",(0,0), (-1,-1), 4),
        ("LEFTPADDING",  (0,0), (-1,-1), 8),
    ]))
    story.append(meta_t)
    story.append(Spacer(1, 6*mm))
    story.append(Paragraph("Distribución restringida", sClassif))
    story.append(PageBreak())

    if report_type == "audit":
        section("1. PLAN DE AUDITORÍA")
        if audit_note:
            audit_meta = [
                [cell("Auditor"), cell(audit_note.get("auditor_name", "-"))],
                [cell("Empresa"), cell(audit_note.get("company_name", project.client or "-"))],
                [cell("Referente técnico"), cell(audit_note.get("technical_reference", "-"))],
                [cell("Objetivo"), cell(audit_note.get("objective", "-"), sSmall, 600)],
                [cell("Scope"), cell(audit_note.get("scope", project.scope or "-"), sSmall, 700)],
                [cell("Tipo"), cell(safe_text(audit_note.get("audit_type", "external")).upper())],
            ]
            audit_t = table(audit_meta, [45*mm, 115*mm])
            audit_t.setStyle(TableStyle([
                ("BACKGROUND",   (0,0), (0,-1), C_CARD),
                ("BACKGROUND",   (1,0), (1,-1), C_PANEL),
                ("TEXTCOLOR",    (0,0), (0,-1), C_ACCENT),
                ("TEXTCOLOR",    (1,0), (1,-1), C_TEXT),
                ("FONTNAME",     (0,0), (0,-1), font_bold),
                ("FONTSIZE",     (0,0), (-1,-1), 9),
                ("BOX",          (0,0), (-1,-1), 1, C_BORDER),
                ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
                ("TOPPADDING",   (0,0), (-1,-1), 5),
                ("BOTTOMPADDING",(0,0), (-1,-1), 5),
                ("LEFTPADDING",  (0,0), (-1,-1), 8),
            ]))
            story.append(audit_t)
            story.append(Spacer(1, 4*mm))
            story.append(Paragraph("Paso a paso recomendado:", sH2))
            for step in audit_note.get("step_by_step", []):
                story.append(P(f"• {safe_text(step)}", sBody, 900))
            story.append(Spacer(1, 3*mm))
            story.append(Paragraph("Entregables:", sH2))
            for item in audit_note.get("deliverables", []):
                story.append(P(f"• {safe_text(item)}", sBody, 700))
            story.append(PageBreak())
        else:
            story.append(Paragraph("No se encontró un plan de auditoría embebido en el proyecto.", sBody))
            story.append(PageBreak())

    # ── RESUMEN EJECUTIVO ─────────────────────────────────────────
    summary_num = "2" if report_type == "audit" else "1"
    section(f"{summary_num}. RESUMEN EJECUTIVO")

    total = data["total_vulns"]
    critical = sev_c.get("critical", 0)
    high = sev_c.get("high", 0)

    medium = sev_c.get("medium", 0)
    low = sev_c.get("low", 0)
    if critical > 0:
        risk_label, risk_color = "CRÍTICO", C_CRIT
    elif high > 0:
        risk_label, risk_color = "ALTO", C_HIGH
    elif medium > 0:
        risk_label, risk_color = "MEDIO", C_MED
    elif low > 0:
        risk_label, risk_color = "BAJO", C_LOW
    else:
        risk_label, risk_color = "SIN HALLAZGOS DEMOSTRADOS", C_INFO

    story.append(Paragraph(
        f"Se realizó una evaluación de seguridad sobre <b>{safe_text(project.name)}</b> identificando un total de "
        f"<b>{total} vulnerabilidades</b>: {sev_c.get('critical',0)} críticas, {sev_c.get('high',0)} altas, "
        f"{sev_c.get('medium',0)} medias y {sev_c.get('low',0)} bajas. "
        f"El nivel de riesgo general del ambiente evaluado es <b>{risk_label}</b>.",
        sBodyJ
    ))

    if critical > 0:
        story.append(Paragraph(
            f"Atencion: se identificaron <b>{critical} vulnerabilidades criticas</b> que requieren atencion inmediata "
            f"ya que representan un riesgo inminente de compromiso del sistema.",
            sBodyJ
        ))
    if executive_message:
        story.append(P(f"<b>Nota ejecutiva:</b> {executive_message}", sBodyJ, 900))

    story.append(Spacer(1, 4*mm))

    # Top 5 hallazgos críticos
    top_vulns = sorted(vulns, key=lambda v: ["critical","high","medium","low","info"].index(v.severity))[:5]
    if top_vulns:
        story.append(Paragraph("Hallazgos principales:", sH2))
        for i, v in enumerate(top_vulns, 1):
            sev_col = SEV_COLOR.get(v.severity, C_INFO)
            cve_id = safe_text(v.cve_id or "").upper()
            cve_link = ""
            if re.fullmatch(r"CVE-\\d{4}-\\d{4,}", cve_id):
                nvd_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                cve_link = f' - <link href="{nvd_url}" color="#137c9b"><u>{cve_id} (NVD)</u></link>'
            story.append(Paragraph(
                f"<b>{i}. [{xml_text(v.severity.upper())}]</b> {xml_text(v.title)}"
                + cve_link
                + (f" — CVSS: {v.cvss_score}" if v.cvss_score else ""),
                sBody
            ))

    # Stats table
    story.append(Spacer(1, 4*mm))
    stats_data = [
        [cell("Métrica"), cell("Valor")],
        [cell("Total vulnerabilidades"), cell(str(total))],
        [cell("Scans realizados"), cell(str(data["total_scans"]))],
        [cell("Activos descubiertos"), cell(str(data["total_assets"]))],
        [cell("Vulnerabilidades resueltas"), cell(str(data["status_counts"].get("resolved", 0)))],
        [cell("Vulnerabilidades abiertas"), cell(str(data["status_counts"].get("open", 0)))],
    ]
    stats_t = table(stats_data, [100*mm, 60*mm])
    stats_t.setStyle(TableStyle([
        ("BACKGROUND",   (0,0), (-1,0), C_ACCENT),
        ("TEXTCOLOR",    (0,0), (-1,0), C_BG),
        ("FONTNAME",     (0,0), (-1,0), font_bold),
        ("BACKGROUND",   (0,1), (-1,-1), C_PANEL),
        ("ROWBACKGROUNDS",(0,1), (-1,-1), [C_PANEL, C_CARD]),
        ("TEXTCOLOR",    (0,1), (-1,-1), C_TEXT),
        ("FONTSIZE",     (0,0), (-1,-1), 9),
        ("ALIGN",        (1,0), (1,-1), "CENTER"),
        ("BOX",          (0,0), (-1,-1), 1, C_BORDER),
        ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
        ("TOPPADDING",   (0,0), (-1,-1), 5),
        ("BOTTOMPADDING",(0,0), (-1,-1), 5),
        ("LEFTPADDING",  (0,0), (-1,-1), 8),
    ]))
    story.append(stats_t)

    if include_evidence and scans:
        story.append(Spacer(1, 6*mm))
        story.append(Paragraph("Procedencia de evidencia por herramienta:", sH2))
        scan_rows = [[cell("Herramienta / objetivo"), cell("Procedencia"), cell("Evidencia relevante")]]
        for scan in scans[:12]:
            meta_scan = evidence_meta_from_scan(scan)
            scan_title = f"{getattr(scan, 'type', '')} - {getattr(scan, 'target', '')}"
            provenance = (
                f"Fuente: {meta_scan['source']}\n"
                f"Tipo: {meta_scan['type']}\n"
                f"Limitacion: {meta_scan['limitation']}"
            )
            scan_rows.append([
                P(scan_title, sSmall, 220),
                P(provenance, sSmall, 420),
                P(summarize_scan_evidence(scan), sMono, 900),
            ])
        scan_t = table(scan_rows, [38*mm, 58*mm, 74*mm], repeat_rows=1)
        scan_t.setStyle(TableStyle([
            ("BACKGROUND",   (0,0), (-1,0), C_ACCENT),
            ("TEXTCOLOR",    (0,0), (-1,0), C_BG),
            ("FONTNAME",     (0,0), (-1,0), font_bold),
            ("ROWBACKGROUNDS",(0,1), (-1,-1), [C_PANEL, C_CARD]),
            ("TEXTCOLOR",    (0,1), (-1,-1), C_TEXT),
            ("FONTSIZE",     (0,0), (-1,-1), 7),
            ("BOX",          (0,0), (-1,-1), 1, C_BORDER),
            ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
            ("VALIGN",       (0,0), (-1,-1), "TOP"),
            ("TOPPADDING",   (0,0), (-1,-1), 4),
            ("BOTTOMPADDING",(0,0), (-1,-1), 4),
            ("LEFTPADDING",  (0,0), (-1,-1), 5),
            ("RIGHTPADDING", (0,0), (-1,-1), 5),
        ]))
        story.append(scan_t)

    # ── CONTENIDO TÉCNICO (solo si no es solo ejecutivo) ──────────
    if report_type in ["technical", "full", "audit"]:
        story.append(PageBreak())
        section("3. METODOLOGÍA" if report_type == "audit" else "2. METODOLOGÍA")
        if methodology_mode == "ptes":
            story.append(Paragraph(
                "La evaluación fue realizada siguiendo PTES, OWASP Testing Guide y OSSTMM, con ejecución controlada y evidencia reproducible.",
                sBodyJ
            ))
        elif methodology_mode == "hybrid":
            story.append(Paragraph(
                "La evaluación combina Cyber Kill Chain para ordenar el flujo ofensivo y MITRE ATT&CK para mapear técnicas observables, siempre bajo alcance autorizado.",
                sBodyJ
            ))
        else:
            story.append(Paragraph(
                "La evaluación se organiza con Cyber Kill Chain como marco de referencia. La tabla siguiente refleja únicamente herramientas con ejecución o evidencia registrada en este proyecto; una capacidad soportada por AuditFabric no se considera ejecutada por el solo hecho de estar disponible.",
                sBodyJ
            ))

        story.append(Spacer(1, 4*mm))

        # La metodología debe reflejar evidencia real, no el catálogo de herramientas.
        # Se considera ejecución registrada cuando el scan quedó completado o conserva
        # resultados/resumen persistidos en el proyecto.
        def scan_has_evidence(scan) -> bool:
            status = safe_text(getattr(scan, "status", "")).lower()
            results = getattr(scan, "results", None)
            summary = safe_text(getattr(scan, "summary", ""))
            return status == "completed" or bool(results) or bool(summary)

        executed_scan_types = {
            safe_text(getattr(scan, "type", "")).strip().lower()
            for scan in scans
            if safe_text(getattr(scan, "type", "")).strip() and scan_has_evidence(scan)
        }

        phase_definitions = [
            ("1. Reconnaissance", {
                "harvester", "subdomain", "subfinder", "shodan", "nmap", "masscan",
                "naabu", "httpx", "banner", "whois", "dig", "dnsx"
            }),
            ("2. Weaponization", {
                "searchsploit", "cve", "cve-mapping"
            }),
            ("3. Delivery", {
                "katana", "gobuster", "ffuf", "whatweb", "wafw00f", "mailsec", "web-recon"
            }),
            ("4. Exploitation", {
                "nuclei", "zap", "sqlmap", "dalfox", "arjun", "testssl", "sslscan",
                "exploit-validation"
            }),
            ("5-6. Access/C2 Review", {
                "hydra", "john", "hashcat", "kerbrute", "netexec", "enum4linux", "bloodhound"
            }),
            ("7. Actions on Objectives", {
                "trivy", "semgrep", "gitleaks"
            }),
        ]

        tool_display = {
            "harvester": "theHarvester",
            "subdomain": "Subdomain discovery",
            "subfinder": "Subfinder",
            "shodan": "Shodan",
            "nmap": "Nmap",
            "masscan": "Masscan",
            "naabu": "Naabu",
            "httpx": "httpx",
            "banner": "Banner grabbing",
            "whois": "WHOIS",
            "dig": "dig",
            "dnsx": "dnsx",
            "searchsploit": "SearchSploit",
            "cve": "CVE mapping",
            "cve-mapping": "CVE mapping",
            "katana": "Katana",
            "gobuster": "Gobuster",
            "ffuf": "ffuf",
            "whatweb": "WhatWeb",
            "wafw00f": "Wafw00f",
            "mailsec": "SPF/DMARC",
            "web-recon": "Web Recon",
            "nuclei": "Nuclei",
            "zap": "OWASP ZAP",
            "sqlmap": "SQLMap",
            "dalfox": "Dalfox",
            "arjun": "Arjun",
            "testssl": "testssl.sh",
            "sslscan": "sslscan",
            "exploit-validation": "Validación controlada",
            "hydra": "Hydra",
            "john": "John the Ripper",
            "hashcat": "Hashcat",
            "kerbrute": "Kerbrute",
            "netexec": "NetExec",
            "enum4linux": "Enum4linux",
            "bloodhound": "BloodHound",
            "trivy": "Trivy",
            "semgrep": "Semgrep",
            "gitleaks": "Gitleaks",
        }

        phases = [[cell("Fase"), cell("Herramientas ejecutadas / evidenciadas"), cell("Estado")]]
        for phase_name, phase_tools in phase_definitions:
            used = sorted(executed_scan_types & phase_tools)
            if used:
                labels = ", ".join(tool_display.get(tool, tool) for tool in used)
                phase_scan_count = sum(
                    1 for scan in scans
                    if scan_has_evidence(scan)
                    and safe_text(getattr(scan, "type", "")).strip().lower() in phase_tools
                )
                phases.append([
                    cell(phase_name),
                    cell(labels, sSmall, 420),
                    cell(f"Ejecutado ({phase_scan_count})"),
                ])
            else:
                phases.append([
                    cell(phase_name),
                    cell("Sin ejecución registrada", sSmall, 420),
                    cell("No ejecutado"),
                ])
        ph_t = table(phases, [55*mm, 90*mm, 35*mm], repeat_rows=1)
        ph_t.setStyle(TableStyle([
            ("BACKGROUND",   (0,0), (-1,0), C_CARD),
            ("TEXTCOLOR",    (0,0), (-1,0), C_ACCENT),
            ("FONTNAME",     (0,0), (-1,0), font_bold),
            ("ROWBACKGROUNDS",(0,1), (-1,-1), [C_PANEL, C_CARD]),
            ("TEXTCOLOR",    (0,1), (-1,-1), C_TEXT),
            ("TEXTCOLOR",    (2,1), (2,-1), C_TEXT),
            ("FONTSIZE",     (0,0), (-1,-1), 8),
            ("BOX",          (0,0), (-1,-1), 1, C_BORDER),
            ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
            ("TOPPADDING",   (0,0), (-1,-1), 4),
            ("BOTTOMPADDING",(0,0), (-1,-1), 4),
            ("LEFTPADDING",  (0,0), (-1,-1), 6),
        ]))
        story.append(ph_t)

        # Vulnerabilidades detalladas
        story.append(PageBreak())
        section("4. VULNERABILIDADES IDENTIFICADAS" if report_type == "audit" else "3. VULNERABILIDADES IDENTIFICADAS")

        if not vulns:
            story.append(Paragraph("No hay vulnerabilidades registradas en el expediente consultado. Esto no confirma ausencia de vulnerabilidades: la cobertura o la validación pueden ser incompletas.", sBody))
        else:
            for i, v in enumerate(vulns, 1):
                sev_col = SEV_COLOR.get(v.severity, C_INFO)
                header_data = [[P(f"#{i} - {safe_text(v.title)}", S("vHeader", fontSize=9, textColor=C_BG if v.severity in ["low","info"] else white, fontName=font_bold), 260)]]
                header_t = table(header_data, [170*mm])
                header_t.setStyle(TableStyle([
                    ("BACKGROUND",   (0,0), (-1,-1), sev_col),
                    ("FONTNAME",     (0,0), (-1,-1), font_bold),
                    ("FONTSIZE",     (0,0), (-1,-1), 9),
                    ("TOPPADDING",   (0,0), (-1,-1), 6),
                    ("BOTTOMPADDING",(0,0), (-1,-1), 6),
                    ("LEFTPADDING",  (0,0), (-1,-1), 8),
                ]))
                story.append(header_t)

                detail_data = [
                    [cell("Severidad"), cell(v.severity.upper()), cell("Estado"), cell(v.status.replace("_", " ").upper())],
                ]
                if v.cvss_score or v.cve_id:
                    detail_data.append([cell("CVSS Score"), cell(str(v.cvss_score)), cell("CVE"), cell(safe_text(v.cve_id) or "-")])
                detail_t = table(detail_data, [35*mm, 50*mm, 35*mm, 50*mm])
                detail_t.setStyle(TableStyle([
                    ("BACKGROUND",   (0,0), (-1,-1), C_CARD),
                    ("TEXTCOLOR",    (0,0), (0,-1), C_MUTED),
                    ("TEXTCOLOR",    (2,0), (2,-1), C_MUTED),
                    ("TEXTCOLOR",    (1,0), (1,-1), sev_col),
                    ("TEXTCOLOR",    (3,0), (3,-1), C_TEXT),
                    ("FONTNAME",     (0,0), (0,-1), font_bold),
                    ("FONTNAME",     (2,0), (2,-1), font_bold),
                    ("FONTSIZE",     (0,0), (-1,-1), 8),
                    ("BOX",          (0,0), (-1,-1), 1, C_BORDER),
                    ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
                    ("TOPPADDING",   (0,0), (-1,-1), 4),
                    ("BOTTOMPADDING",(0,0), (-1,-1), 4),
                    ("LEFTPADDING",  (0,0), (-1,-1), 6),
                ]))
                story.append(detail_t)

                if v.description:
                    story.append(P(f"<b>Descripcion:</b> {safe_text(v.description)}", sBody, 900))
                # Referencias oficiales clicables. El enlace es determinista
                # por ID CVE, nunca construido desde texto del proveedor IA.
                cve_ids = list(dict.fromkeys(re.findall(
                    r"\\bCVE-\\d{4}-\\d{4,}\\b",
                    " ".join([safe_text(v.cve_id), safe_text(v.title),
                              safe_text(v.description)]),
                    flags=re.IGNORECASE,
                )))[:8]
                if cve_ids:
                    story.append(Paragraph("Referencias técnicas verificables", sH2))
                    story.append(P(
                        "Las referencias siguientes son entradas oficiales para investigación. "
                        "Su existencia NO confirma que este activo cumpla las condiciones de afectación.",
                        sSmall, 550,
                    ))
                    for cve_id in cve_ids:
                        cve_id = cve_id.upper()
                        official_url = f"https://nvd.nist.gov/vuln/detail/{cve_id}"
                        official_link = (
                            f'<link href="{official_url}" color="#137c9b"><u>{cve_id} - '
                            'Consultar ficha oficial en NVD (NIST)</u></link>'
                        )
                        story.append(Paragraph(official_link, sBody))
                    brief = safe_text(v.description or "").strip()
                    if brief:
                        story.append(P(
                            "Resumen contextual del hallazgo (no equivale a la descripcion oficial de la CVE): "
                            + brief, sSmall, 430,
                        ))
                    story.append(P(
                        "Validación requerida: cotejar producto, versión real, CPE, configuración, "
                        "actualizaciones instaladas y evidencia reproducible antes de confirmar la vulnerabilidad.",
                        sSmall, 550,
                    ))

                ev_meta = evidence_meta_from_vuln(v)
                ev_table = table([
                    [cell("Fuente de evidencia"), cell(ev_meta["source"], sSmall, 450)],
                    [cell("Tipo de evidencia"), cell(ev_meta["type"], sSmall, 450)],
                    [cell("Limitacion"), cell(ev_meta["limitation"], sSmall, 650)],
                ], [40*mm, 130*mm])
                ev_table.setStyle(TableStyle([
                    ("BACKGROUND",   (0,0), (0,-1), C_CARD),
                    ("BACKGROUND",   (1,0), (1,-1), C_PANEL),
                    ("TEXTCOLOR",    (0,0), (0,-1), C_ACCENT),
                    ("TEXTCOLOR",    (1,0), (1,-1), C_TEXT),
                    ("FONTNAME",     (0,0), (0,-1), font_bold),
                    ("FONTNAME",     (1,0), (1,-1), font_regular),
                    ("FONTSIZE",     (0,0), (-1,-1), 8),
                    ("BOX",          (0,0), (-1,-1), 1, C_BORDER),
                    ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
                    ("TOPPADDING",   (0,0), (-1,-1), 4),
                    ("BOTTOMPADDING",(0,0), (-1,-1), 4),
                    ("LEFTPADDING",  (0,0), (-1,-1), 6),
                ]))
                story.append(ev_table)
                if include_evidence and v.proof:
                    story.append(Paragraph("<b>Evidencia:</b>", sBody))
                    story.append(P(v.proof, sMono, 1200))
                if v.remediation:
                    remediation_text = safe_text(v.remediation).strip()
                    for prefix in ("Remediación:", "Remediacion:"):
                        if remediation_text.lower().startswith(prefix.lower()):
                            remediation_text = remediation_text[len(prefix):].strip()
                            break
                    story.append(P(f"<b>Remediacion:</b> {remediation_text}", sBody, 800))
                story.append(Paragraph(f"<b>Validacion de explotabilidad:</b> {exploitation_validation(v)}", sBody))
                story.append(Paragraph(f"<b>Plan de remediacion:</b> {remediation_plan(v)}", sBody))

                story.append(Spacer(1, 4*mm))

        # Activos descubiertos
        if assets and include_assets:
            story.append(PageBreak())
            section("5. ACTIVOS DESCUBIERTOS" if report_type == "audit" else "4. ACTIVOS DESCUBIERTOS")
            asset_data = [[cell("Tipo"), cell("Valor"), cell("Notas")]]
            for a in assets[:50]:
                asset_data.append([
                    cell(a.type, sSmall, 160),
                    cell(a.value, sSmall, 280),
                    cell(a.notes, sSmall, 500)
                ])
            at = table(asset_data, [25*mm, 80*mm, 65*mm], repeat_rows=1)
            at.setStyle(TableStyle([
                ("BACKGROUND",   (0,0), (-1,0), C_ACCENT),
                ("TEXTCOLOR",    (0,0), (-1,0), C_BG),
                ("FONTNAME",     (0,0), (-1,0), font_bold),
                ("ROWBACKGROUNDS",(0,1), (-1,-1), [C_PANEL, C_CARD]),
                ("TEXTCOLOR",    (0,1), (-1,-1), C_TEXT),
                ("FONTSIZE",     (0,0), (-1,-1), 8),
                ("BOX",          (0,0), (-1,-1), 1, C_BORDER),
                ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
                ("TOPPADDING",   (0,0), (-1,-1), 4),
                ("BOTTOMPADDING",(0,0), (-1,-1), 4),
                ("LEFTPADDING",  (0,0), (-1,-1), 6),
            ]))
            story.append(at)

    # ── COMPLIANCE ────────────────────────────────────────────────
    if report_type in ["compliance", "full"] and include_frameworks:
        story.append(PageBreak())
        section("5. MAPEO A FRAMEWORKS DE CUMPLIMIENTO" if report_type == "full" else "2. MAPEO A FRAMEWORKS")

        if fw_report:
            summary = fw_report.get("summary", {})
            story.append(Paragraph(
                f"Framework seleccionado: <b>{safe_text(fw_report.get('framework_name'))}</b>. "
                f"Controles totales: {summary.get('controls_total', 0)}. "
                f"No cumple: {summary.get('non_compliant', 0)}. "
                f"Parcial: {summary.get('partially_compliant', 0)}. "
                f"Sin hallazgos asociados: {summary.get('without_findings', 0)}.",
                sBodyJ
            ))
            frameworks_data = [[cell("Control"), cell("Estado"), cell("Hallazgos asociados")]]
            rows = fw_report.get("non_compliant", []) + fw_report.get("partially_compliant", [])
            if not rows:
                rows = fw_report.get("compliant", [])[:20]
            for row in rows[:35]:
                findings = row.get("findings", [])
                frameworks_data.append([
                    cell(f"{safe_text(row.get('code'))} - {safe_text(row.get('name'))}", sSmall, 500),
                    cell(row.get("status", "sin_hallazgos")),
                    cell(str(len(findings))),
                ])
        else:
            frameworks_data = [
                [cell("Framework"), cell("Controles evaluados"), cell("Estado general")],
                [cell("MITRE ATT&CK"), cell("Tácticas y técnicas identificadas"), cell(f"{min(len(vulns)*2, 20)} técnicas")],
                [cell("NIST CSF 2.0"), cell("Identify, Protect, Detect, Respond"), cell("Brechas identificadas" if vulns else "Cumple")],
                [cell("CIS Controls v8"), cell("CIS-07, CIS-16, CIS-04, CIS-05"), cell("Remediación requerida" if any(v.severity in ["critical","high"] for v in vulns) else "Aceptable")],
                [cell("ISO 27001:2022"), cell("A.8.8, A.8.28, A.8.20, A.5"), cell("No conforme" if any(v.severity == "critical" for v in vulns) else "Parcialmente conforme")],
                [cell("OWASP Top 10"), cell("Aplicaciones web evaluadas"), cell("Hallazgos detectados" if vulns else "Sin hallazgos")],
                [cell("PCI DSS v4.0"), cell("Requisitos aplicables"), cell("Revisión requerida")],
            ]
        fw_t = table(frameworks_data, [50*mm, 75*mm, 45*mm], repeat_rows=1)
        fw_t.setStyle(TableStyle([
            ("BACKGROUND",   (0,0), (-1,0), C_ACCENT),
            ("TEXTCOLOR",    (0,0), (-1,0), C_BG),
            ("FONTNAME",     (0,0), (-1,0), font_bold),
            ("ROWBACKGROUNDS",(0,1), (-1,-1), [C_PANEL, C_CARD]),
            ("TEXTCOLOR",    (0,1), (-1,-1), C_TEXT),
            ("FONTSIZE",     (0,0), (-1,-1), 8),
            ("BOX",          (0,0), (-1,-1), 1, C_BORDER),
            ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
            ("TOPPADDING",   (0,0), (-1,-1), 5),
            ("BOTTOMPADDING",(0,0), (-1,-1), 5),
            ("LEFTPADDING",  (0,0), (-1,-1), 6),
        ]))
        story.append(fw_t)

    # ── MATRIZ CORPORATIVA DE RIESGOS ─────────────────────────────
    if enterprise_risks:
        story.append(PageBreak())
        section("MATRIZ CORPORATIVA DE RIESGOS")
        story.append(P("El riesgo inherente representa la exposición antes del tratamiento; el residual, la exposición estimada después de aplicar los controles. P = probabilidad e I = impacto, ambos en escala 1 a 5.", sBodyJ, 1000))
        risk_data = [[cell("Escenario"), cell("P×I inherente"), cell("Respuesta"), cell("P×I residual"), cell("Responsable / revisión")]]
        for risk in enterprise_risks[:30]:
            risk_data.append([cell(risk.get("title"),sSmall,500),cell(f"{risk['inherent_likelihood']}×{risk['inherent_impact']} = {risk['inherent_score']}"),cell(f"{risk.get('treatment','')} · {risk.get('status','')}",sSmall),cell(f"{risk['residual_likelihood']}×{risk['residual_impact']} = {risk['residual_score']}"),cell(f"{risk.get('owner') or 'Sin responsable'} · {risk.get('review_date') or 'Sin revisión'}",sSmall)])
        rt=table(risk_data,[58*mm,27*mm,30*mm,27*mm,38*mm],repeat_rows=1)
        rt.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),C_ACCENT),("TEXTCOLOR",(0,0),(-1,0),C_BG),("FONTNAME",(0,0),(-1,0),font_bold),("ROWBACKGROUNDS",(0,1),(-1,-1),[C_PANEL,C_CARD]),("TEXTCOLOR",(0,1),(-1,-1),C_TEXT),("FONTSIZE",(0,0),(-1,-1),7),("BOX",(0,0),(-1,-1),1,C_BORDER),("INNERGRID",(0,0),(-1,-1),.5,C_BORDER),("VALIGN",(0,0),(-1,-1),"TOP"),("TOPPADDING",(0,0),(-1,-1),4),("BOTTOMPADDING",(0,0),(-1,-1),4)])); story.append(rt); story.append(Spacer(1,8))
        def pdf_heat(prefix,label):
            grid=[[cell(label)]+[cell(f"I{i}") for i in range(1,6)]]
            for likelihood in range(5,0,-1):
                line=[cell(f"P{likelihood}")]
                for impact in range(1,6):
                    count=sum(1 for r in enterprise_risks if r[f"{prefix}_likelihood"]==likelihood and r[f"{prefix}_impact"]==impact)
                    line.append(cell(str(count) if count else "—"))
                grid.append(line)
            ht=table(grid,[22*mm]*6); styles=[("BACKGROUND",(0,0),(-1,0),C_DARK),("TEXTCOLOR",(0,0),(-1,0),C_BG),("BACKGROUND",(0,1),(0,-1),C_DARK),("TEXTCOLOR",(0,1),(0,-1),C_BG),("ALIGN",(0,0),(-1,-1),"CENTER"),("BOX",(0,0),(-1,-1),1,C_BORDER),("INNERGRID",(0,0),(-1,-1),.5,C_BORDER)]
            for row,likelihood in enumerate(range(5,0,-1),1):
                for col,impact in enumerate(range(1,6),1): styles.append(("BACKGROUND",(col,row),(col,row),C_CRIT if likelihood*impact>=20 else C_HIGH if likelihood*impact>=12 else C_MED if likelihood*impact>=6 else C_LOW)); styles.append(("TEXTCOLOR",(col,row),(col,row),C_WHITE))
            ht.setStyle(TableStyle(styles)); return ht
        story.append(Table([[pdf_heat("inherent","Inherente"),pdf_heat("residual","Residual")]],colWidths=[88*mm,88*mm],style=[("VALIGN",(0,0),(-1,-1),"TOP")]))

    if suppliers or culture or executive_reviews:
        story.append(PageBreak()); section("OPERACIÓN Y GOBIERNO CONTINUO")
        ops=[[cell("Indicador"),cell("Resultado"),cell("Observación")],
          [cell("Proveedores registrados"),cell(str(len(suppliers))),cell(f"{sum(1 for s in suppliers if s.get('criticality',0)>=4)} críticos · {sum(1 for s in suppliers if s.get('status')=='pending')} pendientes")],
          [cell("Actividades de cultura/ejercicios"),cell(str(len(culture))),cell(f"{sum(1 for c in culture if c.get('status')=='completed')} completadas")],
          [cell("Revisiones ejecutivas"),cell(str(len(executive_reviews))),cell(f"Última: {executive_reviews[0].get('review_date') if executive_reviews else 'sin registro'}")]]
        ot=table(ops,[65*mm,35*mm,80*mm],repeat_rows=1);ot.setStyle(TableStyle([("BACKGROUND",(0,0),(-1,0),C_ACCENT),("TEXTCOLOR",(0,0),(-1,0),C_BG),("FONTNAME",(0,0),(-1,0),font_bold),("ROWBACKGROUNDS",(0,1),(-1,-1),[C_PANEL,C_CARD]),("BOX",(0,0),(-1,-1),1,C_BORDER),("INNERGRID",(0,0),(-1,-1),.5,C_BORDER),("VALIGN",(0,0),(-1,-1),"TOP")]));story.append(ot)

    # ── GESTIÓN UNIFICADA DE REMEDIACIÓN ───────────────────────
    if remediation_actions:
        story.append(PageBreak())
        section("GESTIÓN DE REMEDIACIÓN Y REVALIDACIÓN")
        total_plans = len({safe_text(x.get("plan_id")) for x in remediation_actions})
        approved = len({
            safe_text(x.get("plan_id")) for x in remediation_actions
            if safe_text(x.get("approval_status")) == "approved"
        })
        open_actions = sum(
            1 for x in remediation_actions
            if x.get("action_id") and x.get("action_status") not in {"done", "accepted", "not_applicable"}
        )
        story.append(P(
            f"Se registraron {total_plans} plan(es) de acción, {approved} aprobado(s) "
            f"y {open_actions} acción(es) pendientes. Las propuestas generadas por IA "
            "son borradores hasta que el operador registre su aprobación y las evidencias de cierre.",
            sBodyJ, 1000
        ))
        action_rows = [[cell("Plan / aprobación"), cell("Acción"), cell("Estado"), cell("Control / evidencia")]]
        for entry in remediation_actions:
            title = safe_text(entry.get("plan_title"))
            approved_state = safe_text(entry.get("approval_status") or "draft")
            action = safe_text(entry.get("action_title") or "Sin acciones")
            action_priority = safe_text(entry.get("action_priority") or entry.get("plan_priority"))
            action_status = safe_text(entry.get("action_status") or "sin acciones")
            details = (
                "Criterio: " + safe_text(entry.get("acceptance_criteria") or "Sin definir")
                + " | Evidencia: " + safe_text(entry.get("completion_evidence") or "Pendiente")
                + " | Validación: " + safe_text(entry.get("validation_status") or "Pendiente")
            )
            action_rows.append([
                cell(f"{title}\nAprobación: {approved_state}", sSmall, 330),
                cell(f"{action}\nPrioridad: {action_priority}", sSmall, 340),
                cell(action_status, sSmall, 140),
                cell(details, sSmall, 750),
            ])
        action_table = table(action_rows, [39*mm, 46*mm, 23*mm, 62*mm], repeat_rows=1)
        action_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), C_DARK),
            ("TEXTCOLOR", (0,0), (-1,0), C_BG),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [C_PANEL, C_CARD]),
            ("INNERGRID", (0,0), (-1,-1), .35, C_BORDER),
            ("VALIGN", (0,0), (-1,-1), "TOP"),
            ("TOPPADDING", (0,0), (-1,-1), 6),
            ("BOTTOMPADDING", (0,0), (-1,-1), 6),
        ]))
        story.append(action_table)

    # ── RECOMENDACIONES ───────────────────────────────────────────
    if include_recommendations:
        story.append(PageBreak())
        section_num = {"executive": "2", "technical": "5", "compliance": "3", "full": "6", "audit": "6"}.get(report_type, "5")
        section(f"{section_num}. RECOMENDACIONES")

        # Cada recomendación debe estar respaldada por un registro del expediente.
        # Evitar listados genéricos de compra/hardening ajenos a los hallazgos.
        recs = []
        severity_priority = {
            "critical": ("CRÍTICA", C_CRIT),
            "high": ("ALTA", C_HIGH),
            "medium": ("MEDIA", C_MED),
            "low": ("BAJA", C_LOW),
            "info": ("INFORMATIVA", C_INFO),
        }
        actionable = [
            v for v in vulns if safe_text(getattr(v, "status", "")).lower() not in
            {"resolved", "accepted", "closed"}
        ]
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        actionable.sort(key=lambda v: severity_order.get(safe_text(getattr(v, "severity", "")).lower(), 5))
        for vuln in actionable[:18]:
            priority, colour = severity_priority.get(
                safe_text(getattr(vuln, "severity", "")).lower(), ("POR VALIDAR", C_INFO)
            )
            title_v = safe_text(getattr(vuln, "title", "") or "Hallazgo sin título")
            remediation = safe_text(getattr(vuln, "remediation", "") or "")
            cve = safe_text(getattr(vuln, "cve_id", "") or "")
            evidence = safe_text(getattr(vuln, "proof", "") or "")
            recommendation = (
                f"{title_v}." + (f" Referencia: {cve}." if cve else "")
                + " Tratamiento propuesto: "
                + (remediation if remediation else
                   "revisar la evidencia, determinar el control aplicable y documentar su validación.")
                + (" Evidencia registrada: " + evidence[:180] + "." if evidence else
                   " Evidencia insuficiente en el expediente; requiere verificación.")
                + " Exigir aprobación del responsable y retest antes del cierre."
            )
            recs.append((priority, recommendation, colour))
        if not actionable:
            recs.append((
                "VERIFICAR",
                "No existen hallazgos abiertos con remediación registrada. Revisar cobertura, "
                "alcance y evidencias originales; esto no demuestra ausencia de vulnerabilidades.",
                C_INFO,
            ))
        if any(
            getattr(scan, "status", None) in {"failed", "error"}
            for scan in scans
        ):
            recs.append((
                "REVISIÓN TÉCNICA",
                "Existen herramientas o escaneos que no finalizaron correctamente. "
                "Analizar el motivo y, si corresponde, repetir la medición en un retest autorizado.",
                C_MED,
            ))
        if remediation_actions:
            open_count = sum(
                1 for action in remediation_actions
                if action.get("action_id") and action.get("action_status") not in
                {"done", "accepted", "not_applicable"}
            )
            if open_count:
                recs.append((
                    "SEGUIMIENTO",
                    f"Hay {open_count} acciones de mitigación pendientes en Planes de acción. "
                    "Asignar responsables, evidencias de cierre y revisión de aceptación.",
                    C_MED,
                ))

        rec_data = [[cell("Prioridad"), cell("Recomendacion")]]
        for priority, text_r, color in recs:
            rec_data.append([cell(priority), P(text_r, sBody, 1450)])

        rec_t = table(rec_data, [35*mm, 135*mm], repeat_rows=1)
        rec_styles = [
            ("BACKGROUND",   (0,0), (-1,0), C_ACCENT),
            ("TEXTCOLOR",    (0,0), (-1,0), C_BG),
            ("FONTNAME",     (0,0), (-1,0), font_bold),
            ("FONTSIZE",     (0,0), (-1,-1), 9),
            ("BOX",          (0,0), (-1,-1), 1, C_BORDER),
            ("INNERGRID",    (0,0), (-1,-1), 0.5, C_BORDER),
            ("TOPPADDING",   (0,0), (-1,-1), 5),
            ("BOTTOMPADDING",(0,0), (-1,-1), 5),
            ("LEFTPADDING",  (0,0), (-1,-1), 6),
        ]
        for i, (_, _, color) in enumerate(recs, 1):
            rec_styles += [
                ("BACKGROUND",   (0,i), (0,i), color),
                ("TEXTCOLOR",    (0,i), (0,i), C_BG),
                ("FONTNAME",     (0,i), (0,i), font_bold),
                ("BACKGROUND",   (1,i), (1,i), C_PANEL if i % 2 == 0 else C_CARD),
                ("TEXTCOLOR",    (1,i), (1,i), C_TEXT),
            ]
        rec_t.setStyle(TableStyle(rec_styles))
        story.append(rec_t)

    if executive_message or custom_notes:
        story.append(PageBreak())
        section("ANEXO PERSONALIZADO")
        if executive_message:
            story.append(Paragraph("Mensaje ejecutivo definido por el auditor:", sH2))
            story.append(P(executive_message, sBodyJ, 1600))
        if custom_notes:
            story.append(Paragraph("Notas, supuestos y exclusiones:", sH2))
            story.append(P(custom_notes, sBodyJ, 2400))

    # ── ANEXO DE EJECUCIÓN (MANUAL O ASISTIDA POR IA) ──────────────
    # El mismo generador formal se utiliza en ambos modos; la fuente
    # principal es siempre el expediente persistido del proyecto.
    if run_context:
        story.append(PageBreak())
        section("ANEXO DE EJECUCIÓN Y TRAZABILIDAD")
        mode = safe_text(run_context.get("mode", "manual"))
        provenance = safe_text(run_context.get("origin", "Proceso de evaluación del proyecto"))
        story.append(P(
            "Este anexo corresponde a una ejecución individual. Las cifras, activos y hallazgos "
            "de las secciones anteriores son el estado CONSOLIDADO del proyecto al momento de "
            "generar el informe, y pueden incluir evaluaciones anteriores. "
            "No se atribuyen al presente análisis sin vínculo de evidencia.",
            sBodyJ, 1400
        ))
        run_meta = [
            [cell("Dato"), cell("Valor")],
            [cell("Origen"), cell(provenance)],
            [cell("Gestión"), cell(mode)],
            [cell("Identificador de ejecución"), cell(run_context.get("run_id", ""))],
            [cell("Objetivo declarado"), cell(run_context.get("target", ""))],
            [cell("Estado técnico"), cell(run_context.get("status", ""))],
            [cell("Inicio (UTC)"), cell(run_context.get("started_at", ""))],
            [cell("Fin (UTC)"), cell(run_context.get("completed_at", ""))],
        ]
        meta_table = table(run_meta, [52*mm, 118*mm], repeat_rows=1)
        meta_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), C_DARK),
            ("TEXTCOLOR", (0,0), (-1,0), white),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [C_PANEL, C_CARD]),
            ("BOX", (0,0), (-1,-1), .7, C_BORDER),
            ("INNERGRID", (0,0), (-1,-1), .35, C_BORDER),
            ("VALIGN", (0,0), (-1,-1), "TOP"),
            ("TOPPADDING", (0,0), (-1,-1), 5),
            ("BOTTOMPADDING", (0,0), (-1,-1), 5),
        ]))
        story.append(meta_table)
        story.append(Spacer(1, 6*mm))
        story.append(Paragraph("Resultados por herramienta y tratamiento", sH2))
        execution_rows = [[cell("Herramienta"), cell("Estado"), cell("Evidencia disponible / tratamiento")]]
        for item in run_context.get("tools", [])[:35]:
            if not isinstance(item, dict):
                continue
            detail = safe_text(item.get("summary", "") or "Sin descripción técnica conservada")
            treatment = safe_text(item.get("treatment_status", ""))
            if treatment:
                detail += f" | Tratamiento: {treatment}"
            if item.get("scan_id"):
                detail += f" | Scan ID: {safe_text(item['scan_id'])}"
            execution_rows.append([
                cell(item.get("tool", ""), sSmall, 80),
                cell(item.get("status", ""), sSmall, 90),
                cell(detail, sSmall, 1100),
            ])
        if len(execution_rows) == 1:
            execution_rows.append([cell("-"), cell("Sin ejecución"), cell("No se conservó un resultado verificable")])
        execution_table = table(execution_rows, [32*mm, 28*mm, 110*mm], repeat_rows=1)
        execution_table.setStyle(TableStyle([
            ("BACKGROUND", (0,0), (-1,0), C_ACCENT),
            ("TEXTCOLOR", (0,0), (-1,0), white),
            ("ROWBACKGROUNDS", (0,1), (-1,-1), [C_PANEL, C_CARD]),
            ("LINEBELOW", (0,1), (-1,-1), .45, C_BORDER),
            ("VALIGN", (0,0), (-1,-1), "TOP"),
            ("TOPPADDING", (0,0), (-1,-1), 6),
            ("BOTTOMPADDING", (0,0), (-1,-1), 6),
        ]))
        story.append(execution_table)
        story.append(Spacer(1, 5*mm))
        story.append(Paragraph("Hallazgos y gestión", sH2))
        story.append(P(
            "Los hallazgos, las pruebas y el tratamiento se gestionan en el expediente "
            "del proyecto mediante los mismos módulos de activos, vulnerabilidades, "
            "evidencias, validación y retest usados en una evaluación manual. "
            "Las recomendaciones automáticas NO aprueban ni cierran hallazgos.",
            sBodyJ, 1200
        ))
        review = run_context.get("ai_review") or {}
        if isinstance(review, dict) and review:
            story.append(Spacer(1, 5*mm))
            story.append(Paragraph("Análisis de mitigación asistido por IA — BORRADOR", sH2))
            story.append(P(
                "Interpretación de IA para revisión humana; no cambia la clasificación "
                "ni acredita explotación, impacto o eficacia de remediación.", sSmall, 900
            ))
            document_ai = review.get("document") if isinstance(review.get("document"), dict) else {}
            if document_ai.get("executive_summary"):
                story.append(P(document_ai["executive_summary"], sBodyJ, 2600))
            recommendations = document_ai.get("recommendations") or []
            for index, rec in enumerate(recommendations[:15], 1):
                if not isinstance(rec, dict):
                    continue
                story.append(Paragraph(
                    f"{index}. {xml_text(safe_text(rec.get('title') or 'Recomendación'))}", sH2
                ))
                for key, label_ in [
                    ("priority", "Prioridad"), ("certainty", "Nivel de certeza"),
                    ("evidence", "Fundamento"), ("recommendation", "Mitigación sugerida"),
                    ("verification", "Criterio de retest"),
                ]:
                    if rec.get(key):
                        story.append(P(f"{label_}: {safe_text(rec[key])}", sBodyJ, 1400))
            if not document_ai:
                story.append(P(review.get("analysis", "Sin contenido"), sBodyJ, 12000))
            limitations = document_ai.get("limitations") or []
            if limitations:
                story.append(Paragraph("Limitaciones declaradas por la IA", sH2))
                for limitation in limitations[:12]:
                    story.append(P(f"- {limitation}", sSmall, 700))
        else:
            story.append(P(
                "No se incorporó una revisión con IA. El informe conserva el proceso de "
                "gestión manual y las evidencias registradas.", sSmall, 650
            ))

    # ── FOOTER ────────────────────────────────────────────────────
    story.append(Spacer(1, 10*mm))
    story.append(hr(C_BORDER))
    story.append(Paragraph(
        f"Documento generado por AuditFabric - {prepared_by} - v{document_version} - {datetime.now().strftime('%d/%m/%Y %H:%M')} - {classif}",
        S("footer", fontSize=7, textColor=C_MUTED, alignment=TA_CENTER)
    ))

    doc.build(story, onFirstPage=cover_decorations, onLaterPages=add_page_decorations)
    return buf.getvalue()


@router.post("/generate")
async def generate_report(
    data: ReportRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Genera un informe PDF y lo devuelve como descarga."""
    project_data = await get_project_data(data.project_id, db, current_user)
    if data.framework_id:
        if data.framework_id not in FRAMEWORKS_KB:
            raise HTTPException(400, f"Framework inválido: {data.framework_id}")
        findings = [
            {
                "title": v.title,
                "description": v.description,
                "severity": v.severity,
                "cve_id": v.cve_id,
                "cvss_score": float(v.cvss_score) if v.cvss_score else None,
                "status": v.status,
                "proof": v.proof,
                "remediation": v.remediation,
            }
            for v in project_data["vulns"]
        ]
        project_data["framework_report"] = compliance_for_findings(data.framework_id, findings)

    # Obtener settings
    settings = {
        "report_company":        await get_setting(db, "report_company", "AuditFabric"),
        "report_classification": data.classification or await get_setting(db, "report_classification", "CONFIDENCIAL"),
        "report_logo_url":       await get_setting(db, "report_logo_url", ""),
        "report_title":          data.report_title or "",
        "prepared_for":          data.prepared_for or "",
        "prepared_by":           data.prepared_by or await get_setting(db, "report_company", "AuditFabric"),
        "document_version":      data.document_version or "1.0",
        "executive_message":     data.executive_message or "",
        "methodology":           data.methodology or "cyber_kill_chain",
        "custom_notes":          data.custom_notes or "",
        "include_evidence":      data.include_evidence,
        "include_frameworks":    data.include_frameworks,
        "include_assets":        data.include_assets,
        "include_methodology":   data.include_methodology,
        "include_recommendations": data.include_recommendations,
    }

    # Generar PDF
    try:
        pdf_bytes = build_pdf(project_data, data.report_type, settings)
    except Exception as e:
        raise HTTPException(500, f"Error generando PDF: {str(e)}")

    project = project_data["project"]
    filename = f"auditfabric_{data.report_type}_{safe_text(project.name).replace(' ','_')}_{datetime.now().strftime('%Y%m%d')}.pdf"

    return StreamingResponse(
        io.BytesIO(pdf_bytes),
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{filename}"'}
    )


@router.get("/project/{project_id}/summary")
async def project_summary(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Devuelve un resumen del proyecto para mostrar en la UI antes de generar el informe."""
    data = await get_project_data(project_id, db, current_user)
    return {
        "project_name":  data["project"].name,
        "client":        data["project"].client,
        "total_vulns":   data["total_vulns"],
        "total_scans":   data["total_scans"],
        "total_assets":  data["total_assets"],
        "sev_counts":    data["sev_counts"],
        "status_counts": data["status_counts"],
        "enterprise_risks": len(data.get("enterprise_risks", [])),
    }


def vuln_to_export(v: Vulnerability, project: Project) -> dict:
    meta = evidence_meta_from_text(v.title or "", v.proof or "")
    return {
        "project": project.name,
        "client": project.client,
        "id": str(v.id),
        "title": v.title,
        "severity": v.severity,
        "status": v.status,
        "cvss_score": float(v.cvss_score) if v.cvss_score else None,
        "cve_id": v.cve_id,
        "description": v.description,
        "evidence": v.proof,
        "evidence_source": meta["source"],
        "evidence_type": meta["type"],
        "evidence_limitation": meta["limitation"],
        "remediation": v.remediation,
        "discovered_at": v.discovered_at.isoformat() if v.discovered_at else None,
    }


@router.get("/project/{project_id}/findings/export")
async def export_findings(
    project_id: str,
    format: str = Query("json", pattern="^(json|csv|sarif|markdown)$"),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Exporta hallazgos para integrarlos con otras herramientas de auditoría, bug bounty o tracking."""
    data = await get_project_data(project_id, db, current_user)
    project = data["project"]
    findings = [vuln_to_export(v, project) for v in data["vulns"]]
    safe_name = safe_text(project.name).replace(" ", "_")

    if format == "json":
        payload = {
            "tool": "AuditFabric",
            "schema": "auditfabric.findings.v1",
            "exported_at": datetime.utcnow().isoformat() + "Z",
            "project": {"id": str(project.id), "name": project.name, "client": project.client, "scope": project.scope},
            "findings": findings,
        }
        return StreamingResponse(
            io.BytesIO(json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="auditfabric_findings_{safe_name}.json"'},
        )

    if format == "csv":
        out = io.StringIO()
        fields = ["id", "title", "severity", "status", "cvss_score", "cve_id", "description", "evidence_source", "evidence_type", "evidence_limitation", "evidence", "remediation"]
        writer = csv.DictWriter(out, fieldnames=fields, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(findings)
        return StreamingResponse(
            io.BytesIO(out.getvalue().encode("utf-8")),
            media_type="text/csv",
            headers={"Content-Disposition": f'attachment; filename="auditfabric_findings_{safe_name}.csv"'},
        )

    if format == "sarif":
        rules = []
        results = []
        for f in findings:
            rule_id = f["cve_id"] or f["id"]
            rules.append({
                "id": rule_id,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "fullDescription": {"text": f["description"] or ""},
                "help": {"text": f["remediation"] or ""},
                "properties": {"security-severity": str(f["cvss_score"] or ""), "severity": f["severity"]},
            })
            results.append({
                "ruleId": rule_id,
                "level": "error" if f["severity"] in {"critical", "high"} else "warning",
                "message": {"text": f"{f['title']} ({f['severity']})"},
                "properties": f,
            })
        payload = {"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": [{"tool": {"driver": {"name": "AuditFabric", "rules": rules}}, "results": results}]}
        return StreamingResponse(
            io.BytesIO(json.dumps(payload, ensure_ascii=False, indent=2).encode("utf-8")),
            media_type="application/sarif+json",
            headers={"Content-Disposition": f'attachment; filename="auditfabric_findings_{safe_name}.sarif"'},
        )

    md = [f"# Hallazgos - {project.name}", ""]
    for f in findings:
        md += [
            f"## {f['title']}",
            f"- Severidad: {f['severity']}",
            f"- Estado: {f['status']}",
            f"- CVSS: {f['cvss_score'] or '-'}",
            f"- CVE: {f['cve_id'] or '-'}",
            "",
            "### Descripción",
            f["description"] or "-",
            "",
            "### Evidencia",
            f"- Fuente: {f['evidence_source'] or '-'}",
            f"- Tipo: {f['evidence_type'] or '-'}",
            f"- Limitacion: {f['evidence_limitation'] or '-'}",
            "",
            f["evidence"] or "-",
            "",
            "### Remediación",
            f["remediation"] or "-",
            "",
        ]
    return StreamingResponse(
        io.BytesIO("\n".join(md).encode("utf-8")),
        media_type="text/markdown",
        headers={"Content-Disposition": f'attachment; filename="auditfabric_findings_{safe_name}.md"'},
    )
