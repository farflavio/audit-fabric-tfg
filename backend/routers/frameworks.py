"""
Router de Frameworks de Seguridad
Mapea hallazgos a MITRE ATT&CK, NIST CSF, CIS Controls v8, ISO 27001, OWASP Top 10
y genera análisis táctico + cadena de ataque con IA
"""

import json
import re
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import StreamingResponse
from pydantic import BaseModel
from typing import Optional, List
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from auth import get_current_user, get_project_for_user, User
from database import get_db
from models import Vulnerability, Project
from routers.ai_router import get_ai_config, complete_text

router = APIRouter()

# ─── Base de conocimiento de frameworks ──────────────────────

FRAMEWORKS_KB = {
    "mitre": {
        "name": "MITRE ATT&CK",
        "url": "https://attack.mitre.org",
        "description": "Framework de tácticas y técnicas de adversarios reales",
        "tactics": {
            "TA0001": "Initial Access",
            "TA0002": "Execution",
            "TA0003": "Persistence",
            "TA0004": "Privilege Escalation",
            "TA0005": "Defense Evasion",
            "TA0006": "Credential Access",
            "TA0007": "Discovery",
            "TA0008": "Lateral Movement",
            "TA0009": "Collection",
            "TA0010": "Exfiltration",
            "TA0011": "Command and Control",
            "TA0040": "Impact",
        }
    },
    "nist_csf": {
        "name": "NIST CSF 2.0",
        "url": "https://www.nist.gov/cyberframework",
        "description": "Framework de ciberseguridad del NIST para gestión de riesgos",
        "functions": {
            "GV": "Govern — Establecer y monitorear estrategia de riesgo",
            "ID": "Identify — Comprender activos, riesgos y vulnerabilidades",
            "PR": "Protect — Implementar salvaguardas",
            "DE": "Detect — Identificar ocurrencias de eventos",
            "RS": "Respond — Actuar ante incidentes detectados",
            "RC": "Recover — Restaurar capacidades afectadas",
        }
    },
    "cis": {
        "name": "CIS Controls v8",
        "url": "https://www.cisecurity.org/controls",
        "description": "18 controles críticos de seguridad priorizados",
        "controls": {
            "CIS-01": "Inventario y Control de Activos de Empresa",
            "CIS-02": "Inventario y Control de Activos de Software",
            "CIS-03": "Protección de Datos",
            "CIS-04": "Configuración Segura de Activos y Software",
            "CIS-05": "Gestión de Cuentas",
            "CIS-06": "Gestión de Control de Acceso",
            "CIS-07": "Gestión Continua de Vulnerabilidades",
            "CIS-08": "Gestión de Registros de Auditoría",
            "CIS-09": "Protección de Email y Navegador Web",
            "CIS-10": "Defensas contra Malware",
            "CIS-11": "Recuperación de Datos",
            "CIS-12": "Gestión de Infraestructura de Red",
            "CIS-13": "Monitoreo y Defensa de Red",
            "CIS-14": "Conciencia y Entrenamiento de Seguridad",
            "CIS-15": "Gestión de Proveedores de Servicios",
            "CIS-16": "Seguridad de Aplicaciones",
            "CIS-17": "Gestión de Respuesta a Incidentes",
            "CIS-18": "Pruebas de Penetración",
        }
    },
    "iso27001": {
        "name": "ISO/IEC 27001:2022",
        "url": "https://www.iso.org/standard/27001",
        "description": "Estándar internacional de gestión de seguridad de la información",
        "controls": {
            "A.5":  "Controles Organizacionales",
            "A.5.1": "Políticas de seguridad de la información",
            "A.5.2": "Roles y responsabilidades de seguridad",
            "A.5.7": "Inteligencia de amenazas",
            "A.5.9": "Inventario de información y activos asociados",
            "A.5.15": "Control de acceso",
            "A.5.18": "Derechos de acceso",
            "A.5.19": "Seguridad en relaciones con proveedores",
            "A.5.23": "Seguridad para el uso de servicios cloud",
            "A.5.24": "Planificación y preparación para incidentes",
            "A.5.25": "Evaluación y decisión sobre eventos de seguridad",
            "A.5.26": "Respuesta a incidentes de seguridad",
            "A.5.27": "Aprendizaje de incidentes de seguridad",
            "A.5.28": "Recolección de evidencia",
            "A.6":  "Controles de Personas",
            "A.6.3": "Concientización y capacitación en seguridad",
            "A.6.8": "Reporte de eventos de seguridad",
            "A.7":  "Controles Físicos",
            "A.7.4": "Monitoreo de seguridad física",
            "A.8":  "Controles Tecnológicos",
            "A.8.1": "Dispositivos endpoint de usuario",
            "A.8.2": "Derechos de acceso privilegiado",
            "A.8.5": "Autenticación segura",
            "A.8.8": "Gestión de vulnerabilidades técnicas",
            "A.8.9": "Gestión de configuración",
            "A.8.20": "Seguridad de redes",
            "A.8.15": "Registro de eventos",
            "A.8.16": "Actividades de monitoreo",
            "A.8.24": "Uso de criptografía",
            "A.8.23": "Filtrado web",
            "A.8.25": "Ciclo de vida de desarrollo seguro",
            "A.8.28": "Codificación segura",
            "A.5.29": "Seguridad de la información durante interrupción",
            "A.5.30": "Preparación de TIC para continuidad del negocio",
        }
    },
    "owasp": {
        "name": "OWASP Top 10 2021",
        "url": "https://owasp.org/Top10",
        "description": "10 riesgos de seguridad más críticos en aplicaciones web",
        "categories": {
            "A01": "Broken Access Control",
            "A02": "Cryptographic Failures",
            "A03": "Injection",
            "A04": "Insecure Design",
            "A05": "Security Misconfiguration",
            "A06": "Vulnerable and Outdated Components",
            "A07": "Identification and Authentication Failures",
            "A08": "Software and Data Integrity Failures",
            "A09": "Security Logging and Monitoring Failures",
            "A10": "Server-Side Request Forgery (SSRF)",
        }
    },
    "pci_dss": {
        "name": "PCI DSS v4.0",
        "url": "https://www.pcisecuritystandards.org",
        "description": "Estándar de seguridad para datos de tarjetas de pago",
        "requirements": {
            "REQ-01": "Instalar y mantener controles de seguridad de red",
            "REQ-02": "Aplicar configuraciones seguras a todos los componentes del sistema",
            "REQ-03": "Proteger los datos de cuenta almacenados",
            "REQ-04": "Proteger los datos del titular durante la transmisión",
            "REQ-05": "Proteger todos los sistemas contra malware",
            "REQ-06": "Desarrollar y mantener sistemas y software seguros",
            "REQ-07": "Restringir el acceso a componentes del sistema",
            "REQ-08": "Identificar usuarios y autenticar el acceso",
            "REQ-09": "Restringir el acceso físico a datos del titular",
            "REQ-10": "Registrar y monitorear todo acceso a recursos",
            "REQ-11": "Probar la seguridad de sistemas y redes regularmente",
            "REQ-12": "Apoyar la seguridad de la información con políticas",
        }
    }
}

# Mapeo automático: severidad/tipo → frameworks
VULN_MAPPINGS = {
    "sql_injection": {
        "mitre": [{"id": "T1190", "tactic": "TA0001", "name": "Exploit Public-Facing Application"}],
        "nist_csf": ["ID.RA", "PR.IP", "DE.CM"],
        "cis": ["CIS-16", "CIS-07"],
        "iso27001": ["A.8.28", "A.8.25"],
        "owasp": ["A03"],
        "pci_dss": ["REQ-06"],
    },
    "xss": {
        "mitre": [{"id": "T1059.007", "tactic": "TA0002", "name": "JavaScript Execution"}],
        "nist_csf": ["PR.IP", "DE.CM"],
        "cis": ["CIS-16"],
        "iso27001": ["A.8.28"],
        "owasp": ["A03"],
        "pci_dss": ["REQ-06"],
    },
    "open_port": {
        "mitre": [{"id": "T1046", "tactic": "TA0007", "name": "Network Service Discovery"}],
        "nist_csf": ["ID.AM", "PR.AC"],
        "cis": ["CIS-12", "CIS-04"],
        "iso27001": ["A.8.20", "A.8.9"],
        "pci_dss": ["REQ-01"],
    },
    "weak_credentials": {
        "mitre": [{"id": "T1110", "tactic": "TA0006", "name": "Brute Force"}],
        "nist_csf": ["PR.AC", "DE.CM"],
        "cis": ["CIS-05", "CIS-06"],
        "iso27001": ["A.5", "A.8"],
        "owasp": ["A07"],
        "pci_dss": ["REQ-08"],
    },
    "ssl_weakness": {
        "mitre": [{"id": "T1557", "tactic": "TA0008", "name": "Adversary-in-the-Middle"}],
        "nist_csf": ["PR.DS", "PR.IP"],
        "cis": ["CIS-03", "CIS-04"],
        "iso27001": ["A.8.20"],
        "owasp": ["A02"],
        "pci_dss": ["REQ-04"],
    },
    "missing_patch": {
        "mitre": [{"id": "T1190", "tactic": "TA0001", "name": "Exploit Public-Facing Application"}],
        "nist_csf": ["ID.RA", "PR.IP"],
        "cis": ["CIS-07", "CIS-02"],
        "iso27001": ["A.8.8"],
        "pci_dss": ["REQ-06"],
    },
    "information_disclosure": {
        "mitre": [{"id": "T1592", "tactic": "TA0043", "name": "Gather Victim Host Information"}],
        "nist_csf": ["ID.AM", "PR.DS"],
        "cis": ["CIS-03", "CIS-04"],
        "iso27001": ["A.8.9"],
        "owasp": ["A05"],
        "pci_dss": ["REQ-03"],
    },
    "default": {
        "mitre": [{"id": "T1078", "tactic": "TA0001", "name": "Valid Accounts"}],
        "nist_csf": ["ID.RA", "PR.IP"],
        "cis": ["CIS-07", "CIS-04"],
        "iso27001": ["A.8.8"],
        "pci_dss": ["REQ-06"],
    }
}


# ─── Schemas ─────────────────────────────────────────────────

class FrameworkInfoRequest(BaseModel):
    framework: str   # mitre | nist_csf | cis | iso27001 | owasp | pci_dss | all

class MappingRequest(BaseModel):
    vuln_type: str        # sql_injection | xss | open_port | weak_credentials | ssl_weakness | missing_patch | etc.
    title: Optional[str] = ""
    description: Optional[str] = ""

class TacticalAnalysisRequest(BaseModel):
    scan_results: dict    # resultados crudos de cualquier herramienta
    tool: str             # nmap | nuclei | subfinder | web-recon | etc.
    target: str
    project_name: Optional[str] = ""

class AttackChainRequest(BaseModel):
    findings: List[dict]  # lista de hallazgos
    target: str
    context: Optional[str] = ""

class ProjectFrameworkRequest(BaseModel):
    project_id: str
    framework: str = "cis"


# ─── Endpoints ───────────────────────────────────────────────

@router.get("/info/{framework}")
async def get_framework_info(
    framework: str,
    current_user: User = Depends(get_current_user),
):
    """Devuelve información completa de un framework."""
    if framework == "all":
        return FRAMEWORKS_KB
    if framework not in FRAMEWORKS_KB:
        raise HTTPException(404, f"Framework '{framework}' no encontrado. Disponibles: {list(FRAMEWORKS_KB.keys())}")
    return FRAMEWORKS_KB[framework]


@router.post("/map")
async def map_to_frameworks(
    data: MappingRequest,
    current_user: User = Depends(get_current_user),
):
    """Mapea un tipo de vulnerabilidad a todos los frameworks."""
    # Buscar mapping exacto o usar default
    mapping = VULN_MAPPINGS.get(data.vuln_type, VULN_MAPPINGS["default"])

    # Enriquecer con nombres de los frameworks
    result = {
        "vuln_type": data.vuln_type,
        "title": data.title,
        "frameworks": {}
    }

    if "mitre" in mapping:
        result["frameworks"]["mitre"] = {
            "name": "MITRE ATT&CK",
            "techniques": mapping["mitre"],
            "url": f"https://attack.mitre.org/techniques/{mapping['mitre'][0]['id'].replace('.', '/')}/" if mapping["mitre"] else ""
        }

    if "nist_csf" in mapping:
        nist_detail = []
        for fn in mapping["nist_csf"]:
            prefix = fn[:2]
            func_name = FRAMEWORKS_KB["nist_csf"]["functions"].get(prefix, fn)
            nist_detail.append({"code": fn, "function": func_name})
        result["frameworks"]["nist_csf"] = {"name": "NIST CSF 2.0", "categories": nist_detail}

    if "cis" in mapping:
        cis_detail = []
        for ctrl in mapping["cis"]:
            cis_detail.append({"control": ctrl, "name": FRAMEWORKS_KB["cis"]["controls"].get(ctrl, ctrl)})
        result["frameworks"]["cis"] = {"name": "CIS Controls v8", "controls": cis_detail}

    if "iso27001" in mapping:
        iso_detail = []
        for ctrl in mapping["iso27001"]:
            iso_detail.append({"control": ctrl, "name": FRAMEWORKS_KB["iso27001"]["controls"].get(ctrl, ctrl)})
        result["frameworks"]["iso27001"] = {"name": "ISO/IEC 27001:2022", "controls": iso_detail}

    if "owasp" in mapping:
        owasp_detail = []
        for cat in mapping["owasp"]:
            owasp_detail.append({"category": cat, "name": FRAMEWORKS_KB["owasp"]["categories"].get(cat, cat)})
        result["frameworks"]["owasp"] = {"name": "OWASP Top 10 2021", "categories": owasp_detail}

    if "pci_dss" in mapping:
        pci_detail = []
        for req in mapping["pci_dss"]:
            pci_detail.append({"requirement": req, "name": FRAMEWORKS_KB["pci_dss"]["requirements"].get(req, req)})
        result["frameworks"]["pci_dss"] = {"name": "PCI DSS v4.0", "requirements": pci_detail}

    return result


@router.post("/tactical-analysis")
async def tactical_analysis(
    data: TacticalAnalysisRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Analiza resultados de un scan y sugiere técnicas, cadena de ataque y próximos pasos."""
    config = await get_ai_config(db)
    if config["provider"] == "local_free":
        # Sin IA, devolvemos análisis básico basado en reglas
        return _basic_tactical_analysis(data)

    prompt = f"""Sos un experto en ciberseguridad ofensiva analizando resultados de un pentest.

Herramienta ejecutada: {data.tool}
Target: {data.target}
{f'Proyecto: {data.project_name}' if data.project_name else ''}

Resultados del scan:
{str(data.scan_results)[:3000]}

Generá un análisis táctico completo en JSON con EXACTAMENTE esta estructura:
{{
  "summary": "Resumen en 2-3 oraciones de los hallazgos",
  "risk_level": "critical|high|medium|low",
  "attack_surface": ["vector1", "vector2"],
  "mitre_techniques": [
    {{"id": "T1234", "name": "Nombre técnica", "tactic": "Táctica", "relevance": "Por qué aplica"}}
  ],
  "attack_chain": [
    {{"step": 1, "phase": "Reconocimiento", "action": "Qué haría un atacante", "tool": "herramienta sugerida", "mitre": "T1234"}}
  ],
  "next_steps": [
    {{"priority": "high|medium|low", "action": "Próximo paso de pentest recomendado", "rationale": "Por qué"}}
  ],
  "framework_highlights": {{
    "nist_csf": "Función NIST más afectada y por qué",
    "cis": "Control CIS más relevante",
    "iso27001": "Control ISO más relevante",
    "owasp": "Categoría OWASP si aplica"
  }},
  "defensive_gaps": ["Brecha defensiva 1", "Brecha defensiva 2"],
  "recommendations": ["Recomendación técnica concreta 1", "Recomendación 2"]
}}

Respondé SOLO con el JSON, sin texto adicional."""

    try:
        text = await complete_text(
            config,
            "Sos un experto en ciberseguridad ofensiva y análisis táctico. Respondé SOLO con JSON válido.",
            [{"role": "user", "content": prompt}],
            max_tokens=2000,
        )
        text = text.strip()
        # Limpiar posibles backticks
        if text.startswith("```"):
            text = text.split("```")[1]
            if text.startswith("json"):
                text = text[4:]
        return {"status": "ok", "ai_powered": True, "analysis": json.loads(text)}
    except Exception as e:
        return _basic_tactical_analysis(data)


def _basic_tactical_analysis(data) -> dict:
    """Análisis básico sin IA basado en reglas."""
    results = data.scan_results
    tool = data.tool
    findings = []
    techniques = []
    chain = []

    if tool == "nmap":
        hosts = results.get("hosts", [])
        for host in hosts:
            for port in host.get("ports", []):
                svc = port.get("service", "")
                p = port.get("port", "")
                if svc in ["ssh", "ftp", "telnet"]:
                    techniques.append({"id": "T1110", "name": "Brute Force", "tactic": "Credential Access"})
                    findings.append(f"Servicio {svc} en puerto {p} — candidato a brute force")
                if svc in ["http", "https"]:
                    techniques.append({"id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"})
                    findings.append(f"Servicio web en puerto {p} — analizar con web recon")
                if svc == "smb" or p in ["445", "139"]:
                    techniques.append({"id": "T1021.002", "name": "SMB/Windows Admin Shares", "tactic": "Lateral Movement"})
                    findings.append(f"SMB expuesto — ejecutar enum4linux")

        chain = [
            {"step": 1, "phase": "Reconocimiento", "action": "Identificar servicios expuestos", "tool": "nmap", "mitre": "T1046"},
            {"step": 2, "phase": "Enumeración", "action": "Obtener versiones y banners", "tool": "httpx / nc", "mitre": "T1592"},
            {"step": 3, "phase": "Explotación", "action": "Intentar vulnerabilidades conocidas en servicios", "tool": "nuclei / searchsploit", "mitre": "T1190"},
        ]

    return {
        "status": "ok",
        "ai_powered": False,
        "analysis": {
            "summary": f"Análisis de resultados de {tool} sobre {data.target}. {len(findings)} hallazgos relevantes.",
            "risk_level": "medium",
            "attack_surface": findings[:5],
            "mitre_techniques": techniques[:5],
            "attack_chain": chain,
            "next_steps": [
                {"priority": "high", "action": "Ejecutar nuclei sobre servicios web detectados", "rationale": "Alta probabilidad de CVEs conocidos"},
                {"priority": "medium", "action": "Banner grabbing en todos los puertos abiertos", "rationale": "Identificar versiones exactas"},
                {"priority": "low", "action": "Ejecutar enum4linux si hay SMB", "rationale": "Enumeración de usuarios y shares"},
            ],
            "framework_highlights": {
                "nist_csf": "ID.RA — Evaluación de riesgos: activos expuestos identificados",
                "cis": "CIS-07 — Gestión Continua de Vulnerabilidades",
                "iso27001": "A.8.8 — Gestión de vulnerabilidades técnicas",
                "owasp": "A05 — Security Misconfiguration (si hay servicios mal configurados)"
            },
            "defensive_gaps": [
                "Superficie de ataque expuesta sin segmentación",
                "Posibles servicios sin parchear",
            ],
            "recommendations": [
                "Implementar firewall perimetral con reglas de mínimo privilegio",
                "Actualizar todos los servicios detectados",
                "Habilitar autenticación multifactor en servicios remotos",
            ]
        }
    }


def _framework_entries(framework: str) -> dict:
    fw = FRAMEWORKS_KB.get(framework)
    if not fw:
        raise HTTPException(404, f"Framework '{framework}' no encontrado")
    return fw.get("tactics") or fw.get("functions") or fw.get("controls") or fw.get("categories") or fw.get("requirements") or {}


def infer_vuln_type(vuln: dict) -> str:
    text = f"{vuln.get('title','')} {vuln.get('description','')} {vuln.get('proof','')} {vuln.get('cve_id','')}".lower()
    if any(x in text for x in ["sql injection", "sqli", "sqlmap"]):
        return "sql_injection"
    if any(x in text for x in ["xss", "cross site", "cross-site"]):
        return "xss"
    if any(x in text for x in ["credenciales", "credential", "brute force", "hydra", "password"]):
        return "weak_credentials"
    if any(x in text for x in ["ssl", "tls", "cipher", "certificate", "certificado"]):
        return "ssl_weakness"
    if re.search(r"\bCVE-\d{4}-\d{4,7}\b", text, re.I) or any(x in text for x in ["outdated", "vulnerable", "patch"]):
        return "missing_patch"
    if any(x in text for x in ["information disclosure", "divulg", "leak", "exposición de información"]):
        return "information_disclosure"
    if any(x in text for x in ["puerto", "port", "servicio", "smb", "rdp", "ssh", "http"]):
        return "open_port"
    return "default"


def compliance_for_findings(framework: str, findings: List[dict]) -> dict:
    entries = _framework_entries(framework)
    applicable = {}
    evidence_by_control = {}

    for finding in findings:
        vtype = infer_vuln_type(finding)
        mapping = VULN_MAPPINGS.get(vtype, VULN_MAPPINGS["default"])
        mapped = mapping.get(framework, [])
        for item in mapped:
            code = item.get("id") if isinstance(item, dict) else item
            if not code:
                continue
            applicable[code] = entries.get(code, code)
            evidence_by_control.setdefault(code, []).append({
                "title": finding.get("title"),
                "severity": finding.get("severity"),
                "cve_id": finding.get("cve_id"),
                "status": finding.get("status"),
                "vuln_type": vtype,
            })

    non_compliant = []
    partially_compliant = []
    for code, name in applicable.items():
        evidence = evidence_by_control.get(code, [])
        open_findings = [e for e in evidence if e.get("status") not in {"resolved", "accepted"}]
        highest = "info"
        order = ["critical", "high", "medium", "low", "info"]
        for ev in evidence:
            sev = ev.get("severity") or "info"
            if sev in order and order.index(sev) < order.index(highest):
                highest = sev
        target = non_compliant if any(e.get("severity") in {"critical", "high"} for e in open_findings) else partially_compliant
        target.append({
            "code": code,
            "name": name,
            "status": "no_cumple" if target is non_compliant else "parcial",
            "highest_severity": highest,
            "findings": evidence[:10],
            "recommendation": "Cerrar o aceptar formalmente los hallazgos asociados, documentar evidencia de control y programar retest.",
        })

    compliant = [
        {"code": code, "name": name, "status": "sin_hallazgos_asociados"}
        for code, name in entries.items()
        if code not in applicable
    ]

    return {
        "framework": framework,
        "framework_name": FRAMEWORKS_KB[framework]["name"],
        "summary": {
            "controls_total": len(entries),
            "non_compliant": len(non_compliant),
            "partially_compliant": len(partially_compliant),
            "without_findings": len(compliant),
            "findings_analyzed": len(findings),
        },
        "non_compliant": non_compliant,
        "partially_compliant": partially_compliant,
        "compliant": compliant,
        "all_controls": [{"code": code, "name": name} for code, name in entries.items()],
    }


@router.get("/project/{project_id}/compliance")
async def project_compliance(
    project_id: str,
    framework: str = "cis",
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await get_project_for_user(db, project_id, current_user)
    if framework == "all":
        frameworks = list(FRAMEWORKS_KB.keys())
    else:
        frameworks = [framework]
    result = await db.execute(select(Vulnerability).where(Vulnerability.project_id == project_id))
    findings = []
    for v in result.scalars().all():
        findings.append({
            "title": v.title,
            "description": v.description,
            "severity": v.severity,
            "cve_id": v.cve_id,
            "cvss_score": float(v.cvss_score) if v.cvss_score else None,
            "status": v.status,
            "proof": v.proof,
            "remediation": v.remediation,
        })
    reports = {fw: compliance_for_findings(fw, findings) for fw in frameworks}
    return {"project_id": project_id, "frameworks": reports}



class FrameworkPolicyRequest(BaseModel):
    project_id: Optional[str] = None
    framework: str = "cis"
    organization_name: str = "La organización"
    policy_type: str = "vulnerability_management"  # information_security | vulnerability_management | access_control | incident_response | secure_development | data_protection
    maturity: str = "baseline"  # baseline | intermediate | advanced
    document_owner: Optional[str] = "Seguridad de la Información"
    approver: Optional[str] = "Dirección / Comité de Riesgo"
    review_frequency: Optional[str] = "Anual o ante cambios significativos"
    effective_date: Optional[str] = None
    selected_controls: Optional[List[str]] = None
    policy_mode: str = "recommended"  # recommended | selective
    include_argentina_data_law: bool = False
    industry: Optional[str] = None
    country: Optional[str] = None
    organization_size: Optional[str] = None
    locations: Optional[str] = None
    critical_processes: Optional[str] = None
    information_types: Optional[str] = None
    technology_environment: Optional[str] = None
    cloud_services: Optional[str] = None
    third_parties: Optional[str] = None
    regulatory_requirements: Optional[str] = None
    security_contact: Optional[str] = None
    risk_appetite: Optional[str] = None
    exclusions: Optional[str] = None
    remote_work: bool = True
    include_public_version: bool = True
    website: Optional[str] = None
    privacy_contact: Optional[str] = None
    public_security_contact: Optional[str] = None


POLICY_TEMPLATES = {
    "information_security": {
        "title": "Política de Seguridad de la Información",
        "purpose": "Establecer el marco general de gobierno, responsabilidades, controles mínimos y mejora continua para proteger la información de la organización.",
        "controls": {"cis": [f"CIS-{i:02d}" for i in range(1,19)], "iso27001": list(FRAMEWORKS_KB["iso27001"]["controls"].keys()), "nist_csf": ["GV", "ID", "PR", "DE", "RS", "RC"], "pci_dss": [f"REQ-{i:02d}" for i in range(1,13)], "owasp": [f"A{i:02d}" for i in range(1,11)], "mitre": ["TA0001","TA0002","TA0003","TA0004","TA0005","TA0006","TA0007","TA0008","TA0009","TA0010","TA0011","TA0040"]},
        "sections": [
            "Definición de alcance, activos, información crítica y responsabilidades",
            "Gestión de riesgos de seguridad de la información",
            "Control de acceso, autenticación y privilegios",
            "Protección de datos, clasificación, retención y eliminación",
            "Gestión de vulnerabilidades, configuración segura y parches",
            "Monitoreo, registro, respuesta a incidentes y continuidad",
            "Concientización, cumplimiento, auditoría y mejora continua",
        ],
        "scope_examples": ["Información corporativa", "Sistemas y aplicaciones", "Usuarios internos y terceros", "Infraestructura cloud/on-premise", "Procesos críticos de negocio"],
    },
    "vulnerability_management": {
        "title": "Política de Gestión de Vulnerabilidades",
        "purpose": "Establecer un proceso repetible para identificar, priorizar, remediar y verificar vulnerabilidades técnicas.",
        "controls": {"cis": ["CIS-07"], "iso27001": ["A.8.8"], "nist_csf": ["ID.RA", "PR.IP"], "pci_dss": ["REQ-06", "REQ-11"], "owasp": ["A05", "A06"]},
        "sections": [
            "Inventario de activos dentro del alcance",
            "Ejecución periódica de análisis autorizados",
            "Priorización por severidad, exposición, criticidad e impacto de negocio",
            "Asignación de responsables y vencimientos",
            "Retest y cierre con evidencia",
            "Aceptación formal de riesgo cuando no sea posible remediar",
        ],
        "scope_examples": ["Activos externos e internos", "Aplicaciones web", "Infraestructura cloud/on-premise", "Terceros dentro del alcance"],
    },
    "access_control": {
        "title": "Política de Control de Acceso",
        "purpose": "Reducir exposición por credenciales débiles, accesos excesivos y ausencia de autenticación fuerte.",
        "controls": {"cis": ["CIS-05", "CIS-06"], "iso27001": ["A.5", "A.8"], "nist_csf": ["PR.AA"], "pci_dss": ["REQ-07", "REQ-08"], "owasp": ["A01", "A07"]},
        "sections": ["Principio de mínimo privilegio", "MFA para accesos críticos", "Revisión periódica de cuentas", "Gestión de altas/bajas/cambios", "Monitoreo de accesos anómalos"],
        "scope_examples": ["Usuarios internos", "Cuentas privilegiadas", "Accesos remotos", "Aplicaciones críticas", "Terceros con acceso"],
    },
    "incident_response": {
        "title": "Política de Respuesta a Incidentes",
        "purpose": "Definir roles, criterios de escalamiento, contención, erradicación, recuperación y lecciones aprendidas.",
        "controls": {"cis": ["CIS-17"], "iso27001": ["A.5.24", "A.5.25", "A.5.26"], "nist_csf": ["RS", "RC"], "pci_dss": ["REQ-12"]},
        "sections": ["Clasificación de incidentes", "Canales de comunicación", "Contención y preservación de evidencia", "Notificación interna/externa", "Post-mortem y acciones correctivas"],
        "scope_examples": ["Eventos de seguridad", "Sistemas críticos", "Datos sensibles", "Proveedores involucrados", "Canales de comunicación"],
    },
    "secure_development": {
        "title": "Política de Desarrollo Seguro",
        "purpose": "Integrar controles de seguridad en el ciclo de vida de software y reducir defectos explotables.",
        "controls": {"cis": ["CIS-16"], "iso27001": ["A.8.25", "A.8.28"], "nist_csf": ["PR.PS"], "pci_dss": ["REQ-06"], "owasp": ["A03", "A04", "A08"]},
        "sections": ["Revisión de diseño", "SAST/DAST y dependencias", "Gestión de secretos", "Code review", "Validación antes de producción"],
        "scope_examples": ["Repositorios", "Pipelines CI/CD", "Aplicaciones propias", "APIs", "Dependencias de terceros"],
    },
    "data_protection": {
        "title": "Política de Protección de Datos",
        "purpose": "Proteger datos sensibles durante almacenamiento, transmisión, procesamiento y eliminación.",
        "controls": {"cis": ["CIS-03"], "iso27001": ["A.5", "A.8"], "nist_csf": ["PR.DS"], "pci_dss": ["REQ-03", "REQ-04"], "owasp": ["A02"]},
        "sections": ["Clasificación de datos", "Cifrado en tránsito y reposo", "Retención y eliminación", "Acceso a datos sensibles", "Monitoreo de exfiltración"],
        "scope_examples": ["Datos personales", "Información confidencial", "Backups", "Bases de datos", "Transferencias de información"],
    },
}


POLICY_TYPE_LABELS = {
    "information_security": "Seguridad de la Información",
    "vulnerability_management": "Gestión de Vulnerabilidades",
    "access_control": "Control de Acceso",
    "incident_response": "Respuesta a Incidentes",
    "secure_development": "Desarrollo Seguro",
    "data_protection": "Protección de Datos",
}

MATURITY_PROFILES = {
    "baseline": {
        "label": "Base",
        "intent": "Definir reglas mínimas, responsables, evidencia obligatoria y ciclos de revisión.",
        "sla": {"critical": "15 días", "high": "30 días", "medium": "60 días", "low": "90 días"},
        "cadence": "Revisión mensual de hallazgos críticos/altos y revisión trimestral del cumplimiento.",
    },
    "intermediate": {
        "label": "Intermedio",
        "intent": "Operar con métricas, priorización por riesgo y trazabilidad por proyecto/activo.",
        "sla": {"critical": "7 días", "high": "15 días", "medium": "45 días", "low": "90 días"},
        "cadence": "Comité mensual de riesgo, retest obligatorio y seguimiento semanal de críticos.",
    },
    "advanced": {
        "label": "Avanzado",
        "intent": "Integrar automatización, mejora continua, testing recurrente y control ejecutivo.",
        "sla": {"critical": "72 horas", "high": "7 días", "medium": "30 días", "low": "60 días"},
        "cadence": "Monitoreo continuo, revisión ejecutiva mensual y auditoría semestral de efectividad.",
    },
}


def _today_iso() -> str:
    return datetime.now(timezone.utc).date().isoformat()


def _severity_summary(findings: List[dict]) -> dict:
    summary = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0, "open": 0, "accepted": 0, "resolved": 0}
    for finding in findings:
        sev = (finding.get("severity") or "info").lower()
        status = (finding.get("status") or "open").lower()
        summary[sev if sev in summary else "info"] += 1
        if status in {"resolved", "closed"}:
            summary["resolved"] += 1
        elif status == "accepted":
            summary["accepted"] += 1
        else:
            summary["open"] += 1
    return summary


def _policy_markdown(
    data: FrameworkPolicyRequest,
    tpl: dict,
    fw_name: str,
    controls: List[str],
    project: Optional[Project],
    findings: List[dict],
    compliance: Optional[dict],
) -> str:
    org = data.organization_name.strip() or "La organización"
    maturity = MATURITY_PROFILES.get(data.maturity, MATURITY_PROFILES["baseline"])
    effective = data.effective_date or _today_iso()
    project_name = project.name if project else "Alcance corporativo general"
    project_scope = project.scope if project and project.scope else "Pendiente de completar por la organización."
    findings_summary = _severity_summary(findings)
    entries = _framework_entries(data.framework)
    selected = controls
    mapped_controls = compliance.get("all_controls", []) if compliance else [{"code": c, "name": entries.get(c, c)} for c in selected]
    non_compliant = compliance.get("non_compliant", []) if compliance else []
    partially = compliance.get("partially_compliant", []) if compliance else []
    value=lambda v,default: str(v).strip() if v and str(v).strip() else default

    lines = [
        f"# {tpl['title']}",
        "",
        "| Campo | Valor |",
        "| --- | --- |",
        f"| Organización | {org} |",
        f"| Actividad / industria | {value(data.industry, 'Actividad general; completar por la organización')} |",
        f"| País / jurisdicción | {value(data.country, 'Jurisdicción principal pendiente de definir')} |",
        f"| Tamaño organizacional | {value(data.organization_size, 'Pendiente de definir')} |",
        f"| Sedes y ubicaciones | {value(data.locations, 'Oficinas, datacenters y ubicaciones remotas dentro del alcance')} |",
        f"| Framework de referencia | {fw_name} |",
        f"| Tipo de documento | Política corporativa |",
        f"| Madurez objetivo | {maturity['label']} |",
        f"| Alcance/proyecto | {project_name} |",
        f"| Dueño del documento | {data.document_owner or 'Seguridad de la Información'} |",
        f"| Aprobador | {data.approver or 'Dirección / Comité de Riesgo'} |",
        f"| Fecha de vigencia | {effective} |",
        f"| Frecuencia de revisión | {data.review_frequency or 'Anual o ante cambios significativos'} |",
        "",
        "## 1. Resumen ejecutivo",
        f"Esta política establece los requisitos mínimos para {POLICY_TYPE_LABELS.get(data.policy_type, data.policy_type).lower()} en {org}. "
        f"El documento se alinea a {fw_name} y debe utilizarse junto con los análisis, hallazgos, evidencias y mapa de riesgo registrados en AuditFabric.",
        "",
        "## 2. Propósito",
        tpl["purpose"],
        "",
        "## 3. Alcance",
        f"Aplica al alcance definido como: **{project_scope}**",
        f"Procesos críticos: **{value(data.critical_processes, 'operación, administración, atención a clientes y procesos tecnológicos críticos')}**.",
        f"Tipos de información: **{value(data.information_types, 'información pública, interna, confidencial, datos personales, credenciales y registros operativos')}**.",
        f"Entorno tecnológico: **{value(data.technology_environment, 'endpoints, servidores, redes, aplicaciones, bases de datos y servicios tecnológicos')}**.",
        f"Servicios cloud: **{value(data.cloud_services, 'servicios cloud contratados o administrados por la organización')}**.",
        f"Terceros relevantes: **{value(data.third_parties, 'proveedores, contratistas y socios con acceso a información o servicios')}**.",
        f"Exclusiones declaradas: **{value(data.exclusions, 'ninguna; toda exclusión deberá justificarse y aprobarse')}**.",
        "",
        "Incluye, como mínimo:",
    ]
    lines += [f"- {item}." for item in tpl.get("scope_examples", [])]
    lines += [
        "",
        "## 4. Objetivo de madurez",
        maturity["intent"],
        "",
        "## 5. Alineación con controles",
        f"Controles principales seleccionados: {', '.join(selected) if selected else 'deben definirse controles aplicables durante la revisión'}",
        "",
        "| Control | Descripción | Estado por análisis | Evidencia esperada |",
        "| --- | --- | --- | --- |",
    ]
    status_by_code = {c["code"]: "No cumple" for c in non_compliant}
    status_by_code.update({c["code"]: "Parcial" for c in partially})
    for ctrl in mapped_controls[:24]:
        code = ctrl.get("code") or ctrl.get("control") or ctrl.get("requirement") or "N/A"
        name = ctrl.get("name") or ctrl.get("function") or code
        guide = _control_implementation(data.framework, code, name)
        lines.append(f"| {code} | {name} | {status_by_code.get(code, 'Sin hallazgos asociados / pendiente de evidencia')} | {'; '.join(guide['evidence_expected'][:3])} |")

    lines += [
        "",
        "## 6. Requisitos de la política",
    ]
    for idx, item in enumerate(tpl["sections"], 1):
        lines.append(f"{idx}. {item}.")

    lines += ["", "## 6.2 Implementación de los controles seleccionados"]
    for code in selected:
        name = entries.get(code, code)
        guide = _control_implementation(data.framework, code, name)
        lines += [
            "",
            f"### {code} — {name}",
            f"**Objetivo:** {guide['objective']}",
            "",
            "**Cómo implementarlo:**",
            *[f"{idx}. {step}." for idx, step in enumerate(guide['implementation_steps'], 1)],
            "",
            f"**Responsables recomendados:** {', '.join(guide['roles'])}.",
            f"**Frecuencia:** {guide['cadence']}",
            f"**Evidencia de cumplimiento:** {', '.join(guide['evidence_expected'])}.",
            f"**Indicadores:** {', '.join(guide['metrics'])}.",
        ]

    if data.policy_type == "information_security":
        lines += [
            "",
            "# Parte II. Política corporativa integral",
            "",
            "## 7. Principios y objetivos de seguridad",
            "La organización protegerá la confidencialidad, integridad, disponibilidad, autenticidad y trazabilidad de la información mediante controles proporcionales al riesgo. Seguridad debe integrarse en decisiones, proyectos, contrataciones, cambios tecnológicos y relaciones con terceros.",
            f"El apetito de riesgo declarado es: **{value(data.risk_appetite, 'bajo para pérdida de datos, accesos no autorizados e indisponibilidad de procesos críticos; toda excepción requiere aceptación formal')}**.",
            "Objetivos mínimos: prevenir accesos indebidos; mantener servicios críticos; detectar eventos oportunamente; responder y recuperar; cumplir obligaciones; conservar evidencia; y mejorar continuamente.",
            "",
            "## 8. Gobierno, autoridad y segregación de funciones",
            f"La política será propiedad de **{data.document_owner or 'Seguridad de la Información'}**, aprobada por **{data.approver or 'Dirección / Comité de Riesgo'}** y coordinada con Legal, Recursos Humanos, Tecnología, Continuidad, Auditoría y responsables de negocio.",
            f"Contacto de seguridad: **{value(data.security_contact, 'canal interno de Seguridad de la Información pendiente de publicar')}**.",
            "Las funciones de solicitud, autorización, implementación y revisión deberán segregarse cuando el riesgo lo requiera. Dirección asignará recursos, resolverá riesgos residuales y exigirá métricas.",
            "",
            "## 9. Gestión de riesgos",
            "Se mantendrá un proceso documentado para identificar activos, amenazas, vulnerabilidades, probabilidad, impacto, propietarios y tratamiento. Los riesgos se revisarán al menos anualmente y ante incidentes, cambios relevantes, adquisiciones o nuevos proveedores.",
            "Los tratamientos permitidos son reducir, evitar, transferir o aceptar. La aceptación deberá incluir justificación, controles compensatorios, responsable y vencimiento.",
            "",
            "## 10. Inventario, propiedad y uso aceptable",
            "Todo activo de información, software, hardware, servicio cloud, repositorio, cuenta y soporte debe inventariarse, clasificarse y tener propietario. Los usuarios utilizarán los activos exclusivamente para fines autorizados, protegerán credenciales y reportarán pérdida, uso indebido o comportamiento anómalo.",
            "Los activos deberán devolverse o revocarse al finalizar la relación laboral o contractual.",
            "",
            "## 11. Clasificación y manejo de información",
            "La información se clasificará como Pública, Interna, Confidencial o Restringida. El propietario definirá acceso, etiquetado, transmisión, almacenamiento, copia, retención y eliminación.",
            "La información Confidencial o Restringida deberá cifrarse al transmitirse por redes no confiables y protegerse en reposo cuando el riesgo lo justifique. Su envío a destinatarios externos requerirá autorización y canal aprobado.",
            "",
            "## 12. Personas, incorporación y desvinculación",
            "La organización aplicará verificaciones proporcionales al rol, acuerdos de confidencialidad, capacitación inicial y periódica, y obligaciones disciplinarias conocidas.",
            "Altas, cambios y bajas deberán notificarse oportunamente. En la desvinculación se revocarán accesos, recuperarán activos, transferirá información de trabajo y recordarán obligaciones posteriores.",
            "",
            "## 13. Identidad y control de acceso",
            "Todo acceso será individual, autorizado, trazable y basado en necesidad de negocio, mínimo privilegio y segregación. Se prohíben cuentas compartidas salvo excepción técnica aprobada y monitoreada.",
            "MFA será obligatorio para privilegios, acceso remoto, correo, servicios cloud y sistemas críticos. Los privilegios se revisarán al menos trimestralmente y los restantes accesos al menos semestralmente.",
            "Credenciales, secretos y llaves no se almacenarán en texto plano ni en código fuente; deberán administrarse mediante mecanismos aprobados.",
            "",
            "## 14. Seguridad física y ambiental",
            "Áreas sensibles tendrán perímetros, control de ingreso, registro de visitantes, protección contra amenazas ambientales y reglas de escritorio/pantalla limpia. Equipos fuera de instalaciones deberán protegerse contra pérdida, robo y observación.",
            "Los soportes se custodiarán, transportarán y destruirán de manera verificable según su clasificación.",
            "",
            "## 15. Operaciones, configuración y cambios",
            "Se definirán configuraciones seguras, separación de ambientes, gestión de capacidad, protección antimalware y procedimientos operativos. Todo cambio relevante tendrá solicitud, evaluación de riesgo, aprobación, prueba, rollback y evidencia.",
            "Los sistemas fuera de soporte deberán reemplazarse, aislarse o contar con excepción y controles compensatorios.",
            "",
            "## 16. Vulnerabilidades y parches",
            "Los activos serán analizados con frecuencia proporcional a criticidad y exposición. Las vulnerabilidades se priorizarán por severidad técnica, explotación, criticidad e impacto de negocio.",
            f"Los plazos máximos serán: críticas {maturity['sla']['critical']}, altas {maturity['sla']['high']}, medias {maturity['sla']['medium']} y bajas {maturity['sla']['low']}. El cierre requerirá evidencia o retest.",
            "",
            "## 17. Redes, comunicaciones y trabajo remoto",
            "Las redes se segmentarán según confianza y criticidad; se documentarán flujos, servicios expuestos y reglas de filtrado. Los accesos administrativos usarán canales seguros y redes de gestión.",
            f"Trabajo remoto: **{'permitido bajo controles corporativos' if data.remote_work else 'no autorizado salvo excepción formal'}**. Cuando se permita, requerirá dispositivo administrado, MFA, cifrado, canal seguro, actualización y reporte inmediato de incidentes.",
            "",
            "## 18. Criptografía y gestión de claves",
            "Se utilizarán algoritmos, protocolos y longitudes vigentes. Las claves tendrán propietario, ciclo de vida, respaldo cuando corresponda, rotación, revocación, almacenamiento seguro y acceso restringido. Se prohíben protocolos obsoletos o certificados no administrados.",
            "",
            "## 19. Registro, monitoreo y privacidad",
            "Se registrarán autenticaciones, privilegios, cambios, accesos a datos sensibles, eventos de seguridad y acciones administrativas. Los relojes se sincronizarán y los registros se protegerán contra alteración.",
            "La retención se definirá por riesgo, operación y obligación legal. El monitoreo respetará privacidad, proporcionalidad y autorización.",
            "",
            "## 20. Desarrollo, adquisición y cambios de sistemas",
            "Los requisitos de seguridad se definirán desde el diseño. Se aplicarán revisión de arquitectura, código, dependencias, secretos, pruebas SAST/DAST y validación antes de producción según criticidad.",
            "Los datos productivos no se usarán en pruebas salvo autorización y protección equivalente. Las vulnerabilidades de aplicaciones se corregirán antes de liberar cuando excedan el riesgo aceptado.",
            "",
            "## 21. Proveedores y cadena de suministro",
            f"Terceros alcanzados: **{value(data.third_parties, 'todos los proveedores con acceso a información, sistemas o instalaciones')}**.",
            "Antes de contratar se evaluará riesgo; los contratos incluirán confidencialidad, controles, incidentes, subcontratación, continuidad, auditoría, devolución/eliminación de datos y finalización. El desempeño y la evidencia se revisarán periódicamente.",
            "",
            "## 22. Respuesta a incidentes",
            "Todo evento debe reportarse por el canal definido. Seguridad clasificará, preservará evidencia, contendrá, erradicará, recuperará y documentará decisiones. Se definirán severidades, responsables, escalamiento y comunicaciones.",
            "Legal y Compliance evaluarán notificaciones regulatorias, contractuales y a titulares. Los incidentes significativos tendrán revisión posterior y acciones correctivas verificables.",
            "",
            "## 23. Continuidad, respaldo y recuperación",
            f"Procesos prioritarios: **{value(data.critical_processes, 'procesos definidos por el análisis de impacto de negocio')}**.",
            "Se establecerán RTO/RPO, backups protegidos, copias aisladas cuando corresponda, responsables y procedimientos de recuperación. Las restauraciones y planes de continuidad se probarán periódicamente y después de cambios importantes.",
            "",
            "## 24. Privacidad, retención y eliminación",
            f"Obligaciones declaradas: **{value(data.regulatory_requirements, 'legislación de datos personales, contratos y regulaciones aplicables pendientes de confirmar por Legal/Compliance')}**.",
            "Los datos se recolectarán para fines legítimos, se minimizarán, conservarán por plazos aprobados y eliminarán de forma segura. Transferencias y tratamientos de terceros deberán evaluarse y documentarse.",
            "",
            "## 25. Cumplimiento, auditoría y sanciones",
            "El cumplimiento será obligatorio para personal y terceros. Auditoría podrá revisar controles y evidencias con independencia. Los incumplimientos se tratarán conforme a normas laborales, contractuales y legales, respetando debido proceso.",
            "",
            "## 26. Excepciones, comunicación y vigencia",
            "Toda excepción deberá describir alcance, motivo, riesgo, controles compensatorios, propietario, aprobación y vencimiento. La política se comunicará, estará disponible a las partes pertinentes y será revisada según la frecuencia definida o ante cambios significativos.",
        ]

    if data.include_argentina_data_law:
        lines += [
            "",
            "## 6.1 Referencia legal argentina sobre protección de datos personales",
            "Cuando la política alcance datos personales tratados en Argentina o datos de titulares ubicados en Argentina, deberá considerarse la Ley 25.326 de Protección de los Datos Personales, sus normas reglamentarias y los criterios de la autoridad de aplicación competente.",
            "",
            "La organización deberá asegurar, según corresponda al tratamiento realizado:",
            "- Base legítima, finalidad determinada y proporcionalidad del tratamiento.",
            "- Medidas técnicas y organizativas para preservar confidencialidad, integridad y disponibilidad.",
            "- Gestión de derechos de titulares de datos personales.",
            "- Control de transferencias, terceros y encargados de tratamiento.",
            "- Registro de incidentes, evaluación de impacto cuando aplique y conservación de evidencia.",
            "",
            "Esta referencia no reemplaza revisión legal especializada; debe ser validada por Legal/Compliance antes de su aprobación formal.",
        ]

    lines += [
        "",
        "## 7. Roles y responsabilidades",
        "| Rol | Responsabilidad |",
        "| --- | --- |",
        "| Dirección / Comité de Riesgo | Aprobar la política, priorizar recursos y aceptar riesgos residuales. |",
        "| Seguridad de la Información | Definir criterios, validar evidencia, monitorear cumplimiento y reportar desvíos. |",
        "| Owners técnicos | Implementar controles, remediar hallazgos y conservar evidencia operativa. |",
        "| Auditoría / Compliance | Revisar trazabilidad, efectividad y cumplimiento contra el framework elegido. |",
        "| Proveedores | Cumplir requisitos contractuales y entregar evidencia cuando estén dentro del alcance. |",
        "",
        "## 8. SLAs mínimos",
        "| Severidad | Plazo máximo de remediación |",
        "| --- | --- |",
        f"| Crítica | {maturity['sla']['critical']} |",
        f"| Alta | {maturity['sla']['high']} |",
        f"| Media | {maturity['sla']['medium']} |",
        f"| Baja | {maturity['sla']['low']} |",
        "",
        "## 9. Evidencia obligatoria",
        "- Alcance autorizado y fecha de ejecución.",
        "- Herramienta, procedimiento o control ejecutado.",
        "- Resultado técnico con captura, log, ticket o referencia verificable.",
        "- Responsable asignado y fecha objetivo.",
        "- Evidencia de remediación, retest o aceptación formal del riesgo.",
        "",
        "## 10. Integración con análisis de AuditFabric",
        f"Hallazgos asociados al proyecto: {len(findings)}. Abiertos: {findings_summary['open']}. Aceptados: {findings_summary['accepted']}. Resueltos: {findings_summary['resolved']}.",
        "",
        "| Severidad | Cantidad |",
        "| --- | ---: |",
        f"| Crítica | {findings_summary['critical']} |",
        f"| Alta | {findings_summary['high']} |",
        f"| Media | {findings_summary['medium']} |",
        f"| Baja | {findings_summary['low']} |",
        f"| Informativa | {findings_summary['info']} |",
        "",
        "Los hallazgos críticos y altos deben revisarse contra esta política, asignarse a responsables y cerrarse con evidencia o aceptación formal.",
        "",
        "## 11. Excepciones y aceptación de riesgo",
        "Toda excepción debe incluir justificación de negocio, impacto, responsable, controles compensatorios, fecha de expiración y aprobación de Dirección o Comité de Riesgo.",
        "",
        "## 12. Métricas de seguimiento",
        "- Porcentaje de activos cubiertos por controles aplicables.",
        "- Porcentaje de hallazgos cerrados dentro de SLA.",
        "- Tiempo medio de remediación.",
        "- Cantidad de excepciones vigentes y vencidas.",
        "- Controles sin evidencia actualizada.",
        "",
        "## 13. Revisión y mejora continua",
        f"{maturity['cadence']} La política se actualizará ante cambios regulatorios, incidentes, nuevas exposiciones o cambios significativos de arquitectura.",
        "",
        "## 14. Registro de aprobación",
        "| Nombre | Rol | Decisión | Fecha | Firma/Referencia |",
        "| --- | --- | --- | --- | --- |",
        "|  | Dueño del documento |  |  |  |",
        "|  | Aprobador |  |  |  |",
        "",
        "## Anexo A. Controles con brechas detectadas",
    ]
    if non_compliant or partially:
        for ctrl in (non_compliant + partially)[:20]:
            lines.append(f"- **{ctrl['code']} - {ctrl['name']}**: {ctrl.get('status', 'pendiente')}. Recomendación: {ctrl.get('recommendation', 'Definir plan de acción y evidencia.')}")
    else:
        lines.append("- No hay brechas asociadas automáticamente al proyecto o no se seleccionó un proyecto. Completar evaluación de cumplimiento para evidenciar estado real.")

    return "\n".join(lines)

def _public_policy_markdown(data: FrameworkPolicyRequest, fw_name: str) -> str:
    org=data.organization_name.strip() or 'La organización'; contact=data.public_security_contact or data.security_contact or 'canal oficial de contacto'; privacy=data.privacy_contact or 'canal de privacidad de la organización'
    return "\n".join([
        f"# Declaración Pública de Seguridad y Privacidad — {org}","",
        "## 1. Compromiso",f"{org} protege la información de clientes, personal, proveedores y demás partes interesadas mediante un programa de seguridad basado en riesgo y alineado con {fw_name}.","",
        "## 2. Alcance",f"Esta declaración se aplica a los servicios, canales digitales y procesos ofrecidos por {org}. Sitio de referencia: {data.website or 'pendiente de publicar'}.","",
        "## 3. Principios","- Privacidad y seguridad desde el diseño.","- Acceso por necesidad de negocio y mínimo privilegio.","- Protección proporcional a la sensibilidad de la información.","- Monitoreo, respuesta a incidentes y mejora continua.","- Evaluación de proveedores que procesan información.","",
        "## 4. Datos personales y transparencia",f"La organización informará qué datos recolecta, para qué los utiliza, con quién los comparte, cuánto tiempo los conserva y cómo ejercer derechos. Contacto de privacidad: {privacy}.","",
        "## 5. Medidas generales","Se aplican controles organizacionales y técnicos sobre identidades, dispositivos, configuraciones, vulnerabilidades, cifrado, registros, desarrollo, respaldos, continuidad y proveedores. Por seguridad, esta versión pública no expone arquitectura, configuraciones, herramientas, vulnerabilidades ni procedimientos internos.","",
        "## 6. Reporte de seguridad",f"Las vulnerabilidades o incidentes potenciales pueden comunicarse de buena fe a: {contact}. No deberán realizarse pruebas intrusivas sin autorización escrita.","",
        "## 7. Incidentes y continuidad","Los eventos se evalúan, contienen, investigan y documentan. Cuando corresponda, se realizan comunicaciones a personas afectadas, clientes, autoridades u otras partes conforme a obligaciones aplicables.","",
        "## 8. Vigencia y contacto",f"Esta declaración se revisa {data.review_frequency or 'anualmente o ante cambios significativos'}. Fecha de vigencia: {data.effective_date or _today_iso()}.","",
        "Documento público sanitizado. La política corporativa interna y los procedimientos operativos tienen acceso restringido."
    ])


def _control_implementation(framework: str, code: str, name: str) -> dict:
    lower = f"{code} {name}".lower()
    if any(x in lower for x in ["vulnerab", "cis-07", "a.8.8", "req-06"]):
        steps = ["Mantener inventario de activos", "Ejecutar análisis periódicos autorizados", "Priorizar por riesgo", "Asignar owner y SLA", "Ejecutar retest y documentar evidencia"]
        evidence = ["Listado de activos", "Resultados de scans", "Mapa de calor", "Tickets de remediación", "Evidencia de retest"]
    elif any(x in lower for x in ["access", "cuenta", "autentic", "cis-05", "cis-06", "req-08"]):
        steps = ["Inventariar cuentas", "Aplicar MFA", "Eliminar cuentas huérfanas", "Revisar privilegios", "Monitorear autenticación"]
        evidence = ["Listado de cuentas", "Política MFA", "Revisión de accesos", "Logs de autenticación", "Excepciones aprobadas"]
    elif any(x in lower for x in ["network", "red", "cis-12", "a.8.20", "req-01"]):
        steps = ["Mapear segmentos", "Definir flujos permitidos", "Reducir exposición", "Monitorear cambios", "Validar reglas con scans controlados"]
        evidence = ["Diagrama de red", "Reglas firewall", "Resultados Exposure Discovery", "Cambios aprobados", "Logs perimetrales"]
    elif any(x in lower for x in ["logging", "monitor", "registro", "detect", "cis-08", "cis-13", "req-10"]):
        steps = ["Definir eventos críticos", "Centralizar logs", "Crear alertas", "Probar detecciones", "Revisar cobertura"]
        evidence = ["Fuentes de logs", "Reglas SIEM", "Alertas de prueba", "Casos de uso", "Reporte de cobertura"]
    elif any(x in lower for x in ["application", "desarrollo", "codificación", "owasp", "cis-16", "a.8.28"]):
        steps = ["Definir estándar de desarrollo seguro", "Ejecutar SAST/DAST", "Revisar dependencias", "Gestionar secretos", "Validar fixes antes de release"]
        evidence = ["Resultados SAST/DAST", "SBOM/dependencias", "Pull requests", "Gitleaks", "Retest de vulnerabilidades"]
    else:
        steps = ["Asignar owner del control", "Definir alcance", "Implementar procedimiento", "Recolectar evidencia", "Revisar periódicamente"]
        evidence = ["Procedimiento aprobado", "Responsable asignado", "Evidencia operativa", "Excepciones", "Revisión periódica"]
    return {
        "code": code,
        "name": name,
        "objective": f"Aplicar {code} para reducir riesgo asociado a {name}.",
        "implementation_steps": steps,
        "evidence_expected": evidence,
        "roles": ["Owner del activo", "Seguridad", "Infraestructura/Aplicaciones", "Auditoría"],
        "cadence": "Mensual para controles operativos; trimestral para revisión de efectividad; inmediato ante hallazgos críticos.",
        "metrics": ["% hallazgos cerrados en SLA", "cantidad de excepciones", "cobertura de activos", "tiempo medio de remediación"],
    }


@router.get("/guide/{framework}")
async def framework_guide(framework: str, current_user: User = Depends(get_current_user)):
    entries = _framework_entries(framework)
    fw = FRAMEWORKS_KB.get(framework)
    return {
        "framework": framework,
        "name": fw["name"],
        "description": fw["description"],
        "how_to_use": [
            "Seleccionar el framework según obligación regulatoria o necesidad operativa.",
            "Identificar controles aplicables al alcance del proyecto.",
            "Cruzar controles con hallazgos y activos existentes.",
            "Asignar responsables, evidencia esperada y frecuencia de revisión.",
            "Generar políticas y procedimientos base, luego adaptarlos al contexto de la empresa.",
        ],
        "controls": [_control_implementation(framework, code, name) for code, name in entries.items()],
    }


@router.post("/policy")
async def generate_policy(
    data: FrameworkPolicyRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if data.framework not in FRAMEWORKS_KB:
        raise HTTPException(404, f"Framework '{data.framework}' no encontrado")
    if data.policy_mode not in {"recommended", "selective"}:
        raise HTTPException(400, "Modo de política inválido")
    if data.project_id:
        project = await get_project_for_user(db, data.project_id, current_user)
        result = await db.execute(select(Vulnerability).where(Vulnerability.project_id == data.project_id))
        findings = []
        for v in result.scalars().all():
            findings.append({
                "title": v.title,
                "description": v.description,
                "severity": v.severity,
                "cve_id": v.cve_id,
                "cvss_score": float(v.cvss_score) if v.cvss_score else None,
                "status": v.status,
                "proof": v.proof,
                "remediation": v.remediation,
                "risk_score": float(v.risk_score) if v.risk_score else None,
                "risk_level": v.risk_level,
                "remediation_owner": v.remediation_owner,
                "due_date": str(v.due_date) if v.due_date else None,
            })
        compliance = compliance_for_findings(data.framework, findings)
    else:
        project = None
        findings = []
        compliance = None
    tpl = POLICY_TEMPLATES.get(data.policy_type, POLICY_TEMPLATES["vulnerability_management"])
    suggested_controls = tpl["controls"].get(data.framework, [])
    controls = suggested_controls if data.policy_mode == "recommended" else (data.selected_controls or [])
    if data.policy_mode == "selective" and not controls:
        raise HTTPException(400, "Seleccioná al menos un control para la política selectiva")
    fw_name = FRAMEWORKS_KB.get(data.framework, {}).get("name", data.framework)
    title = f"{tpl['title']} - {data.organization_name}"
    markdown = _policy_markdown(data, tpl, fw_name, controls, project, findings, compliance)
    public_markdown = _public_policy_markdown(data,fw_name) if data.include_public_version and data.policy_type=='information_security' else None
    maturity = MATURITY_PROFILES.get(data.maturity, MATURITY_PROFILES["baseline"])
    finding_summary = _severity_summary(findings)
    return {
        "title": title,
        "framework": data.framework,
        "framework_name": fw_name,
        "policy_type": data.policy_type,
        "policy_type_label": POLICY_TYPE_LABELS.get(data.policy_type, data.policy_type),
        "controls": controls,
        "policy_mode": data.policy_mode,
        "policy_mode_label": "Recomendada por AuditFabric" if data.policy_mode == "recommended" else "Selectiva por controles",
        "suggested_controls": suggested_controls,
        "include_argentina_data_law": data.include_argentina_data_law,
        "maturity": data.maturity,
        "maturity_label": maturity["label"],
        "document_owner": data.document_owner,
        "approver": data.approver,
        "effective_date": data.effective_date or _today_iso(),
        "project": {
            "id": str(project.id),
            "name": project.name,
            "client": project.client,
            "scope": project.scope,
        } if project else None,
        "analysis_alignment": {
            "findings_total": len(findings),
            "severity_summary": finding_summary,
            "compliance_summary": compliance.get("summary") if compliance else None,
            "non_compliant_controls": compliance.get("non_compliant", [])[:10] if compliance else [],
            "partially_compliant_controls": compliance.get("partially_compliant", [])[:10] if compliance else [],
        },
        "markdown": markdown,
        "public_markdown": public_markdown,
        "public_title": f"Declaración Pública de Seguridad y Privacidad - {data.organization_name}" if public_markdown else None,
        "filename": re.sub(r"[^a-zA-Z0-9_-]+", "-", f"{title}-{data.framework}").strip("-").lower() + ".md",
        "next_steps": [
            "Completar datos de aprobación, responsables y firmas internas.",
            "Revisar lenguaje con Legal/Compliance si aplica a la industria.",
            "Cruzar la política con hallazgos abiertos, mapa de calor y controles sin evidencia.",
            "Publicar la versión aprobada, comunicarla a los equipos y registrar la próxima revisión.",
        ],
        "option_help": {
            "project_id": "Si se selecciona un proyecto, el documento incorpora hallazgos y controles afectados por el análisis.",
            "framework": "Define el marco de referencia y los controles que se citan en la política.",
            "policy_type": "Define el proceso corporativo que se documenta: vulnerabilidades, accesos, incidentes, desarrollo o datos.",
            "maturity": "Ajusta exigencia, SLAs, cadencia de revisión y nivel de control esperado.",
            "selected_controls": "Permite incluir todos los controles propuestos o solo los controles seleccionados para el documento.",
            "include_argentina_data_law": "Agrega una sección de referencia a Ley 25.326 cuando la política alcance datos personales en Argentina.",
        },
    }

@router.post("/attack-chain")
async def generate_attack_chain(
    data: AttackChainRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Genera cadena de ataque completa basada en múltiples hallazgos."""
    config = await get_ai_config(db)
    if config["provider"] == "local_free":
        first = data.findings[0] if data.findings else {}
        first_title = str(first.get("title") or first.get("name") or "Superficie expuesta")
        return {
            "status": "ok",
            "provider": config["provider"],
            "chain": {
                "scenario_name": f"Cadena inicial sobre {data.target}",
                "threat_actor_profile": "Atacante oportunista con foco en exposición externa",
                "objective": "Acceso inicial y validación de impacto",
                "total_steps": 4,
                "estimated_time": "4-8 horas",
                "success_probability": "media",
                "chain": [
                    {"step": 1, "phase": "Reconocimiento", "mitre_tactic": "TA0007", "mitre_technique": "T1046", "technique_name": "Network Service Discovery", "action": "Enumerar la superficie publicada", "tool": "nmap/httpx", "artifact": "Scanning y conexiones secuenciales", "detection_opportunity": "Alertas de reconocimiento", "prerequisite": "Target accesible"},
                    {"step": 2, "phase": "Exploitation", "mitre_tactic": "TA0001", "mitre_technique": "T1190", "technique_name": "Exploit Public-Facing Application", "action": f"Validar explotación sobre {first_title}", "tool": "nuclei/manual", "artifact": "Errores HTTP o fallos de autenticación", "detection_opportunity": "WAF y logs de aplicación", "prerequisite": "Servicio identificado"},
                    {"step": 3, "phase": "Credential Access", "mitre_tactic": "TA0006", "mitre_technique": "T1110", "technique_name": "Brute Force", "action": "Validar credenciales débiles si el RoE lo permite", "tool": "hydra/manual", "artifact": "Múltiples fallos auth", "detection_opportunity": "Eventos de login fallido", "prerequisite": "Servicio autenticado"},
                    {"step": 4, "phase": "Actions", "mitre_tactic": "TA0040", "mitre_technique": "T1078", "technique_name": "Valid Accounts", "action": "Consolidar acceso y medir impacto", "tool": "manual", "artifact": "Nuevas sesiones y actividad lateral", "detection_opportunity": "SIEM/UEBA", "prerequisite": "Acceso inicial confirmado"},
                ],
                "impact": {
                    "confidentiality": "high",
                    "integrity": "medium",
                    "availability": "medium",
                    "business_impact": f"Compromiso potencial sobre {data.target}. {str(data.context or '')[:180]}",
                },
                "ioc_examples": ["Scanning HTTP/puertos", "Errores auth repetidos", "Nuevas sesiones anómalas"],
                "detection_rules": ["Detectar enumeración y spraying", "Correlacionar accesos y fallos"],
                "mitigations": ["Reducir exposición", "Aplicar MFA", "Endurecer servicios críticos"],
            },
        }

    prompt = f"""Sos un experto en red teaming. Basándote en los hallazgos de un pentest, generá una cadena de ataque realista.

Target: {data.target}
{f'Contexto: {data.context}' if data.context else ''}

Hallazgos encontrados:
{str(data.findings)[:4000]}

Generá la cadena de ataque completa en JSON:
{{
  "scenario_name": "Nombre del escenario de ataque",
  "threat_actor_profile": "Perfil del atacante simulado",
  "objective": "Objetivo final del atacante",
  "total_steps": N,
  "estimated_time": "X horas/días",
  "success_probability": "X%",
  "chain": [
    {{
      "step": 1,
      "phase": "Reconocimiento|Weaponization|Delivery|Exploitation|Installation|C2|Actions",
      "mitre_tactic": "TA0001",
      "mitre_technique": "T1190",
      "technique_name": "Nombre de la técnica",
      "action": "Descripción de la acción del atacante",
      "tool": "Herramienta usada",
      "artifact": "Evidencia que dejaría",
      "detection_opportunity": "Cómo detectarlo",
      "prerequisite": "Paso anterior requerido"
    }}
  ],
  "impact": {{
    "confidentiality": "high|medium|low",
    "integrity": "high|medium|low",
    "availability": "high|medium|low",
    "business_impact": "Descripción del impacto de negocio"
  }},
  "ioc_examples": ["IOC de ejemplo 1", "IOC 2"],
  "detection_rules": ["Regla SIEM/detección sugerida 1", "Regla 2"],
  "mitigations": ["Mitigación concreta 1", "Mitigación 2"]
}}

    Respondé SOLO con el JSON."""

    try:
        text = await complete_text(
            config,
            "Sos un experto en red teaming y purple teaming. Respondé SOLO con JSON válido.",
            [{"role": "user", "content": prompt}],
            max_tokens=3000,
        )
        import json
        text = text.strip()
        if text.startswith("```"):
            text = "\n".join(text.split("\n")[1:])
        if text.endswith("```"):
            text = "\n".join(text.split("\n")[:-1])
        return {"status": "ok", "chain": json.loads(text), "provider": config["provider"]}
    except Exception as e:
        return {"status": "error", "error": str(e)}
