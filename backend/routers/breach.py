"""
Router de Inteligencia de Brechas
- HIBP Pwned Passwords (k-anonymity, sin key, sin límite)
- HIBP breached accounts (con API key opcional)
- LeakIX (requiere API key en el header api-key)
- AbuseIPDB (con key gratuita)
"""

import os
import hashlib
import re
import httpx
from typing import Optional
from urllib.parse import quote_plus
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from datetime import datetime, timezone

from database import get_db
from models import BreachQuery, Project
from auth import get_current_user, get_project_for_user, is_admin, User
from routers.settings import get_setting

router = APIRouter()

HIBP_API_KEY = os.getenv("HIBP_API_KEY", "")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
HUDSONROCK_API_KEY = os.getenv("HUDSONROCK_API_KEY", "")
LEAKIX_API_KEY = os.getenv("LEAKIX_API_KEY", "")


# ─── Schemas ─────────────────────────────────────────────────

class BreachRequest(BaseModel):
    project_id: str
    query_type: str   # email | domain | password | ip | url | hash | brand
    query_value: str


# ─── Helpers ─────────────────────────────────────────────────

async def check_pwned_password(password: str) -> dict:
    """
    HIBP Pwned Passwords — k-anonymity
    Envía solo los primeros 5 chars del SHA1, nunca la contraseña completa.
    Sin API key. Sin límite de uso.
    """
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    prefix, suffix = sha1[:5], sha1[5:]

    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            f"https://api.pwnedpasswords.com/range/{prefix}",
            headers={"Add-Padding": "true"}
        )
        resp.raise_for_status()

    count = 0
    for line in resp.text.splitlines():
        parts = line.split(":")
        if len(parts) == 2 and parts[0] == suffix:
            count = int(parts[1])
            break

    return {
        "is_pwned": count > 0,
        "breach_count": count,
        "source": "hibp_pwned_passwords",
        "note": "Verificación k-anónima: la contraseña nunca salió del servidor",
    }


async def check_hibp_email(email: str, api_key: str) -> dict:
    """HIBP breached accounts — requiere API key gratuita"""
    if not api_key:
        return {
            "error": "HIBP_API_KEY no configurada",
            "hint": "Obtené una key gratuita en haveibeenpwned.com/API/Key",
            "source": "hibp",
        }

    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.get(
            f"https://haveibeenpwned.com/api/v3/breachedaccount/{email}",
            params={"truncateResponse": "false"},
            headers={
                "hibp-api-key": api_key,
                "User-Agent": "AuditFabric-onprem",
            },
        )

    if resp.status_code == 404:
        return {"is_pwned": False, "breach_count": 0, "breaches": [], "source": "hibp"}
    if resp.status_code == 401:
        return {"error": "API key de HIBP inválida", "source": "hibp"}
    if resp.status_code == 429:
        return {"error": "Rate limit de HIBP alcanzado, esperá un momento", "source": "hibp"}

    resp.raise_for_status()
    breaches = resp.json()
    return {
        "is_pwned": True,
        "breach_count": len(breaches),
        "breaches": [
            {
                "name": b.get("Name"),
                "domain": b.get("Domain"),
                "breach_date": b.get("BreachDate"),
                "pwn_count": b.get("PwnCount"),
                "data_classes": b.get("DataClasses", []),
                "description": b.get("Description", "")[:200],
            }
            for b in breaches
        ],
        "source": "hibp",
    }


async def check_hibp_domain(domain: str, api_key: str) -> dict:
    """HIBP breaches por dominio"""
    if not api_key:
        return {
            "error": "HIBP_API_KEY no configurada",
            "hint": "Obtené una key gratuita en haveibeenpwned.com/API/Key",
            "source": "hibp",
        }

    async with httpx.AsyncClient(timeout=15) as client:
        resp = await client.get(
            f"https://haveibeenpwned.com/api/v3/breacheddomain/{domain}",
            headers={
                "hibp-api-key": api_key,
                "User-Agent": "AuditFabric-onprem",
            },
        )

    if resp.status_code == 404:
        return {"is_pwned": False, "breach_count": 0, "emails": [], "source": "hibp_domain"}
    if resp.status_code == 401:
        return {"error": "API key de HIBP inválida", "source": "hibp_domain"}

    resp.raise_for_status()
    data = resp.json()
    total_emails = sum(len(v) for v in data.values())
    return {
        "is_pwned": True,
        "breach_count": len(data),
        "total_emails_exposed": total_emails,
        "breaches_with_emails": {k: v[:10] for k, v in list(data.items())[:20]},
        "source": "hibp_domain",
    }


async def check_leakix(query: str, query_type: str, api_key: str) -> dict:
    """
    LeakIX — requiere api-key para consultas al API.
    """
    if not api_key:
        return {
            "error": "LEAKIX_API_KEY no configurada",
            "hint": "LeakIX autentica el API con el header api-key; configurá una clave en el entorno o en settings.",
            "source": "leakix",
        }

    try:
        async with httpx.AsyncClient(timeout=15) as client:
            headers = {
                "Accept": "application/json",
                "api-key": api_key,
            }
            if query_type == "ip":
                resp = await client.get(
                    f"https://leakix.net/host/{query}", headers=headers
                )
            else:
                resp = await client.get(
                    f"https://leakix.net/domain/{query}", headers=headers
                )

        if resp.status_code == 404:
            return {"found": False, "source": "leakix", "services": []}
        if resp.status_code == 401:
            return {
                "error": "API key de LeakIX inválida o sin permisos",
                "source": "leakix",
            }
        if resp.status_code == 429:
            return {
                "error": "LeakIX alcanzó el rate limit, reintentá más tarde",
                "source": "leakix",
            }
        if resp.status_code != 200:
            return {"error": f"LeakIX retornó {resp.status_code}", "source": "leakix"}

        data = resp.json()
        services = data.get("Services", []) or []
        leaks = data.get("Leaks", []) or []

        return {
            "found": len(services) > 0 or len(leaks) > 0,
            "source": "leakix",
            "services_count": len(services),
            "leaks_count": len(leaks),
            "services": [
                {
                    "port": s.get("port"),
                    "transport": s.get("transport"),
                    "protocol": s.get("protocol"),
                    "software": s.get("software", {}).get("name") if s.get("software") else None,
                    "geoip": s.get("geoip", {}).get("country_name") if s.get("geoip") else None,
                    "summary": s.get("summary", "")[:200],
                }
                for s in services[:10]
            ],
            "leaks": [
                {
                    "summary": l.get("summary", "")[:200],
                    "severity": l.get("severity"),
                    "tags": l.get("tags", []),
                }
                for l in leaks[:10]
            ],
        }
    except Exception as e:
        return {"error": str(e), "source": "leakix"}


async def check_abuseipdb(ip: str, api_key: str) -> dict:
    """AbuseIPDB — 50k consultas/día gratis"""
    if not api_key:
        return {
            "error": "ABUSEIPDB_API_KEY no configurada",
            "hint": "Registrate gratis en abuseipdb.com",
            "source": "abuseipdb",
        }

    async with httpx.AsyncClient(timeout=10) as client:
        resp = await client.get(
            "https://api.abuseipdb.com/api/v2/check",
            params={"ipAddress": ip, "maxAgeInDays": 90, "verbose": True},
            headers={"Key": api_key, "Accept": "application/json"},
        )

    if resp.status_code != 200:
        return {"error": f"AbuseIPDB error {resp.status_code}", "source": "abuseipdb"}

    d = resp.json().get("data", {})
    return {
        "source": "abuseipdb",
        "ip": d.get("ipAddress"),
        "is_public": d.get("isPublic"),
        "abuse_confidence_score": d.get("abuseConfidenceScore"),
        "country_code": d.get("countryCode"),
        "isp": d.get("isp"),
        "domain": d.get("domain"),
        "total_reports": d.get("totalReports"),
        "last_reported_at": d.get("lastReportedAt"),
        "is_malicious": d.get("abuseConfidenceScore", 0) > 25,
    }


async def check_urlhaus_host(value: str) -> dict:
    """URLhaus host lookup para dominios/IPs."""
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post("https://urlhaus-api.abuse.ch/v1/host/", data={"host": value})
        data = resp.json()
        found = data.get("query_status") == "ok"
        return {
            "source": "urlhaus",
            "found": found,
            "urls_count": data.get("urls_count", 0),
            "urls": (data.get("urls") or [])[:10],
        }
    except Exception as e:
        return {"source": "urlhaus", "error": str(e)}


async def check_urlhaus_url(value: str) -> dict:
    """URLhaus URL lookup para URLs completas."""
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            resp = await client.post("https://urlhaus-api.abuse.ch/v1/url/", data={"url": value})
        data = resp.json()
        found = data.get("query_status") == "ok"
        return {
            "source": "urlhaus",
            "found": found,
            "url_status": data.get("url_status"),
            "threat": data.get("threat"),
            "tags": data.get("tags", []),
            "payloads": (data.get("payloads") or [])[:10],
        }
    except Exception as e:
        return {"source": "urlhaus", "error": str(e)}


async def check_malwarebazaar_hash(value: str) -> dict:
    """MalwareBazaar lookup por hash."""
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": value})
        data = resp.json()
        found = data.get("query_status") == "ok" and bool(data.get("data"))
        first = (data.get("data") or [{}])[0] if found else {}
        return {
            "source": "malwarebazaar",
            "found": found,
            "sha256_hash": first.get("sha256_hash"),
            "file_name": first.get("file_name"),
            "file_type": first.get("file_type"),
            "signature": first.get("signature"),
            "tags": first.get("tags", []),
            "intelligence": {
                "uploads": first.get("intelligence", {}).get("uploads"),
                "downloads": first.get("intelligence", {}).get("downloads"),
            } if first else {},
        }
    except Exception as e:
        return {"source": "malwarebazaar", "error": str(e)}


async def check_hudsonrock_domain(domain: str, api_key: str) -> dict:
    """Hudson Rock domain overview para exposición en stealer logs."""
    if not api_key:
        return {
            "source": "hudsonrock",
            "error": "HUDSONROCK_API_KEY no configurada",
            "hint": "Configurá una API key de Hudson Rock para consultar exposición en stealer logs",
        }
    try:
        async with httpx.AsyncClient(timeout=25) as client:
            resp = await client.post(
                "https://api.hudsonrock.com/json/v3/search-by-domain/overview",
                json={"domains": [domain]},
                headers={
                    "accept": "application/json",
                    "content-type": "application/json",
                    "api-key": api_key,
                },
            )
        if resp.status_code != 200:
            return {"source": "hudsonrock", "error": f"Hudson Rock retornó {resp.status_code}"}
        data = resp.json()
        entries = data if isinstance(data, list) else data.get("data", data.get("domains", []))
        first = entries[0] if isinstance(entries, list) and entries else (entries if isinstance(entries, dict) else {})
        return {
            "source": "hudsonrock",
            "found": bool(first),
            "overview": first,
        }
    except Exception as e:
        return {"source": "hudsonrock", "error": str(e)}


def normalize_brand_terms(value: str) -> list[str]:
    terms = []
    for raw in re.split(r"[,;\n]+", value):
        term = raw.strip().lower()
        term = re.sub(r"^https?://", "", term)
        term = term.strip(" /")
        if term and term not in terms:
            terms.append(term)
    return terms[:5]


async def check_crtsh_brand(value: str) -> dict:
    """Certificate Transparency lookup en crt.sh para dominios/marcas."""
    terms = normalize_brand_terms(value)
    certificates = []
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            for term in terms[:3]:
                resp = await client.get(
                    "https://crt.sh/",
                    params={"q": f"%{term}%", "output": "json"},
                    headers={"Accept": "application/json"},
                )
                if resp.status_code != 200:
                    continue
                for row in resp.json()[:80]:
                    names = row.get("name_value", "")
                    for name in names.splitlines():
                        clean = name.strip().lower()
                        if clean and clean not in [c["name"] for c in certificates]:
                            certificates.append({
                                "name": clean,
                                "issuer": row.get("issuer_name"),
                                "not_before": row.get("not_before"),
                            })
                    if len(certificates) >= 30:
                        break
        return {
            "source": "crtsh",
            "found": bool(certificates),
            "count": len(certificates),
            "certificates": certificates[:30],
        }
    except Exception as e:
        return {"source": "crtsh", "error": str(e)}


async def check_ransomwhere_brand(value: str) -> dict:
    """Ransomwhere publica víctimas recientes de ransomware sin autenticación."""
    terms = normalize_brand_terms(value)
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            resp = await client.get(
                "https://ransomwhere.org/api/victims",
                headers={"Accept": "application/json"},
            )
        if resp.status_code != 200:
            return {"source": "ransomwhere", "error": f"Ransomwhere retornó {resp.status_code}"}
        data = resp.json()
        matches = []
        for item in data if isinstance(data, list) else []:
            haystack = " ".join(str(item.get(k, "")) for k in ("victim", "name", "domain", "group", "sector")).lower()
            if any(term in haystack for term in terms):
                matches.append({
                    "victim": item.get("victim") or item.get("name"),
                    "group": item.get("group"),
                    "country": item.get("country"),
                    "sector": item.get("sector"),
                    "discovered": item.get("discovered") or item.get("date"),
                })
        return {
            "source": "ransomwhere",
            "found": bool(matches),
            "matches_count": len(matches),
            "matches": matches[:20],
        }
    except Exception as e:
        return {"source": "ransomwhere", "error": str(e)}


async def check_ahmia_brand(value: str) -> dict:
    """Genera pivote verificable en Ahmia, buscador open source de servicios onion."""
    terms = normalize_brand_terms(value)
    query = " OR ".join(terms) if terms else value.strip()
    search_url = f"https://ahmia.fi/search/?q={quote_plus(query)}"
    return {
        "source": "ahmia",
        "found": None,
        "search_url": search_url,
        "note": "Ahmia es open source y permite buscar servicios onion desde clearnet; la revisión final debe abrirse manualmente para validar contexto y falsos positivos.",
    }




def _signal(payload: dict) -> bool:
    if not isinstance(payload, dict):
        return False
    return bool(payload.get("found") or payload.get("is_pwned") or payload.get("is_malicious") or payload.get("breach_count") or payload.get("services_count") or payload.get("leaks_count") or payload.get("urls_count"))


def build_breach_assessment(qtype: str, value: str, result: dict) -> dict:
    score = 0
    signals = []
    sources = []
    next_actions = []
    limitations = []

    def add(points: int, text: str):
        nonlocal score
        score += points
        signals.append(text)

    def src(name: str, payload: dict):
        sources.append({"name": name, "status": "signal" if _signal(payload) else "unavailable" if payload.get("error") else "clear", "error": payload.get("error")})

    if qtype == "password":
        src("HIBP Pwned Passwords", result)
        if result.get("is_pwned"):
            add(55, f"Contraseña expuesta {int(result.get('breach_count') or 0):,} veces")
            next_actions += ["Cambiar contraseña inmediatamente", "Invalidar sesiones", "Buscar reutilización en sistemas autorizados"]
        limitations.append("K-anonymity no identifica cuenta ni origen de la filtración.")
    elif qtype == "email":
        src("HaveIBeenPwned", result)
        count = int(result.get("breach_count") or 0)
        if result.get("is_pwned"):
            add(min(60, 20 + count * 5), f"Email presente en {count} brecha(s)")
            next_actions += ["Revisar MFA", "Forzar rotación si aplica", "Validar accesos recientes"]
        limitations.append("Confirma exposición histórica pública, no compromiso activo por sí solo.")
    elif qtype == "domain":
        for name, key in [("HIBP Domain", "hibp"), ("LeakIX", "leakix"), ("URLhaus", "urlhaus"), ("Hudson Rock", "hudsonrock")]:
            src(name, result.get(key, {}))
        if result.get("hibp", {}).get("is_pwned"):
            add(30, f"Dominio con {result.get('hibp', {}).get('breach_count', 0)} brecha(s) HIBP")
        if result.get("leakix", {}).get("found"):
            add(25, "LeakIX detecta servicios/leaks asociados")
        if result.get("urlhaus", {}).get("found"):
            add(40, "URLhaus asocia URLs maliciosas")
        if result.get("hudsonrock", {}).get("found"):
            add(35, "Hudson Rock indica stealer logs")
        next_actions += ["Correlacionar usuarios activos", "Revisar MFA y accesos", "Validar exposición técnica", "Crear hallazgos con owner"]
        limitations.append("Datos externos pueden ser históricos; validar vigencia y falsos positivos.")
    elif qtype == "ip":
        for name, key in [("LeakIX", "leakix"), ("AbuseIPDB", "abuseipdb"), ("URLhaus", "urlhaus")]:
            src(name, result.get(key, {}))
        abuse = int(result.get("abuseipdb", {}).get("abuse_confidence_score") or 0)
        if abuse:
            add(min(35, max(5, abuse // 2)), f"AbuseIPDB score {abuse}%")
        if result.get("leakix", {}).get("found"):
            add(25, "LeakIX detecta servicios expuestos")
        if result.get("urlhaus", {}).get("found"):
            add(40, "URLhaus asocia malware URLs")
        next_actions += ["Confirmar pertenencia al alcance", "Revisar exposición de servicios", "Contrastar con logs perimetrales"]
        limitations.append("Reputación IP puede depender de hosting compartido, NAT o asignación previa.")
    elif qtype == "url":
        src("URLhaus", result)
        if result.get("found"):
            add(70, "URL encontrada en URLhaus")
            next_actions += ["Bloquear URL/dominio", "Buscar accesos internos", "Preservar evidencia sin descargar payloads"]
    elif qtype == "hash":
        src("MalwareBazaar", result)
        if result.get("found"):
            add(75, f"Hash asociado a malware: {result.get('signature') or result.get('file_type') or 'sin firma'}")
            next_actions += ["Buscar hash en EDR/SIEM", "Bloquear IOC", "Investigar host origen"]
    elif qtype == "brand":
        for name, key in [("Ransomwhere", "ransomwhere"), ("URLhaus", "urlhaus"), ("LeakIX", "leakix"), ("crt.sh", "crtsh"), ("Ahmia", "ahmia")]:
            src(name, result.get(key, {}))
        if result.get("ransomwhere", {}).get("found"):
            add(70, "Coincidencia de ransomware asociable a la marca")
        if result.get("urlhaus", {}).get("found"):
            add(35, "URLhaus registra malware URLs asociables")
        if result.get("leakix", {}).get("found"):
            add(25, "LeakIX registra exposición técnica")
        if result.get("crtsh", {}).get("found"):
            add(5, "crt.sh aporta nombres para inventario")
        next_actions += ["Validar falsos positivos", "Priorizar ransomware/malware", "Crear activos descubiertos"]
        limitations.append("Búsqueda de marca puede producir falsos positivos y requiere revisión humana.")

    score = min(100, max(0, score))
    level = "critical" if score >= 75 else "high" if score >= 50 else "medium" if score >= 25 else "low" if score else "info"
    if not next_actions:
        next_actions = ["Registrar baseline", "Repetir monitoreo periódicamente", "Mantener controles de identidad y exposición"]
    if not limitations:
        limitations = ["Validar vigencia, pertenencia al alcance y falsos positivos antes de escalar."]
    safe_value = "[PASSWORD_HASH_ONLY]" if qtype == "password" else value
    return {
        "risk_score": score,
        "risk_level": level,
        "signals": signals,
        "sources": sources,
        "next_actions": list(dict.fromkeys(next_actions))[:8],
        "limitations": limitations,
        "report_block": f"Consulta: {qtype} / {safe_value}\nRiesgo OSINT: {level} ({score}/100)\nSeñales: {'; '.join(signals) if signals else 'sin señales relevantes'}\nLimitaciones: {'; '.join(limitations)}",
    }

# ─── Endpoints ───────────────────────────────────────────────

@router.post("/query")
async def query_breach(
    data: BreachRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Consulta unificada de brechas. Guarda resultado en DB."""
    await get_project_for_user(db, data.project_id, current_user)
    qtype = data.query_type.lower()
    value = data.query_value.strip()
    hibp_key = await get_setting(db, "hibp_api_key", HIBP_API_KEY)
    abuseipdb_key = await get_setting(db, "abuseipdb_api_key", ABUSEIPDB_API_KEY)
    hudsonrock_key = await get_setting(db, "hudsonrock_api_key", HUDSONROCK_API_KEY)
    leakix_key = await get_setting(db, "leakix_api_key", LEAKIX_API_KEY)

    result = None
    source = "unknown"

    if qtype == "password":
        result = await check_pwned_password(value)
        source = "hibp_pwned_passwords"
    elif qtype == "email":
        result = await check_hibp_email(value, hibp_key)
        source = "hibp"
    elif qtype == "domain":
        hibp_result = await check_hibp_domain(value, hibp_key)
        leakix_result = await check_leakix(value, "domain", leakix_key)
        urlhaus_result = await check_urlhaus_host(value)
        hudsonrock_result = await check_hudsonrock_domain(value, hudsonrock_key)
        result = {"hibp": hibp_result, "leakix": leakix_result, "urlhaus": urlhaus_result, "hudsonrock": hudsonrock_result}
        source = "hibp+leakix+urlhaus+hudsonrock"
    elif qtype == "brand":
        crtsh_result = await check_crtsh_brand(value)
        ransomwhere_result = await check_ransomwhere_brand(value)
        leakix_result = await check_leakix(normalize_brand_terms(value)[0], "domain", leakix_key) if normalize_brand_terms(value) else {}
        urlhaus_result = await check_urlhaus_host(normalize_brand_terms(value)[0]) if normalize_brand_terms(value) else {}
        ahmia_result = await check_ahmia_brand(value)
        result = {
            "crtsh": crtsh_result,
            "ransomwhere": ransomwhere_result,
            "leakix": leakix_result,
            "urlhaus": urlhaus_result,
            "ahmia": ahmia_result,
            "guidance": [
                "Validar si los hallazgos pertenecen realmente a la marca antes de escalar.",
                "Priorizar ransomware/leaks y malware URLs sobre simples certificados CT.",
                "Guardar capturas y URLs de evidencia en el proyecto si se confirma exposición.",
            ],
        }
        source = "crtsh+ransomwhere+leakix+urlhaus+ahmia"
    elif qtype == "ip":
        leakix_result = await check_leakix(value, "ip", leakix_key)
        abuse_result = await check_abuseipdb(value, abuseipdb_key)
        urlhaus_result = await check_urlhaus_host(value)
        result = {"leakix": leakix_result, "abuseipdb": abuse_result, "urlhaus": urlhaus_result}
        source = "leakix+abuseipdb+urlhaus"
    elif qtype == "url":
        result = await check_urlhaus_url(value)
        source = "urlhaus"
    elif qtype == "hash":
        result = await check_malwarebazaar_hash(value)
        source = "malwarebazaar"
    else:
        raise HTTPException(400, "query_type debe ser: email | domain | password | ip | url | hash | brand")

    # Determinar si está comprometido
    is_pwned = False
    breach_count = 0
    if qtype == "password":
        is_pwned = result.get("is_pwned", False)
        breach_count = result.get("breach_count", 0)
    elif qtype == "email":
        is_pwned = result.get("is_pwned", False)
        breach_count = result.get("breach_count", 0)
    elif qtype == "domain":
        is_pwned = result.get("hibp", {}).get("is_pwned", False)
        breach_count = result.get("hibp", {}).get("breach_count", 0)
    elif qtype == "brand":
        is_pwned = bool(
            result.get("ransomwhere", {}).get("found")
            or result.get("urlhaus", {}).get("found")
            or result.get("leakix", {}).get("found")
        )
        breach_count = (
            int(bool(result.get("ransomwhere", {}).get("found")))
            + int(bool(result.get("urlhaus", {}).get("found")))
            + int(bool(result.get("leakix", {}).get("found")))
        )
    elif qtype == "ip":
        is_pwned = result.get("abuseipdb", {}).get("is_malicious", False)
        breach_count = int(bool(result.get("urlhaus", {}).get("found"))) + int(bool(result.get("leakix", {}).get("found")))
    elif qtype == "url":
        is_pwned = result.get("found", False)
        breach_count = len(result.get("payloads", [])) if result.get("found") else 0
    elif qtype == "hash":
        is_pwned = result.get("found", False)
        breach_count = 1 if result.get("found") else 0

    assessment = build_breach_assessment(qtype, value, result)
    if isinstance(result, dict):
        result = {**result, "assessment": assessment}

    # Guardar en DB
    # No guardar la contraseña en claro
    stored_value = "[PASSWORD_HASH_ONLY]" if qtype == "password" else value
    query_record = BreachQuery(
        project_id=data.project_id,
        query_type=qtype,
        query_value=stored_value,
        source=source,
        results=[result],
        breach_count=breach_count,
        is_pwned=is_pwned,
        queried_at=datetime.now(timezone.utc),
    )
    db.add(query_record)
    await db.commit()
    await db.refresh(query_record)

    return {
        "id": str(query_record.id),
        "query_type": qtype,
        "query_value": stored_value,
        "is_pwned": is_pwned,
        "breach_count": breach_count,
        "results": result,
        "assessment": assessment,
        "queried_at": query_record.queried_at.isoformat(),
    }


@router.get("/history")
async def breach_history(
    project_id: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if project_id:
        await get_project_for_user(db, project_id, current_user)
    q = select(BreachQuery).order_by(BreachQuery.queried_at.desc())
    if not is_admin(current_user):
        q = q.where(BreachQuery.project_id.in_(select(Project.id).where(Project.owner_id == current_user.id)))
    if project_id:
        q = q.where(BreachQuery.project_id == project_id)

    result = await db.execute(q)
    records = result.scalars().all()
    return [
        {
            "id": str(r.id),
            "project_id": str(r.project_id),
            "query_type": r.query_type,
            "query_value": r.query_value,
            "source": r.source,
            "is_pwned": r.is_pwned,
            "breach_count": r.breach_count,
            "queried_at": r.queried_at.isoformat() if r.queried_at else None,
        }
        for r in records
    ]


@router.delete("/{query_id}")
async def delete_breach_query(
    query_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(BreachQuery).where(BreachQuery.id == query_id))
    record = result.scalar_one_or_none()
    if not record:
        raise HTTPException(404, "Consulta no encontrada")
    await get_project_for_user(db, str(record.project_id), current_user)
    await db.delete(record)
    await db.commit()
    return {"message": "Eliminado"}
