"""
Router de CVE Lookup + CVSS Calculator
"""
import httpx
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import text
from pydantic import BaseModel

from database import get_db
from auth import get_current_user, User
from routers.vulnerability_intel import nvd_affected_criteria, first_epss_for_cves, intelligence_priority

router = APIRouter()

from routers.exposure_assessment import SoftwareEvidence, assess_php2shell

@router.post("/assess-exposure")
async def assess_exposure(
    evidence: SoftwareEvidence,
    current_user: User = Depends(get_current_user),
):
    """Evaluación no intrusiva basada en inventario; nunca confirma explotación."""
    return assess_php2shell(evidence)




@router.get("/lookup/{cve_id}")
async def lookup_cve(
    cve_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Busca un CVE en NVD (cache local + API)."""
    cve_id = cve_id.upper().strip()
    if not cve_id.startswith("CVE-"):
        cve_id = f"CVE-{cve_id}"

    # Check cache
    cached = await db.execute(
        text("SELECT * FROM cve_lookups WHERE cve_id = :cve_id"), {"cve_id": cve_id}
    )
    row = cached.fetchone()
    if row:
        return dict(zip(cached.keys(), row))

    # Fetch from NVD
    try:
        async with httpx.AsyncClient(timeout=15) as client:
            r = await client.get(
                f"https://services.nvd.nist.gov/rest/json/cves/2.0",
                params={"cveId": cve_id},
                headers={"User-Agent": "AuditFabric/2.0"}
            )
        if r.status_code != 200:
            raise HTTPException(404, f"CVE {cve_id} no encontrado en NVD")

        data = r.json()
        vulns = data.get("vulnerabilities", [])
        if not vulns:
            raise HTTPException(404, f"CVE {cve_id} no encontrado")

        cve_data = vulns[0]["cve"]
        desc = next(
            (d["value"] for d in cve_data.get("descriptions", []) if d["lang"] == "en"),
            "Sin descripción"
        )

        # CVSS
        cvss_v3 = None
        cvss_v2 = None
        severity = "unknown"
        metrics = cve_data.get("metrics", {})
        if metrics.get("cvssMetricV31"):
            m = metrics["cvssMetricV31"][0]["cvssData"]
            cvss_v3 = m.get("baseScore")
            severity = m.get("baseSeverity", "unknown").lower()
        elif metrics.get("cvssMetricV30"):
            m = metrics["cvssMetricV30"][0]["cvssData"]
            cvss_v3 = m.get("baseScore")
            severity = m.get("baseSeverity", "unknown").lower()
        if metrics.get("cvssMetricV2"):
            cvss_v2 = metrics["cvssMetricV2"][0]["cvssData"].get("baseScore")

        refs = [r["url"] for r in cve_data.get("references", [])[:10]]

        # Cache it
        await db.execute(text("""
            INSERT INTO cve_lookups (cve_id, description, cvss_v3, cvss_v2, severity,
                published_date, modified_date, references, data)
            VALUES (:cve_id, :desc, :v3, :v2, :sev, :pub, :mod, :refs, :data)
            ON CONFLICT (cve_id) DO UPDATE SET
                description = EXCLUDED.description,
                cvss_v3 = EXCLUDED.cvss_v3,
                cached_at = NOW()
        """), {
            "cve_id": cve_id, "desc": desc, "v3": cvss_v3, "v2": cvss_v2,
            "sev": severity,
            "pub": cve_data.get("published", "")[:10] or None,
            "mod": cve_data.get("lastModified", "")[:10] or None,
            "refs": refs, "data": str(cve_data)[:5000]
        })
        await db.commit()

        return {
            "cve_id": cve_id,
            "description": desc,
            "cvss_v3": cvss_v3,
            "cvss_v2": cvss_v2,
            "severity": severity,
            "published_date": cve_data.get("published", "")[:10],
            "references": refs,
            "source": "nvd_live"
        }
    except HTTPException:
        raise
    except Exception as e:
        raise HTTPException(500, f"Error consultando NVD: {str(e)}")


@router.post("/cvss-calculate")
async def calculate_cvss(
    data: dict,
    current_user: User = Depends(get_current_user),
):
    """
    Calcula CVSS v3.1 score dado los vectores.
    data: { AV, AC, PR, UI, S, C, I, A }
    """
    # CVSS v3.1 weights
    AV = {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2}
    AC = {"L": 0.77, "H": 0.44}
    PR_U = {"N": 0.85, "L": 0.62, "H": 0.27}  # Unchanged scope
    PR_C = {"N": 0.85, "L": 0.68, "H": 0.50}  # Changed scope
    UI = {"N": 0.85, "R": 0.62}
    CIA = {"N": 0.0, "L": 0.22, "H": 0.56}

    try:
        scope_changed = data.get("S", "U") == "C"
        pr_table = PR_C if scope_changed else PR_U

        av = AV[data.get("AV", "N")]
        ac = AC[data.get("AC", "L")]
        pr = pr_table[data.get("PR", "N")]
        ui = UI[data.get("UI", "N")]
        c  = CIA[data.get("C", "N")]
        i  = CIA[data.get("I", "N")]
        a  = CIA[data.get("A", "N")]

        # ISS
        iss = 1 - (1 - c) * (1 - i) * (1 - a)

        # Impact
        if scope_changed:
            impact = 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        else:
            impact = 6.42 * iss

        # Exploitability
        exploit = 8.22 * av * ac * pr * ui

        if impact <= 0:
            base_score = 0.0
        else:
            if scope_changed:
                raw = min(1.08 * (impact + exploit), 10)
            else:
                raw = min(impact + exploit, 10)
            # Round up to 1 decimal
            import math
            base_score = math.ceil(raw * 10) / 10

        # Severity
        if base_score == 0:     sev = "none"
        elif base_score < 4:    sev = "low"
        elif base_score < 7:    sev = "medium"
        elif base_score < 9:    sev = "high"
        else:                   sev = "critical"

        vector = (f"CVSS:3.1/AV:{data.get('AV','N')}/AC:{data.get('AC','L')}/"
                  f"PR:{data.get('PR','N')}/UI:{data.get('UI','N')}/S:{data.get('S','U')}/"
                  f"C:{data.get('C','N')}/I:{data.get('I','N')}/A:{data.get('A','N')}")

        return {
            "base_score": round(base_score, 1),
            "severity": sev,
            "vector_string": vector,
            "components": {
                "impact_score": round(impact, 2),
                "exploitability_score": round(exploit, 2),
            }
        }
    except KeyError as e:
        raise HTTPException(400, f"Parámetro inválido: {e}")


def _nvd_search_terms(keyword: str) -> list[str]:
    """Progressive search: exact fingerprint then product-only, never target identifiers."""
    import re
    query = re.sub(r"\s+", " ", keyword.strip())
    aliases = {
        "microsoft internet information services": "IIS",
        "microsoft iis httpd": "IIS",
        "apache http server": "Apache HTTP Server",
        "apache httpd": "Apache HTTP Server",
    }
    base = query
    for prefix, normalized in aliases.items():
        if query.lower().startswith(prefix):
            base = normalized + query[len(prefix):]
            break
    # Version numbers and fingerprint noise often do not appear literally in
    # CVE descriptions. Broad second pass is exploratory, not proof of impact.
    broader = re.sub(r"\s+v?\d+(?:[.\-]\d+[a-z0-9]*){0,4}\s*$", "", base, flags=re.I).strip()
    terms = [base]
    if broader and broader.lower() != base.lower():
        terms.append(broader)
    elif query.lower() != base.lower():
        terms.append(query)
    return terms[:2]


@router.get("/search")
async def search_cves(
    keyword: str = Query(...),
    current_user: User = Depends(get_current_user),
):
    """Search CVE candidates by product/version; NVD keyword matching is not CPE verification."""
    import re
    keyword = keyword.strip()
    if not (3 <= len(keyword) <= 90):
        raise HTTPException(422, "Indicá producto y, si es posible, versión (3 a 90 caracteres)")
    if re.search(r"https?://|(?:\d{1,3}\.){3}\d{1,3}|[/\\@]", keyword, re.I):
        raise HTTPException(422, "No enviar IPs, URLs, rutas ni datos internos a NVD")
    # Avoid treating classifications and techniques as product names.
    if re.fullmatch(r"(?:CWE-\d+|OWASP\s+A\d{2}|T\d{4}(?:\.\d{3})?)", keyword, re.I):
        raise HTTPException(422, "CWE, OWASP y ATT&CK son referencias de clasificación; no son productos CVE. Abrí su ficha oficial desde Referencias.")
    search_terms = _nvd_search_terms(keyword)
    try:
        async with httpx.AsyncClient(timeout=20) as client:
            last_data = {}
            query_used = search_terms[0]
            for term in search_terms:
                response = await client.get(
                    "https://services.nvd.nist.gov/rest/json/cves/2.0",
                    params={"keywordSearch": term, "resultsPerPage": 20},
                    headers={"User-Agent": "AuditFabric/2.0"},
                )
                if response.status_code == 429:
                    raise HTTPException(503, "NVD limitó las consultas. No es posible afirmar que no existen CVE.")
                if response.status_code != 200:
                    raise HTTPException(502, "NVD devolvió HTTP " + str(response.status_code))
                data = response.json()
                if not isinstance(data, dict) or not isinstance(data.get("vulnerabilities", []), list):
                    raise HTTPException(502, "La respuesta NVD no es válida")
                last_data = data
                query_used = term
                if data["vulnerabilities"]:
                    break
        results = []
        for item in last_data.get("vulnerabilities", []):
            cve = item["cve"]
            desc = next((d.get("value","") for d in cve.get("descriptions", [])
                         if d.get("lang") == "en"), "")[:350]
            metrics = cve.get("metrics", {})
            cvss = None
            severity = "unknown"
            for group in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30"):
                if metrics.get(group):
                    scoring = metrics[group][0].get("cvssData", {})
                    cvss = scoring.get("baseScore")
                    severity = str(scoring.get("baseSeverity", "unknown")).lower()
                    break
            kev_date = cve.get("cisaExploitAdd")
            kev_known = bool(kev_date)
            results.append({
                "cve_id": cve["id"],
                "description": desc,
                "cvss_v3": cvss,
                "severity": severity,
                "published": cve.get("published", "")[:10],
                "official_url": "https://nvd.nist.gov/vuln/detail/" + cve["id"],
                "source": "NIST NVD",
                "correlation_status": "candidate_unverified",
                "affected_cpe_criteria": nvd_affected_criteria(cve),
                "affected_version_review_required": True,
                "cisa_kev": {
                    "known_exploited": kev_known,
                    "date_added": kev_date,
                    "required_action": cve.get("cisaRequiredAction"),
                    "source": "CISA KEV annotation in NVD",
                    "official_url": "https://www.cisa.gov/known-exploited-vulnerabilities-catalog",
                },
                "epss": None,
                "intelligence_priority": intelligence_priority(kev_known, None),
            })
        # Failure of the secondary intelligence feed must not invalidate
        # the primary NVD response nor invent a zero exploitation score.
        epss = await first_epss_for_cves([record["cve_id"] for record in results])
        for record in results:
            record["epss"] = epss.get(record["cve_id"])
            score = record["epss"]["probability"] if record["epss"] else None
            record["intelligence_priority"] = intelligence_priority(
                record["cisa_kev"]["known_exploited"], score
            )
        return {
            "keyword": keyword,
            "query_used": query_used,
            "search_strategy": "broadened_product" if query_used != search_terms[0] else "fingerprint",
            "total": last_data.get("totalResults", 0),
            "results": results,
            "correlation_status": "unverified_candidates",
            "limitation": "La búsqueda textual, KEV y EPSS no confirma afectación. Comparar el CPE y sus condiciones de versión con el inventario y parches del activo.",
            "sources": ["NIST NVD", "CISA KEV via NVD", "FIRST EPSS"],
        }
    except HTTPException:
        raise
    except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
        raise HTTPException(502, "No fue posible verificar NVD: " + type(exc).__name__)
