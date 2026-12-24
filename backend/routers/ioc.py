"""
Router de IOC Manager + Threat Intelligence
"""
import asyncio
import hashlib
from typing import Optional, List
from datetime import datetime, timezone
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, text
from pydantic import BaseModel
import httpx

from database import get_db
from auth import get_current_user, get_project_for_user, is_admin, User
from models import Project
from routers.settings import get_setting

router = APIRouter()

IOC_TYPES = ["ip","domain","hash_md5","hash_sha1","hash_sha256","url","email","cve","yara_rule","sigma_rule"]
TLP_LEVELS = ["white","green","amber","red"]


class IOCCreate(BaseModel):
    project_id: str
    type: str
    value: str
    description: Optional[str] = None
    severity: str = "medium"
    confidence: int = 50
    tags: Optional[List[str]] = None
    source: str = "manual"
    tlp: str = "amber"


class IOCUpdate(BaseModel):
    description: Optional[str] = None
    severity: Optional[str] = None
    confidence: Optional[int] = None
    tags: Optional[List[str]] = None
    is_active: Optional[bool] = None
    tlp: Optional[str] = None


def ioc_dict(r) -> dict:
    return {
        "id": str(r.id), "project_id": str(r.project_id),
        "type": r.type, "value": r.value,
        "description": r.description, "severity": r.severity,
        "confidence": r.confidence, "tags": r.tags,
        "source": r.source, "tlp": r.tlp,
        "is_active": r.is_active,
        "first_seen": r.first_seen.isoformat() if r.first_seen else None,
        "last_seen":  r.last_seen.isoformat() if r.last_seen else None,
    }


@router.get("/")
async def list_iocs(
    project_id: Optional[str] = Query(None),
    ioc_type:   Optional[str] = Query(None),
    severity:   Optional[str] = Query(None),
    search:     Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = "SELECT * FROM iocs WHERE 1=1"
    params = {}
    if project_id:
        await get_project_for_user(db, project_id, current_user)
        q += " AND project_id = :pid"; params["pid"] = project_id
    elif not is_admin(current_user):
        q += " AND project_id IN (SELECT id FROM projects WHERE owner_id = :owner_id)"
        params["owner_id"] = str(current_user.id)
    if ioc_type:   q += " AND type = :type";        params["type"] = ioc_type
    if severity:   q += " AND severity = :sev";     params["sev"] = severity
    if search:     q += " AND value ILIKE :search"; params["search"] = f"%{search}%"
    q += " ORDER BY created_at DESC LIMIT 500"
    result = await db.execute(text(q), params)
    rows = result.fetchall()
    return [dict(zip(result.keys(), row)) for row in rows]


@router.post("/", status_code=201)
async def create_ioc(
    data: IOCCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if data.project_id:
        await get_project_for_user(db, data.project_id, current_user)
    if data.type not in IOC_TYPES:
        raise HTTPException(400, f"Tipo inválido. Usar: {', '.join(IOC_TYPES)}")
    await db.execute(text("""
        INSERT INTO iocs (project_id, type, value, description, severity, confidence, tags, source, tlp)
        VALUES (:pid, :type, :value, :desc, :sev, :conf, :tags, :source, :tlp)
    """), {
        "pid": data.project_id, "type": data.type, "value": data.value,
        "desc": data.description, "sev": data.severity, "conf": data.confidence,
        "tags": data.tags or [], "source": data.source, "tlp": data.tlp
    })
    await db.commit()
    return {"message": "IOC creado"}


@router.delete("/{ioc_id}")
async def delete_ioc(
    ioc_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    access = await db.execute(text("SELECT project_id FROM iocs WHERE id = :id"), {"id": ioc_id})
    row = access.first()
    if not row:
        raise HTTPException(404, "IOC no encontrado")
    if row.project_id:
        await get_project_for_user(db, str(row.project_id), current_user)
    await db.execute(text("DELETE FROM iocs WHERE id = :id"), {"id": ioc_id})
    await db.commit()
    return {"message": "Eliminado"}


@router.post("/lookup/{value}")
async def lookup_ioc(
    value: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Busca un IOC en todos los feeds de threat intelligence gratuitos."""
    results = {}

    async with httpx.AsyncClient(timeout=15) as client:
        # ThreatFox
        try:
            r = await client.post("https://threatfox-api.abuse.ch/api/v1/",
                json={"query": "search_ioc", "search_term": value})
            data = r.json()
            results["threatfox"] = {
                "found": data.get("query_status") == "ok" and data.get("data"),
                "data":  data.get("data", [])[:5] if data.get("data") else []
            }
        except Exception as e:
            results["threatfox"] = {"error": str(e)}

        # URLhaus (para URLs/dominios)
        try:
            r = await client.post("https://urlhaus-api.abuse.ch/v1/host/",
                data={"host": value})
            data = r.json()
            results["urlhaus"] = {
                "found": data.get("query_status") == "ok",
                "urls_count": data.get("urls_count", 0),
                "urls": data.get("urls", [])[:5]
            }
        except Exception as e:
            results["urlhaus"] = {"error": str(e)}

        # Hash lookup via MalwareBazaar
        if len(value) in [32, 40, 64]:  # MD5, SHA1, SHA256
            try:
                r = await client.post("https://mb-api.abuse.ch/api/v1/",
                    data={"query": "get_info", "hash": value})
                data = r.json()
                results["malwarebazaar"] = {
                    "found": data.get("query_status") == "ok",
                    "data":  data.get("data", [{}])[0] if data.get("data") else {}
                }
            except Exception as e:
                results["malwarebazaar"] = {"error": str(e)}

    return {"ioc": value, "results": results}


@router.post("/fetch-feed/{feed_name}")
async def fetch_threat_feed(
    feed_name: str,
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Descarga IOCs frescos de un feed gratuito y los importa al proyecto."""
    feeds = {
        "feodo": {
            "url": "https://feodotracker.abuse.ch/downloads/ipblocklist.csv",
            "type": "ip"
        },
        "threatfox_recent": {
            "url": "https://threatfox.abuse.ch/export/csv/recent/",
            "type": "mixed"
        },
    }

    feed = feeds.get(feed_name)
    if not feed:
        raise HTTPException(404, f"Feed '{feed_name}' no disponible. Usar: {list(feeds.keys())}")

    imported = 0
    try:
        async with httpx.AsyncClient(timeout=30) as client:
            r = await client.get(feed["url"])
            lines = r.text.split("\n")

        for line in lines[:200]:  # Limitar a 200 IOCs por fetch
            line = line.strip()
            if not line or line.startswith("#") or line.startswith('"#'):
                continue
            # Extraer valor según tipo
            parts = line.split(",")
            value = parts[0].strip().strip('"')
            if not value:
                continue

            await db.execute(text("""
                INSERT INTO iocs (project_id, type, value, source, severity, confidence, tlp)
                VALUES (:pid, :type, :value, :source, 'high', 80, 'amber')
                ON CONFLICT DO NOTHING
            """), {
                "pid": project_id, "type": feed["type"],
                "value": value, "source": feed_name
            })
            imported += 1

        await db.commit()
    except Exception as e:
        raise HTTPException(500, f"Error fetching feed: {str(e)}")

    return {"message": f"{imported} IOCs importados desde {feed_name}"}


@router.post("/check-vuln/{vuln_id}")
async def check_vuln_iocs(
    vuln_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Busca IOCs relacionados con una vulnerabilidad en los feeds."""
    result = await db.execute(text("SELECT * FROM vulnerabilities WHERE id = :id"), {"id": vuln_id})
    vuln = result.fetchone()
    if not vuln:
        raise HTTPException(404, "Vulnerabilidad no encontrada")

    # Buscar CVE en ThreatFox
    matches = []
    if vuln.cve_id:
        async with httpx.AsyncClient(timeout=10) as client:
            try:
                r = await client.post("https://threatfox-api.abuse.ch/api/v1/",
                    json={"query": "taginfo", "tag": vuln.cve_id})
                data = r.json()
                if data.get("data"):
                    matches.extend(data["data"][:10])
            except Exception:
                pass

    return {
        "vuln_id": vuln_id,
        "cve_id": vuln.cve_id,
        "threatfox_matches": matches,
        "total": len(matches)
    }
