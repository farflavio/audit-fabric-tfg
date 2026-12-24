"""
Router de Vulnerabilidades
"""

from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from datetime import datetime, date

from database import get_db
from models import Vulnerability, Project
from auth import get_current_user, get_project_for_user, is_admin, User

router = APIRouter()

SEVERITY_WEIGHT = {"critical": 5, "high": 4, "medium": 3, "low": 2, "info": 1}
EXPOSURE_WEIGHT = {"internet": 1.3, "external": 1.2, "partner": 1.1, "internal": 1.0, "isolated": 0.8}


def clamp_int(value, default=3, min_value=1, max_value=5):
    try:
        value = int(value)
    except Exception:
        return default
    return max(min_value, min(max_value, value))


def calculate_risk(severity="medium", likelihood=3, impact=3, criticality=3, exposure="external"):
    sev = SEVERITY_WEIGHT.get((severity or "medium").lower(), 3)
    likelihood = clamp_int(likelihood)
    impact = clamp_int(impact)
    criticality = clamp_int(criticality)
    exposure_factor = EXPOSURE_WEIGHT.get((exposure or "external").lower(), 1.0)
    score = round(((sev * 1.4) + (likelihood * 1.2) + (impact * 1.4) + criticality) * exposure_factor, 1)
    if score >= 24:
        return score, "critical", "p0"
    if score >= 18:
        return score, "high", "p1"
    if score >= 12:
        return score, "medium", "p2"
    if score >= 7:
        return score, "low", "p3"
    return score, "info", "p4"


class VulnCreate(BaseModel):
    project_id: str
    asset_id: Optional[str] = None
    title: str
    description: Optional[str] = None
    severity: str
    cvss_score: Optional[float] = None
    cve_id: Optional[str] = None
    status: str = "open"
    proof: Optional[str] = None
    remediation: Optional[str] = None
    risk_likelihood: int = 3
    risk_impact: int = 3
    asset_criticality: int = 3
    exposure_level: str = "external"
    remediation_owner: Optional[str] = None
    due_date: Optional[date] = None
    business_impact: Optional[str] = None
    accepted_reason: Optional[str] = None


class VulnUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    cvss_score: Optional[float] = None
    cve_id: Optional[str] = None
    status: Optional[str] = None
    proof: Optional[str] = None
    remediation: Optional[str] = None
    risk_likelihood: Optional[int] = None
    risk_impact: Optional[int] = None
    asset_criticality: Optional[int] = None
    exposure_level: Optional[str] = None
    remediation_owner: Optional[str] = None
    due_date: Optional[date] = None
    business_impact: Optional[str] = None
    accepted_reason: Optional[str] = None


def enrich_risk(v: Vulnerability) -> None:
    score, level, priority = calculate_risk(
        v.severity,
        getattr(v, "risk_likelihood", 3),
        getattr(v, "risk_impact", 3),
        getattr(v, "asset_criticality", 3),
        getattr(v, "exposure_level", "external"),
    )
    v.risk_score = score
    v.risk_level = level
    v.priority = priority


def vuln_to_dict(v: Vulnerability) -> dict:
    score, level, priority = calculate_risk(
        v.severity,
        getattr(v, "risk_likelihood", 3),
        getattr(v, "risk_impact", 3),
        getattr(v, "asset_criticality", 3),
        getattr(v, "exposure_level", "external"),
    )
    stored_score = getattr(v, "risk_score", None)
    return {
        "id": str(v.id),
        "project_id": str(v.project_id),
        "asset_id": str(v.asset_id) if v.asset_id else None,
        "title": v.title,
        "description": v.description,
        "severity": v.severity,
        "cvss_score": float(v.cvss_score) if v.cvss_score else None,
        "cve_id": v.cve_id,
        "status": v.status,
        "proof": v.proof,
        "remediation": v.remediation,
        "risk_likelihood": getattr(v, "risk_likelihood", 3) or 3,
        "risk_impact": getattr(v, "risk_impact", 3) or 3,
        "asset_criticality": getattr(v, "asset_criticality", 3) or 3,
        "exposure_level": getattr(v, "exposure_level", "external") or "external",
        "risk_score": float(stored_score) if stored_score is not None else score,
        "risk_level": getattr(v, "risk_level", None) or level,
        "priority": getattr(v, "priority", None) or priority,
        "remediation_owner": getattr(v, "remediation_owner", None),
        "due_date": v.due_date.isoformat() if getattr(v, "due_date", None) else None,
        "business_impact": getattr(v, "business_impact", None),
        "accepted_reason": getattr(v, "accepted_reason", None),
        "discovered_at": v.discovered_at.isoformat() if v.discovered_at else None,
        "resolved_at": v.resolved_at.isoformat() if v.resolved_at else None,
        "created_at": v.created_at.isoformat() if v.created_at else None,
    }


@router.get("/")
async def list_vulnerabilities(
    project_id: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = select(Vulnerability).order_by(Vulnerability.created_at.desc())
    if not is_admin(current_user):
        q = q.where(Vulnerability.project_id.in_(select(Project.id).where(Project.owner_id == current_user.id)))
    if project_id:
        await get_project_for_user(db, project_id, current_user)
        q = q.where(Vulnerability.project_id == project_id)
    if severity:
        q = q.where(Vulnerability.severity == severity)
    if status:
        q = q.where(Vulnerability.status == status)

    result = await db.execute(q)
    return [vuln_to_dict(v) for v in result.scalars().all()]


@router.get("/risk-summary")
async def risk_summary(
    project_id: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = select(Vulnerability)
    if not is_admin(current_user):
        q = q.where(Vulnerability.project_id.in_(select(Project.id).where(Project.owner_id == current_user.id)))
    if project_id:
        await get_project_for_user(db, project_id, current_user)
        q = q.where(Vulnerability.project_id == project_id)
    result = await db.execute(q)
    vulns = [vuln_to_dict(v) for v in result.scalars().all()]
    heatmap = {f"{i}:{j}": 0 for i in range(1, 6) for j in range(1, 6)}
    by_owner = {}
    overdue = []
    for v in vulns:
        heatmap[f"{v['risk_likelihood']}:{v['risk_impact']}"] += 1
        owner = v.get("remediation_owner") or "Sin responsable"
        by_owner[owner] = by_owner.get(owner, 0) + 1
        if v.get("due_date") and v.get("status") not in {"resolved", "accepted"} and v["due_date"] < date.today().isoformat():
            overdue.append(v)
    return {
        "total": len(vulns),
        "heatmap": heatmap,
        "by_owner": by_owner,
        "overdue": sorted(overdue, key=lambda x: x.get("due_date") or "")[:20],
        "top_risks": sorted(vulns, key=lambda x: x.get("risk_score") or 0, reverse=True)[:10],
    }


@router.post("/", status_code=201)
async def create_vulnerability(
    data: VulnCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await get_project_for_user(db, data.project_id, current_user)
    vuln = Vulnerability(**data.model_dump())
    enrich_risk(vuln)
    db.add(vuln)
    await db.commit()
    await db.refresh(vuln)
    return vuln_to_dict(vuln)


@router.get("/{vuln_id}")
async def get_vulnerability(
    vuln_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    v = result.scalar_one_or_none()
    if not v:
        raise HTTPException(404, "Vulnerabilidad no encontrada")
    await get_project_for_user(db, str(v.project_id), current_user)
    return vuln_to_dict(v)


@router.patch("/{vuln_id}")
async def update_vulnerability(
    vuln_id: str,
    data: VulnUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    v = result.scalar_one_or_none()
    if not v:
        raise HTTPException(404, "Vulnerabilidad no encontrada")
    await get_project_for_user(db, str(v.project_id), current_user)

    for field, value in data.model_dump(exclude_none=True).items():
        setattr(v, field, value)

    enrich_risk(v)
    if data.status == "resolved" and not v.resolved_at:
        v.resolved_at = datetime.utcnow()

    await db.commit()
    return {"message": "Actualizado", "risk": vuln_to_dict(v)}


@router.delete("/{vuln_id}")
async def delete_vulnerability(
    vuln_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    result = await db.execute(select(Vulnerability).where(Vulnerability.id == vuln_id))
    v = result.scalar_one_or_none()
    if not v:
        raise HTTPException(404, "Vulnerabilidad no encontrada")
    await get_project_for_user(db, str(v.project_id), current_user)
    await db.delete(v)
    await db.commit()
    return {"message": "Eliminado"}
