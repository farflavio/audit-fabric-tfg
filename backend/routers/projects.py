"""
Router de Proyectos — CRUD completo
"""

from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, func, text
from pydantic import BaseModel
from datetime import datetime, timedelta

from database import get_db
from models import Project, Vulnerability, Scan, Alert
from auth import get_current_user, get_project_for_user, is_admin, User

router = APIRouter()


class ProjectCreate(BaseModel):
    name: str
    description: Optional[str] = None
    client: Optional[str] = None
    scope: Optional[str] = None
    status: str = "active"
    risk_level: str = "medium"


class ProjectUpdate(BaseModel):
    name: Optional[str] = None
    description: Optional[str] = None
    client: Optional[str] = None
    scope: Optional[str] = None
    status: Optional[str] = None
    risk_level: Optional[str] = None


@router.get("/")
async def list_projects(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    q = select(Project).order_by(Project.created_at.desc())
    if not is_admin(current_user):
        q = q.where(Project.owner_id == current_user.id)
    result = await db.execute(q)
    projects = result.scalars().all()

    out = []
    for p in projects:
        # Stats rápidas
        vuln_count = await db.execute(
            select(func.count()).where(Vulnerability.project_id == p.id)
        )
        scan_count = await db.execute(
            select(func.count()).where(Scan.project_id == p.id)
        )
        alert_count = await db.execute(
            select(func.count()).where(Alert.project_id == p.id, Alert.status == "open")
        )
        critical_count = await db.execute(
            select(func.count()).where(
                Vulnerability.project_id == p.id,
                Vulnerability.severity == "critical"
            )
        )
        out.append({
            "id": str(p.id),
            "name": p.name,
            "description": p.description,
            "client": p.client,
            "scope": p.scope,
            "status": p.status,
            "risk_level": p.risk_level,
            "owner_id": str(p.owner_id) if p.owner_id else None,
            "created_at": p.created_at.isoformat() if p.created_at else None,
            "updated_at": p.updated_at.isoformat() if p.updated_at else None,
            "stats": {
                "vulnerabilities": vuln_count.scalar(),
                "scans": scan_count.scalar(),
                "open_alerts": alert_count.scalar(),
                "critical": critical_count.scalar(),
            },
        })
    return out


@router.post("/", status_code=201)
async def create_project(
    data: ProjectCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    # Evitar duplicados provocados por doble click, latencia o dos POST
    # concurrentes. El advisory lock serializa solicitudes equivalentes dentro
    # de PostgreSQL; luego reutilizamos un proyecto idéntico creado hace pocos
    # segundos en lugar de insertar una segunda fila.
    norm_name = (data.name or "").strip().lower()
    norm_client = (data.client or "").strip().lower()
    norm_scope = (data.scope or "").strip().lower()
    dedupe_key = f"project-create|{current_user.id}|{norm_name}|{norm_client}|{norm_scope}"

    await db.execute(
        text("SELECT pg_advisory_xact_lock(hashtext(:key))"),
        {"key": dedupe_key},
    )

    cutoff = datetime.utcnow() - timedelta(seconds=20)
    duplicate_q = select(Project).where(
        Project.owner_id == current_user.id,
        func.lower(func.trim(Project.name)) == norm_name,
        func.coalesce(func.lower(func.trim(Project.client)), "") == norm_client,
        func.coalesce(func.lower(func.trim(Project.scope)), "") == norm_scope,
        Project.created_at >= cutoff,
    ).order_by(Project.created_at.desc()).limit(1)
    duplicate_result = await db.execute(duplicate_q)
    existing = duplicate_result.scalars().first()
    if existing:
        await db.commit()
        return {
            "id": str(existing.id),
            "name": existing.name,
            "message": "Proyecto ya creado; solicitud duplicada reutilizada",
            "deduplicated": True,
        }

    project = Project(**data.model_dump(), owner_id=current_user.id)
    db.add(project)
    await db.commit()
    await db.refresh(project)
    return {
        "id": str(project.id),
        "name": project.name,
        "message": "Proyecto creado",
        "deduplicated": False,
    }


@router.get("/{project_id}")
async def get_project(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    project = await get_project_for_user(db, project_id, current_user)
    return {
        "id": str(project.id),
        "name": project.name,
        "description": project.description,
        "client": project.client,
        "scope": project.scope,
        "status": project.status,
        "risk_level": project.risk_level,
        "created_at": project.created_at.isoformat() if project.created_at else None,
    }


@router.patch("/{project_id}")
async def update_project(
    project_id: str,
    data: ProjectUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    project = await get_project_for_user(db, project_id, current_user)

    for field, value in data.model_dump(exclude_none=True).items():
        setattr(project, field, value)

    await db.commit()
    return {"message": "Proyecto actualizado"}


@router.delete("/{project_id}")
async def delete_project(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    project = await get_project_for_user(db, project_id, current_user)

    await db.delete(project)
    await db.commit()
    return {"message": "Proyecto eliminado"}


@router.get("/{project_id}/dashboard")
async def project_dashboard(
    project_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    """Stats completas para el dashboard de un proyecto"""
    await get_project_for_user(db, project_id, current_user)
    for severity in ["critical", "high", "medium", "low", "info"]:
        pass

    severities = {}
    for sev in ["critical", "high", "medium", "low", "info"]:
        r = await db.execute(
            select(func.count()).where(
                Vulnerability.project_id == project_id,
                Vulnerability.severity == sev
            )
        )
        severities[sev] = r.scalar()

    statuses = {}
    for st in ["open", "in_progress", "resolved", "accepted"]:
        r = await db.execute(
            select(func.count()).where(
                Vulnerability.project_id == project_id,
                Vulnerability.status == st
            )
        )
        statuses[st] = r.scalar()

    scan_r = await db.execute(
        select(func.count()).where(Scan.project_id == project_id)
    )
    alert_r = await db.execute(
        select(func.count()).where(Alert.project_id == project_id, Alert.status == "open")
    )

    return {
        "vulnerabilities_by_severity": severities,
        "vulnerabilities_by_status": statuses,
        "total_scans": scan_r.scalar(),
        "open_alerts": alert_r.scalar(),
    }
