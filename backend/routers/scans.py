"""Scans router"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from datetime import datetime, timezone
from database import get_db
from models import Scan, Project
from auth import get_current_user, get_project_for_user, is_admin, User

router = APIRouter()

class ScanCreate(BaseModel):
    project_id: str
    name: str
    type: str
    target: str
    config: dict = {}

class ScanUpdate(BaseModel):
    status: Optional[str] = None
    results: Optional[list] = None
    summary: Optional[str] = None

def scan_dict(s: Scan):
    return {
        "id": str(s.id), "project_id": str(s.project_id),
        "name": s.name, "type": s.type, "target": s.target,
        "config": s.config, "status": s.status, "results": s.results,
        "summary": s.summary,
        "started_at": s.started_at.isoformat() if s.started_at else None,
        "completed_at": s.completed_at.isoformat() if s.completed_at else None,
        "created_at": s.created_at.isoformat() if s.created_at else None,
    }

@router.get("/")
async def list_scans(project_id: Optional[str] = Query(None), db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    q = select(Scan).order_by(Scan.created_at.desc())
    if not is_admin(current_user):
        q = q.where(Scan.project_id.in_(select(Project.id).where(Project.owner_id == current_user.id)))
    if project_id:
        await get_project_for_user(db, project_id, current_user)
        q = q.where(Scan.project_id == project_id)
    result = await db.execute(q)
    return [scan_dict(s) for s in result.scalars().all()]

@router.post("/", status_code=201)
async def create_scan(data: ScanCreate, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    await get_project_for_user(db, data.project_id, current_user)
    scan = Scan(**data.model_dump(), status="pending")
    db.add(scan)
    await db.commit()
    await db.refresh(scan)
    return scan_dict(scan)

@router.patch("/{scan_id}")
async def update_scan(scan_id: str, data: ScanUpdate, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan no encontrado")
    await get_project_for_user(db, str(scan.project_id), current_user)
    for f, v in data.model_dump(exclude_none=True).items():
        setattr(scan, f, v)
    if data.status == "running" and not scan.started_at:
        scan.started_at = datetime.now(timezone.utc)
    if data.status == "completed" and not scan.completed_at:
        scan.completed_at = datetime.now(timezone.utc)
    await db.commit()
    return scan_dict(scan)

@router.delete("/{scan_id}")
async def delete_scan(scan_id: str, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    result = await db.execute(select(Scan).where(Scan.id == scan_id))
    scan = result.scalar_one_or_none()
    if not scan:
        raise HTTPException(404, "Scan no encontrado")
    await get_project_for_user(db, str(scan.project_id), current_user)
    await db.delete(scan)
    await db.commit()
    return {"message": "Eliminado"}
