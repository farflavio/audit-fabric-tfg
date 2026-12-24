"""Alerts router"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from database import get_db
from models import Alert, Project
from auth import get_current_user, get_project_for_user, is_admin, User

router = APIRouter()

class AlertCreate(BaseModel):
    project_id: str
    title: str
    message: Optional[str] = None
    severity: str = "medium"
    source: str = "manual"

class AlertUpdate(BaseModel):
    status: Optional[str] = None
    title: Optional[str] = None
    message: Optional[str] = None

def alert_dict(a: Alert):
    return {
        "id": str(a.id), "project_id": str(a.project_id),
        "title": a.title, "message": a.message,
        "severity": a.severity, "status": a.status, "source": a.source,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }

@router.get("/")
async def list_alerts(project_id: Optional[str] = Query(None), db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    q = select(Alert).order_by(Alert.created_at.desc())
    if not is_admin(current_user):
        q = q.where(Alert.project_id.in_(select(Project.id).where(Project.owner_id == current_user.id)))
    if project_id:
        await get_project_for_user(db, project_id, current_user)
        q = q.where(Alert.project_id == project_id)
    result = await db.execute(q)
    return [alert_dict(a) for a in result.scalars().all()]

@router.post("/", status_code=201)
async def create_alert(data: AlertCreate, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    await get_project_for_user(db, data.project_id, current_user)
    alert = Alert(**data.model_dump())
    db.add(alert)
    await db.commit()
    await db.refresh(alert)
    return alert_dict(alert)

@router.patch("/{alert_id}")
async def update_alert(alert_id: str, data: AlertUpdate, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    a = result.scalar_one_or_none()
    if not a:
        raise HTTPException(404, "Alerta no encontrada")
    await get_project_for_user(db, str(a.project_id), current_user)
    for f, v in data.model_dump(exclude_none=True).items():
        setattr(a, f, v)
    await db.commit()
    return {"message": "Actualizado"}

@router.delete("/{alert_id}")
async def delete_alert(alert_id: str, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    result = await db.execute(select(Alert).where(Alert.id == alert_id))
    a = result.scalar_one_or_none()
    if not a:
        raise HTTPException(404, "Alerta no encontrada")
    await get_project_for_user(db, str(a.project_id), current_user)
    await db.delete(a)
    await db.commit()
    return {"message": "Eliminado"}
