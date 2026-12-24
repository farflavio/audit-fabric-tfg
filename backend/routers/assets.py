"""Assets router"""
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from datetime import date
from database import get_db
from models import Asset, Project
from auth import get_current_user, get_project_for_user, is_admin, User

router = APIRouter()

class AssetCreate(BaseModel):
    project_id: str
    type: str
    value: str
    tags: Optional[List[str]] = None
    notes: Optional[str] = None
    owner: Optional[str] = None; criticality: int = 3; data_classification: str = "internal"
    location: Optional[str] = None; provider: Optional[str] = None; business_process: Optional[str] = None
    dependencies: Optional[str] = None; lifecycle_status: str = "active"; last_reviewed_at: Optional[date] = None

class AssetUpdate(BaseModel):
    type: Optional[str] = None
    value: Optional[str] = None
    tags: Optional[List[str]] = None
    notes: Optional[str] = None
    owner: Optional[str] = None; criticality: Optional[int] = None; data_classification: Optional[str] = None
    location: Optional[str] = None; provider: Optional[str] = None; business_process: Optional[str] = None
    dependencies: Optional[str] = None; lifecycle_status: Optional[str] = None; last_reviewed_at: Optional[date] = None

def asset_dict(a: Asset):
    return {
        "id": str(a.id), "project_id": str(a.project_id),
        "type": a.type, "value": a.value, "tags": a.tags, "notes": a.notes,
        "owner": a.owner, "criticality": a.criticality or 3, "data_classification": a.data_classification,
        "location": a.location, "provider": a.provider, "business_process": a.business_process,
        "dependencies": a.dependencies, "lifecycle_status": a.lifecycle_status,
        "last_reviewed_at": a.last_reviewed_at.isoformat() if a.last_reviewed_at else None,
        "created_at": a.created_at.isoformat() if a.created_at else None,
    }

@router.get("/")
async def list_assets(project_id: Optional[str] = Query(None), db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    q = select(Asset).order_by(Asset.created_at.desc())
    if not is_admin(current_user):
        q = q.where(Asset.project_id.in_(select(Project.id).where(Project.owner_id == current_user.id)))
    if project_id:
        await get_project_for_user(db, project_id, current_user)
        q = q.where(Asset.project_id == project_id)
    result = await db.execute(q)
    return [asset_dict(a) for a in result.scalars().all()]

@router.post("/", status_code=201)
async def create_asset(data: AssetCreate, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    await get_project_for_user(db, data.project_id, current_user)
    asset = Asset(**data.model_dump())
    db.add(asset)
    await db.commit()
    await db.refresh(asset)
    return asset_dict(asset)

@router.patch("/{asset_id}")
async def update_asset(asset_id: str, data: AssetUpdate, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    a = result.scalar_one_or_none()
    if not a:
        raise HTTPException(404, "Activo no encontrado")
    await get_project_for_user(db, str(a.project_id), current_user)
    for f, v in data.model_dump(exclude_none=True).items():
        setattr(a, f, v)
    await db.commit()
    return {"message": "Actualizado"}

@router.delete("/{asset_id}")
async def delete_asset(asset_id: str, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    result = await db.execute(select(Asset).where(Asset.id == asset_id))
    a = result.scalar_one_or_none()
    if not a:
        raise HTTPException(404, "Activo no encontrado")
    await get_project_for_user(db, str(a.project_id), current_user)
    await db.delete(a)
    await db.commit()
    return {"message": "Eliminado"}
