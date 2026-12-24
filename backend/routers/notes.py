"""Notes router"""
from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel
from database import get_db
from models import Note, Project
from auth import get_current_user, get_project_for_user, is_admin, User

router = APIRouter()

class NoteCreate(BaseModel):
    project_id: str
    title: Optional[str] = None
    content: str
    note_type: str = "general"

class NoteUpdate(BaseModel):
    title: Optional[str] = None
    content: Optional[str] = None
    note_type: Optional[str] = None

def note_dict(n: Note):
    return {
        "id": str(n.id), "project_id": str(n.project_id),
        "title": n.title, "content": n.content, "note_type": n.note_type,
        "created_at": n.created_at.isoformat() if n.created_at else None,
    }

@router.get("/")
async def list_notes(project_id: Optional[str] = Query(None), db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    q = select(Note).order_by(Note.created_at.desc())
    if not is_admin(current_user):
        q = q.where(Note.project_id.in_(select(Project.id).where(Project.owner_id == current_user.id)))
    if project_id:
        await get_project_for_user(db, project_id, current_user)
        q = q.where(Note.project_id == project_id)
    result = await db.execute(q)
    return [note_dict(n) for n in result.scalars().all()]

@router.post("/", status_code=201)
async def create_note(data: NoteCreate, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    await get_project_for_user(db, data.project_id, current_user)
    note = Note(**data.model_dump(), author_id=current_user.id)
    db.add(note)
    await db.commit()
    await db.refresh(note)
    return note_dict(note)

@router.patch("/{note_id}")
async def update_note(note_id: str, data: NoteUpdate, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    result = await db.execute(select(Note).where(Note.id == note_id))
    n = result.scalar_one_or_none()
    if not n:
        raise HTTPException(404, "Nota no encontrada")
    await get_project_for_user(db, str(n.project_id), current_user)
    for f, v in data.model_dump(exclude_none=True).items():
        setattr(n, f, v)
    await db.commit()
    return {"message": "Actualizado"}

@router.delete("/{note_id}")
async def delete_note(note_id: str, db: AsyncSession = Depends(get_db), current_user: User = Depends(get_current_user)):
    result = await db.execute(select(Note).where(Note.id == note_id))
    n = result.scalar_one_or_none()
    if not n:
        raise HTTPException(404, "Nota no encontrada")
    await get_project_for_user(db, str(n.project_id), current_user)
    await db.delete(n)
    await db.commit()
    return {"message": "Eliminado"}
