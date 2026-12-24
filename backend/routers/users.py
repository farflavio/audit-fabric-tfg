"""
Router de Gestión de Usuarios
Admin puede crear, editar, desactivar y resetear passwords de usuarios
"""
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel, EmailStr
from datetime import datetime, timezone

from database import get_db
from models import User
from auth import get_current_user, hash_password, require_role

router = APIRouter()


class UserCreate(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: str = "analyst"
    full_name: Optional[str] = None


class UserUpdate(BaseModel):
    email: Optional[EmailStr] = None
    role: Optional[str] = None
    is_active: Optional[bool] = None
    full_name: Optional[str] = None


class PasswordReset(BaseModel):
    new_password: str


class PasswordChange(BaseModel):
    current_password: str
    new_password: str


def user_dict(u: User) -> dict:
    return {
        "id":           str(u.id),
        "username":     u.username,
        "email":        u.email,
        "role":         u.role,
        "is_active":    u.is_active,
        "full_name":    getattr(u, "full_name", None),
        "created_at":   u.created_at.isoformat() if u.created_at else None,
        "last_login":   getattr(u, "last_login", None),
    }


@router.get("/")
async def list_users(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    result = await db.execute(select(User).order_by(User.created_at.desc()))
    return [user_dict(u) for u in result.scalars().all()]


@router.post("/", status_code=201)
async def create_user(
    data: UserCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    # Validar rol
    if data.role not in ["admin", "analyst", "viewer"]:
        raise HTTPException(400, "Rol inválido. Usar: admin | analyst | viewer")

    # Verificar unicidad
    exists = await db.execute(
        select(User).where((User.username == data.username) | (User.email == data.email))
    )
    if exists.scalar_one_or_none():
        raise HTTPException(409, "Usuario o email ya existe")

    # Validar password
    if len(data.password) < 8:
        raise HTTPException(400, "La contraseña debe tener al menos 8 caracteres")

    user = User(
        username=data.username,
        email=data.email,
        hashed_password=hash_password(data.password),
        role=data.role,
        is_active=True,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return {"message": "Usuario creado", "id": str(user.id), "username": user.username}


@router.get("/me")
async def get_me(current_user: User = Depends(get_current_user)):
    return user_dict(current_user)


@router.patch("/me/password")
async def change_my_password(
    data: PasswordChange,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    import bcrypt
    if not bcrypt.checkpw(data.current_password.encode(), current_user.hashed_password.encode()):
        raise HTTPException(400, "Contraseña actual incorrecta")
    if len(data.new_password) < 8:
        raise HTTPException(400, "La nueva contraseña debe tener al menos 8 caracteres")

    current_user.hashed_password = hash_password(data.new_password)
    await db.commit()
    return {"message": "Contraseña actualizada"}


@router.get("/{user_id}")
async def get_user(
    user_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(404, "Usuario no encontrado")
    return user_dict(user)


@router.patch("/{user_id}")
async def update_user(
    user_id: str,
    data: UserUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(404, "Usuario no encontrado")

    # No permitir desactivar el propio admin
    if str(user.id) == str(current_user.id) and data.is_active is False:
        raise HTTPException(400, "No podés desactivarte a vos mismo")

    if data.role and data.role not in ["admin", "analyst", "viewer"]:
        raise HTTPException(400, "Rol inválido")

    for field, value in data.model_dump(exclude_none=True).items():
        setattr(user, field, value)

    await db.commit()
    return {"message": "Usuario actualizado"}


@router.post("/{user_id}/reset-password")
async def reset_password(
    user_id: str,
    data: PasswordReset,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(404, "Usuario no encontrado")

    if len(data.new_password) < 8:
        raise HTTPException(400, "La contraseña debe tener al menos 8 caracteres")

    user.hashed_password = hash_password(data.new_password)
    await db.commit()
    return {"message": f"Contraseña reseteada para {user.username}"}


@router.delete("/{user_id}")
async def delete_user(
    user_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    if str(user_id) == str(current_user.id):
        raise HTTPException(400, "No podés eliminarte a vos mismo")

    result = await db.execute(select(User).where(User.id == user_id))
    user = result.scalar_one_or_none()
    if not user:
        raise HTTPException(404, "Usuario no encontrado")

    await db.delete(user)
    await db.commit()
    return {"message": f"Usuario {user.username} eliminado"}
