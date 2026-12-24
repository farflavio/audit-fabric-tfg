"""
Router de autenticación — login, registro, perfil
"""

from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select
from pydantic import BaseModel, EmailStr

from database import get_db
from models import User
from auth import (
    verify_password, hash_password, create_access_token, get_current_user,
    get_optional_current_user, is_admin, validate_role,
)

router = APIRouter()


class LoginRequest(BaseModel):
    username: str
    password: str


class RegisterRequest(BaseModel):
    username: str
    email: EmailStr
    password: str
    role: str = "analyst"


class UserOut(BaseModel):
    id: str
    username: str
    email: str
    role: str
    is_active: bool

    class Config:
        from_attributes = True


@router.post("/login")
async def login(data: LoginRequest, db: AsyncSession = Depends(get_db)):
    result = await db.execute(select(User).where(User.username == data.username))
    user = result.scalar_one_or_none()
    if not user or not verify_password(data.password, user.hashed_password):
        raise HTTPException(status_code=401, detail="Credenciales incorrectas")
    if not user.is_active:
        raise HTTPException(status_code=403, detail="Usuario desactivado")

    token = create_access_token({"sub": str(user.id), "role": user.role})
    return {
        "access_token": token,
        "token_type": "bearer",
        "user": {
            "id": str(user.id),
            "username": user.username,
            "email": user.email,
            "role": user.role,
        },
    }


@router.post("/register", status_code=201)
async def register(
    data: RegisterRequest,
    db: AsyncSession = Depends(get_db),
    current_user: Optional[User] = Depends(get_optional_current_user),
):
    total_users = (await db.execute(select(User))).scalars().all()
    has_users = len(total_users) > 0

    if has_users and not is_admin(current_user):
        raise HTTPException(status_code=403, detail="Solo un administrador puede crear usuarios")

    exists = await db.execute(
        select(User).where((User.username == data.username) | (User.email == data.email))
    )
    if exists.scalar_one_or_none():
        raise HTTPException(status_code=409, detail="Usuario o email ya existe")

    if len(data.password) < 10:
        raise HTTPException(status_code=400, detail="La contraseña debe tener al menos 10 caracteres")

    role = "admin" if not has_users else validate_role(data.role)

    user = User(
        username=data.username,
        email=data.email,
        hashed_password=hash_password(data.password),
        role=role,
    )
    db.add(user)
    await db.commit()
    await db.refresh(user)
    return {"message": "Usuario creado", "id": str(user.id)}


@router.get("/me", response_model=UserOut)
async def me(current_user: User = Depends(get_current_user)):
    return {
        "id": str(current_user.id),
        "username": current_user.username,
        "email": current_user.email,
        "role": current_user.role,
        "is_active": current_user.is_active,
    }
