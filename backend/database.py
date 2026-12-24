"""
Conexión a PostgreSQL con SQLAlchemy async
"""

import os
from sqlalchemy.ext.asyncio import create_async_engine, AsyncSession, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase

from sqlalchemy.engine import URL, make_url
from config import required_secret

_raw_url = os.getenv("DATABASE_URL")
if _raw_url:
    DATABASE_URL = make_url(_raw_url)
    if DATABASE_URL.drivername == "postgresql":
        DATABASE_URL = DATABASE_URL.set(drivername="postgresql+asyncpg")
else:
    DATABASE_URL = URL.create(
        "postgresql+asyncpg",
        username=os.getenv("POSTGRES_USER", "auditfabric"),
        password=required_secret("POSTGRES_PASSWORD"),
        host=os.getenv("POSTGRES_HOST", "localhost"),
        port=int(os.getenv("POSTGRES_PORT", "5432")),
        database=os.getenv("POSTGRES_DB", "auditfabric"),
    )

engine = create_async_engine(
    DATABASE_URL,
    echo=False,
    pool_size=10,
    max_overflow=20,
    pool_pre_ping=True,
)

AsyncSessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
    autocommit=False,
)

class Base(DeclarativeBase):
    pass

async def get_db():
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()
