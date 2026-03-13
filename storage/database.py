"""
CTI Agent - Database Engine & Session Factory
Supports both sync (psycopg2) and async (asyncpg) access
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from typing import AsyncGenerator

from sqlalchemy import event, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.pool import NullPool

from config.settings import settings
from .models import Base

log = logging.getLogger(__name__)

# ── Convert postgresql:// → postgresql+asyncpg:// ────────────
def _async_url(url: str) -> str:
    return url.replace("postgresql://", "postgresql+asyncpg://", 1)


# ── Engine ───────────────────────────────────────────────────
engine: AsyncEngine = create_async_engine(
    _async_url(settings.db_url),
    pool_size=settings.db_pool_size,
    max_overflow=settings.db_max_overflow,
    pool_pre_ping=True,
    echo=settings.debug,
)

AsyncSessionLocal = async_sessionmaker(
    bind=engine,
    class_=AsyncSession,
    expire_on_commit=False,
    autoflush=False,
    autocommit=False,
)


# ── Dependency for FastAPI ────────────────────────────────────
async def get_db() -> AsyncGenerator[AsyncSession, None]:
    async with AsyncSessionLocal() as session:
        try:
            yield session
            await session.commit()
        except Exception:
            await session.rollback()
            raise
        finally:
            await session.close()


# ── DB Initialisation (create tables) ────────────────────────
async def init_db() -> None:
    """Create all tables if they don't exist."""
    log.info("Initialising database schema …")
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    log.info("Database schema ready ✓")


# ── Health check ─────────────────────────────────────────────
async def check_db_health() -> bool:
    try:
        async with AsyncSessionLocal() as session:
            await session.execute(text("SELECT 1"))
        return True
    except Exception as exc:
        log.error("DB health check failed: %s", exc)
        return False
