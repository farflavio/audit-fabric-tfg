"""Backup y recuperación de AuditFabric.

Módulo administrativo para respaldos PostgreSQL, verificación SHA-256,
retención, ejecución programada y restore-test seguro sobre una base temporal.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import shutil
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Optional
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from auth import get_current_user, require_role
from database import AsyncSessionLocal, get_db
from models import User

router = APIRouter()
UTC = timezone.utc
BACKUP_ROOT = Path(os.getenv("BACKUP_ROOT", "/app/backups"))
MAX_UPLOAD_BYTES = int(os.getenv("BACKUP_MAX_UPLOAD_MB", "1024")) * 1024 * 1024

DEFAULT_POLICY = {
    "backup_enabled": "true",
    "backup_frequency": "daily",
    "backup_time": "02:00",
    "backup_retention_count": "7",
    "backup_rpo_hours": "24",
    "backup_rto_hours": "2",
    "backup_responsible": "Administrador",
    "backup_location_label": "Repositorio interno de respaldo",
    "backup_timezone": "America/Argentina/Cordoba",
}

CORE_RESTORE_TABLES = {"users", "projects", "scans", "vulnerabilities"}
TRACEABILITY_TABLES = {"proof_artifacts", "audit_trace_links"}
COUNT_TABLES = ["projects", "scans", "vulnerabilities", "proof_artifacts", "audit_trace_links"]

_backup_lock = asyncio.Lock()
_restore_lock = asyncio.Lock()
_scheduler_task: Optional[asyncio.Task] = None


class BackupPolicyUpdate(BaseModel):
    enabled: bool = True
    frequency: str = Field(default="daily", pattern="^daily$")
    time_of_day: str = Field(default="02:00", pattern=r"^(?:[01]\d|2[0-3]):[0-5]\d$")
    retention_count: int = Field(default=7, ge=1, le=90)
    rpo_hours: int = Field(default=24, ge=1, le=168)
    rto_hours: float = Field(default=2.0, gt=0, le=72)
    responsible: str = Field(default="Administrador", min_length=2, max_length=120)
    location_label: str = Field(default="Repositorio interno de respaldo", min_length=2, max_length=180)
    timezone: str = Field(default="America/Argentina/Cordoba", min_length=3, max_length=80)


def _now() -> datetime:
    return datetime.now(UTC)


def _backup_dir() -> Path:
    BACKUP_ROOT.mkdir(parents=True, exist_ok=True)
    return BACKUP_ROOT


def _db_env() -> tuple[dict, str, str, str, str]:
    host = os.getenv("POSTGRES_HOST", "db")
    port = os.getenv("POSTGRES_PORT", "5432")
    user = os.getenv("POSTGRES_USER", "auditfabric")
    database = os.getenv("POSTGRES_DB", "auditfabric")
    password = os.getenv("POSTGRES_PASSWORD", "")
    if not password:
        raise RuntimeError("POSTGRES_PASSWORD no está disponible en el entorno de la aplicación")
    env = os.environ.copy()
    env["PGPASSWORD"] = password
    return env, host, port, user, database


def _require_binary(name: str) -> str:
    path = shutil.which(name)
    if not path:
        raise RuntimeError(f"No se encontró {name} en el contenedor de AuditFabric")
    return path


async def _run_command(*args: str, timeout: int = 3600) -> tuple[int, str, str]:
    process = await asyncio.create_subprocess_exec(
        *args,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.PIPE,
        env=_db_env()[0],
    )
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except asyncio.TimeoutError:
        process.kill()
        await process.communicate()
        raise RuntimeError(f"Tiempo de espera agotado ejecutando {Path(args[0]).name}")
    return process.returncode, stdout.decode("utf-8", errors="replace"), stderr.decode("utf-8", errors="replace")


async def _ensure_schema(db: AsyncSession) -> None:
    await db.execute(text("""
        CREATE TABLE IF NOT EXISTS backup_runs (
            id UUID PRIMARY KEY,
            backup_type VARCHAR(16) NOT NULL DEFAULT 'manual',
            filename VARCHAR(255) NOT NULL UNIQUE,
            status VARCHAR(32) NOT NULL DEFAULT 'running',
            size_bytes BIGINT,
            sha256 VARCHAR(64),
            started_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
            completed_at TIMESTAMPTZ,
            initiated_by UUID REFERENCES users(id) ON DELETE SET NULL,
            error_message TEXT,
            integrity_verified BOOLEAN NOT NULL DEFAULT FALSE,
            integrity_checked_at TIMESTAMPTZ,
            restore_test_status VARCHAR(32) NOT NULL DEFAULT 'not_tested',
            restore_test_at TIMESTAMPTZ,
            restore_test_duration_ms BIGINT,
            restore_test_details JSONB NOT NULL DEFAULT '{}'::jsonb,
            file_available BOOLEAN NOT NULL DEFAULT TRUE,
            created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
        )
    """))
    await db.execute(text("CREATE INDEX IF NOT EXISTS idx_backup_runs_completed ON backup_runs(completed_at DESC)"))
    await db.execute(text("CREATE INDEX IF NOT EXISTS idx_backup_runs_status ON backup_runs(status, backup_type)"))
    for key, value in DEFAULT_POLICY.items():
        await db.execute(
            text("""
                INSERT INTO settings (key, value, description, category, is_secret)
                VALUES (:key, :value, :description, 'backup', FALSE)
                ON CONFLICT (key) DO NOTHING
            """),
            {
                "key": key,
                "value": value,
                "description": "Política de backup y recuperación de AuditFabric",
            },
        )
    await db.commit()


async def _policy(db: AsyncSession) -> dict:
    await _ensure_schema(db)
    result = await db.execute(text("SELECT key, value FROM settings WHERE key LIKE 'backup_%'"))
    values = DEFAULT_POLICY.copy()
    for row in result.mappings():
        values[row["key"]] = row["value"] or values.get(row["key"], "")

    timezone_name = values["backup_timezone"]
    try:
        ZoneInfo(timezone_name)
    except ZoneInfoNotFoundError:
        timezone_name = "UTC"

    return {
        "enabled": values["backup_enabled"].lower() == "true",
        "frequency": values["backup_frequency"],
        "time_of_day": values["backup_time"],
        "retention_count": int(values["backup_retention_count"] or 7),
        "rpo_hours": int(values["backup_rpo_hours"] or 24),
        "rto_hours": float(values["backup_rto_hours"] or 2),
        "responsible": values["backup_responsible"],
        "location_label": values["backup_location_label"],
        "timezone": timezone_name,
    }


async def _save_policy(db: AsyncSession, data: BackupPolicyUpdate) -> dict:
    try:
        ZoneInfo(data.timezone)
    except ZoneInfoNotFoundError:
        raise HTTPException(status_code=400, detail="Zona horaria inválida")

    values = {
        "backup_enabled": str(data.enabled).lower(),
        "backup_frequency": data.frequency,
        "backup_time": data.time_of_day,
        "backup_retention_count": str(data.retention_count),
        "backup_rpo_hours": str(data.rpo_hours),
        "backup_rto_hours": str(data.rto_hours),
        "backup_responsible": data.responsible.strip(),
        "backup_location_label": data.location_label.strip(),
        "backup_timezone": data.timezone.strip(),
    }
    for key, value in values.items():
        await db.execute(
            text("""
                INSERT INTO settings (key, value, description, category, is_secret)
                VALUES (:key, :value, :description, 'backup', FALSE)
                ON CONFLICT (key) DO UPDATE
                SET value = EXCLUDED.value, updated_at = NOW()
            """),
            {
                "key": key,
                "value": value,
                "description": "Política de backup y recuperación de AuditFabric",
            },
        )
    await db.commit()
    return await _policy(db)


def _hash_file_sync(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


async def _hash_file(path: Path) -> str:
    return await asyncio.to_thread(_hash_file_sync, path)


def _serialize_run(row) -> Optional[dict]:
    if row is None:
        return None
    data = dict(row)
    for key in ("id", "initiated_by"):
        if data.get(key) is not None:
            data[key] = str(data[key])
    for key in ("started_at", "completed_at", "integrity_checked_at", "restore_test_at", "created_at"):
        if data.get(key) is not None:
            data[key] = data[key].isoformat()
    return data


async def _get_run(db: AsyncSession, run_id: str):
    result = await db.execute(
        text("SELECT * FROM backup_runs WHERE id = CAST(:id AS uuid)"),
        {"id": run_id},
    )
    return result.mappings().first()


async def _enforce_retention(db: AsyncSession, retention_count: int) -> None:
    result = await db.execute(text("""
        SELECT id, filename
        FROM backup_runs
        WHERE status = 'completed' AND file_available = TRUE
        ORDER BY completed_at DESC NULLS LAST
    """))
    rows = list(result.mappings())
    for row in rows[retention_count:]:
        path = _backup_dir() / row["filename"]
        sidecar = path.with_suffix(path.suffix + ".sha256")
        for candidate in (path, sidecar):
            try:
                candidate.unlink(missing_ok=True)
            except Exception:
                pass
        await db.execute(
            text("UPDATE backup_runs SET file_available = FALSE WHERE id = :id"),
            {"id": row["id"]},
        )
    await db.commit()


async def _execute_backup(db: AsyncSession, backup_type: str, initiated_by: Optional[str]) -> dict:
    async with _backup_lock:
        await _ensure_schema(db)
        pg_dump = _require_binary("pg_dump")
        env, host, port, user, database = _db_env()
        del env

        run_id = uuid.uuid4()
        stamp = _now().strftime("%Y%m%d_%H%M%S")
        filename = f"auditfabric_{stamp}_{run_id.hex[:8]}.dump"
        final_path = _backup_dir() / filename
        partial_path = final_path.with_suffix(final_path.suffix + ".partial")

        await db.execute(
            text("""
                INSERT INTO backup_runs (
                    id, backup_type, filename, status, initiated_by, started_at
                ) VALUES (
                    :id, :backup_type, :filename, 'running', CAST(:initiated_by AS uuid), NOW()
                )
            """),
            {
                "id": run_id,
                "backup_type": backup_type,
                "filename": filename,
                "initiated_by": initiated_by,
            },
        )
        await db.commit()

        command = (
            pg_dump,
            "--format=custom",
            "--no-owner",
            "--no-acl",
            "--host", host,
            "--port", port,
            "--username", user,
            "--file", str(partial_path),
            database,
        )

        try:
            code, _, stderr = await _run_command(*command, timeout=3600)
            if code != 0:
                raise RuntimeError(stderr.strip()[-2000:] or "pg_dump finalizó con error")

            os.replace(partial_path, final_path)
            sha256 = await _hash_file(final_path)
            size_bytes = final_path.stat().st_size
            sidecar = final_path.with_suffix(final_path.suffix + ".sha256")
            sidecar.write_text(f"{sha256}  {filename}\n", encoding="utf-8")

            await db.execute(
                text("""
                    UPDATE backup_runs
                    SET status='completed', size_bytes=:size_bytes, sha256=:sha256,
                        completed_at=NOW(), integrity_verified=TRUE,
                        integrity_checked_at=NOW(), error_message=NULL
                    WHERE id=:id
                """),
                {"id": run_id, "size_bytes": size_bytes, "sha256": sha256},
            )
            await db.commit()

            policy = await _policy(db)
            await _enforce_retention(db, policy["retention_count"])
            row = await _get_run(db, str(run_id))
            return _serialize_run(row)
        except Exception as exc:
            partial_path.unlink(missing_ok=True)
            final_path.unlink(missing_ok=True)
            await db.execute(
                text("""
                    UPDATE backup_runs
                    SET status='failed', completed_at=NOW(), error_message=:error,
                        file_available=FALSE
                    WHERE id=:id
                """),
                {"id": run_id, "error": str(exc)[:2000]},
            )
            await db.commit()
            raise


async def _verify_run(db: AsyncSession, run_id: str) -> dict:
    await _ensure_schema(db)
    row = await _get_run(db, run_id)
    if not row:
        raise HTTPException(status_code=404, detail="Backup no encontrado")
    if not row["file_available"]:
        raise HTTPException(status_code=409, detail="El archivo fue eliminado por la política de retención")

    path = _backup_dir() / row["filename"]
    if not path.exists():
        await db.execute(
            text("UPDATE backup_runs SET file_available=FALSE, integrity_verified=FALSE, integrity_checked_at=NOW() WHERE id=CAST(:id AS uuid)"),
            {"id": run_id},
        )
        await db.commit()
        raise HTTPException(status_code=409, detail="El archivo de backup no está disponible")

    actual = await _hash_file(path)
    expected = row["sha256"] or ""
    ok = bool(expected and actual == expected)
    await db.execute(
        text("""
            UPDATE backup_runs
            SET integrity_verified=:ok, integrity_checked_at=NOW()
            WHERE id=CAST(:id AS uuid)
        """),
        {"id": run_id, "ok": ok},
    )
    await db.commit()
    return {
        "ok": ok,
        "expected_sha256": expected,
        "actual_sha256": actual,
        "filename": row["filename"],
    }


async def _restore_test(db: AsyncSession, run_id: str) -> dict:
    async with _restore_lock:
        await _ensure_schema(db)
        row = await _get_run(db, run_id)
        if not row:
            raise HTTPException(status_code=404, detail="Backup no encontrado")
        if row["status"] != "completed" or not row["file_available"]:
            raise HTTPException(status_code=409, detail="El backup no está disponible para restauración")

        verify = await _verify_run(db, run_id)
        if not verify["ok"]:
            raise HTTPException(status_code=409, detail="La integridad SHA-256 no coincide")

        createdb = _require_binary("createdb")
        pg_restore = _require_binary("pg_restore")
        psql = _require_binary("psql")
        dropdb = _require_binary("dropdb")
        _, host, port, user, _ = _db_env()
        path = _backup_dir() / row["filename"]
        temp_db = f"af_restore_{uuid.uuid4().hex[:10]}"
        started = _now()
        restore_created = False
        details = {}
        status = "failed"

        try:
            code, _, stderr = await _run_command(
                createdb,
                "--host", host,
                "--port", port,
                "--username", user,
                "--maintenance-db", "postgres",
                temp_db,
                timeout=120,
            )
            if code != 0:
                raise RuntimeError(stderr.strip()[-2000:] or "No se pudo crear la base temporal")
            restore_created = True

            code, _, stderr = await _run_command(
                pg_restore,
                "--exit-on-error",
                "--no-owner",
                "--no-acl",
                "--host", host,
                "--port", port,
                "--username", user,
                "--dbname", temp_db,
                str(path),
                timeout=3600,
            )
            if code != 0:
                raise RuntimeError(stderr.strip()[-2000:] or "pg_restore finalizó con error")

            table_sql = "SELECT tablename FROM pg_catalog.pg_tables WHERE schemaname='public' ORDER BY tablename;"
            code, stdout, stderr = await _run_command(
                psql,
                "--no-psqlrc",
                "--tuples-only",
                "--no-align",
                "--host", host,
                "--port", port,
                "--username", user,
                "--dbname", temp_db,
                "--command", table_sql,
                timeout=120,
            )
            if code != 0:
                raise RuntimeError(stderr.strip()[-2000:] or "No se pudieron verificar las tablas restauradas")

            tables = {line.strip() for line in stdout.splitlines() if line.strip()}
            missing_core = sorted(CORE_RESTORE_TABLES - tables)
            counts = {}
            for table_name in COUNT_TABLES:
                if table_name not in tables:
                    continue
                code, count_out, count_err = await _run_command(
                    psql,
                    "--no-psqlrc",
                    "--tuples-only",
                    "--no-align",
                    "--host", host,
                    "--port", port,
                    "--username", user,
                    "--dbname", temp_db,
                    "--command", f"SELECT COUNT(*) FROM {table_name};",
                    timeout=120,
                )
                if code == 0:
                    try:
                        counts[table_name] = int(count_out.strip())
                    except ValueError:
                        counts[table_name] = count_out.strip()
                else:
                    counts[table_name] = f"error: {count_err.strip()[:160]}"

            duration_ms = int((_now() - started).total_seconds() * 1000)
            policy = await _policy(db)
            meets_rto = duration_ms <= int(policy["rto_hours"] * 3600 * 1000)
            trace_ok = TRACEABILITY_TABLES.issubset(tables)
            status = "passed" if not missing_core else "failed"
            details = {
                "core_tables_ok": not missing_core,
                "missing_core_tables": missing_core,
                "traceability_tables_present": trace_ok,
                "counts": counts,
                "tables_total": len(tables),
                "rto_hours": policy["rto_hours"],
                "meets_rto": meets_rto,
            }
        except Exception as exc:
            duration_ms = int((_now() - started).total_seconds() * 1000)
            details = {"error": str(exc)[:2000]}
            status = "failed"
        finally:
            if restore_created:
                try:
                    await _run_command(
                        dropdb,
                        "--if-exists",
                        "--host", host,
                        "--port", port,
                        "--username", user,
                        "--maintenance-db", "postgres",
                        temp_db,
                        timeout=120,
                    )
                except Exception:
                    pass

        await db.execute(
            text("""
                UPDATE backup_runs
                SET restore_test_status=:status,
                    restore_test_at=NOW(),
                    restore_test_duration_ms=:duration_ms,
                    restore_test_details=CAST(:details AS jsonb)
                WHERE id=CAST(:id AS uuid)
            """),
            {
                "id": run_id,
                "status": status,
                "duration_ms": duration_ms,
                "details": json.dumps(details, ensure_ascii=False),
            },
        )
        await db.commit()
        return {
            "status": status,
            "duration_ms": duration_ms,
            "details": details,
            "temporary_database_removed": True,
        }


def _local_schedule(policy: dict, reference: Optional[datetime] = None) -> tuple[datetime, datetime]:
    tz = ZoneInfo(policy["timezone"])
    now_local = (reference or _now()).astimezone(tz)
    hour, minute = [int(part) for part in policy["time_of_day"].split(":")]
    scheduled_today = now_local.replace(hour=hour, minute=minute, second=0, microsecond=0)
    next_run = scheduled_today if scheduled_today > now_local else scheduled_today + timedelta(days=1)
    return scheduled_today, next_run


async def _automatic_backup_due(db: AsyncSession, policy: dict) -> bool:
    if not policy["enabled"]:
        return False
    scheduled_today, _ = _local_schedule(policy)
    now_local = _now().astimezone(ZoneInfo(policy["timezone"]))
    if now_local < scheduled_today:
        return False

    result = await db.execute(text("""
        SELECT completed_at
        FROM backup_runs
        WHERE backup_type='automatic' AND status='completed'
        ORDER BY completed_at DESC NULLS LAST
        LIMIT 1
    """))
    last = result.scalar_one_or_none()
    if last is None:
        return True
    return last.astimezone(ZoneInfo(policy["timezone"])) < scheduled_today


async def _scheduler_loop() -> None:
    await asyncio.sleep(10)
    while True:
        try:
            async with AsyncSessionLocal() as db:
                await _ensure_schema(db)
                policy = await _policy(db)
                if await _automatic_backup_due(db, policy):
                    try:
                        await _execute_backup(db, "automatic", None)
                    except Exception as exc:
                        print(f"Backup automático falló: {exc}")
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            print(f"Scheduler de backup: {exc}")
        await asyncio.sleep(60)


def ensure_scheduler_started() -> None:
    global _scheduler_task
    if _scheduler_task is None or _scheduler_task.done():
        _scheduler_task = asyncio.create_task(_scheduler_loop())


async def stop_scheduler() -> None:
    global _scheduler_task
    if _scheduler_task and not _scheduler_task.done():
        _scheduler_task.cancel()
        try:
            await _scheduler_task
        except asyncio.CancelledError:
            pass
    _scheduler_task = None


@router.get("/policy")
async def get_backup_policy(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    return await _policy(db)


@router.put("/policy")
async def update_backup_policy(
    data: BackupPolicyUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    return await _save_policy(db, data)


@router.get("/status")
async def backup_status(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await _ensure_schema(db)
    policy = await _policy(db)
    last_result = await db.execute(text("""
        SELECT * FROM backup_runs
        WHERE status='completed'
        ORDER BY completed_at DESC NULLS LAST
        LIMIT 1
    """))
    last_backup = last_result.mappings().first()

    restore_result = await db.execute(text("""
        SELECT * FROM backup_runs
        WHERE restore_test_status <> 'not_tested'
        ORDER BY restore_test_at DESC NULLS LAST
        LIMIT 1
    """))
    last_restore = restore_result.mappings().first()

    retained = (await db.execute(text("""
        SELECT COUNT(*) FROM backup_runs
        WHERE status='completed' AND file_available=TRUE
    """))).scalar_one()

    state = "unprotected"
    age_hours = None
    if last_backup and last_backup["completed_at"]:
        age_hours = (_now() - last_backup["completed_at"]).total_seconds() / 3600
        if not last_backup["file_available"]:
            state = "unprotected"
        elif age_hours > policy["rpo_hours"]:
            state = "overdue"
        elif not last_backup["integrity_verified"]:
            state = "warning"
        else:
            state = "protected"

    _, next_run = _local_schedule(policy)
    return {
        "state": state,
        "age_hours": round(age_hours, 2) if age_hours is not None else None,
        "policy": policy,
        "last_backup": _serialize_run(last_backup),
        "last_restore_test": _serialize_run(last_restore),
        "retained_backups": retained,
        "next_run": next_run.isoformat() if policy["enabled"] else None,
        "scheduler_active": bool(_scheduler_task and not _scheduler_task.done()),
    }


@router.get("/history")
async def backup_history(
    limit: int = 50,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await _ensure_schema(db)
    limit = max(1, min(limit, 100))
    result = await db.execute(
        text("SELECT * FROM backup_runs ORDER BY started_at DESC LIMIT :limit"),
        {"limit": limit},
    )
    return [_serialize_run(row) for row in result.mappings()]


@router.get("/{run_id}/download")
async def download_backup(
    run_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    """Descarga una copia disponible, validando su integridad antes de entregarla."""
    await _ensure_schema(db)
    row = await _get_run(db, run_id)
    if not row:
        raise HTTPException(status_code=404, detail="Backup no encontrado")
    if row["status"] != "completed":
        raise HTTPException(status_code=409, detail="El backup no está completado")
    if not row["file_available"]:
        raise HTTPException(status_code=410, detail="El archivo ya no está disponible por la política de retención")

    filename = str(row["filename"] or "")
    safe_name = Path(filename).name
    if not filename or safe_name != filename:
        raise HTTPException(status_code=409, detail="Nombre de archivo de backup inválido")

    root = _backup_dir().resolve()
    path = (root / safe_name).resolve()
    if path.parent != root or not path.is_file():
        await db.execute(
            text("UPDATE backup_runs SET file_available=FALSE WHERE id=CAST(:id AS uuid)"),
            {"id": run_id},
        )
        await db.commit()
        raise HTTPException(status_code=410, detail="El archivo de backup no está disponible")

    actual_sha256 = await _hash_file(path)
    expected_sha256 = str(row["sha256"] or "")
    if not expected_sha256 or actual_sha256 != expected_sha256:
        await db.execute(
            text("""
                UPDATE backup_runs
                SET integrity_verified=FALSE, integrity_checked_at=NOW()
                WHERE id=CAST(:id AS uuid)
            """),
            {"id": run_id},
        )
        await db.commit()
        raise HTTPException(status_code=409, detail="La integridad SHA-256 del backup no coincide")

    await db.execute(
        text("""
            UPDATE backup_runs
            SET integrity_verified=TRUE, integrity_checked_at=NOW()
            WHERE id=CAST(:id AS uuid)
        """),
        {"id": run_id},
    )
    await db.commit()

    return FileResponse(
        path=str(path),
        filename=safe_name,
        media_type="application/octet-stream",
        headers={"X-Content-SHA256": actual_sha256},
    )


@router.post("/upload")
async def upload_backup(
    file: UploadFile = File(...),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    """Importa un dump PostgreSQL custom validado, sin restaurar producción."""
    original_name = Path(file.filename or "").name
    if not original_name or not original_name.lower().endswith(".dump"):
        raise HTTPException(status_code=400, detail="Formato no permitido. Seleccioná un archivo .dump")

    await _ensure_schema(db)
    pg_restore = _require_binary("pg_restore")

    async with _backup_lock:
        run_id = uuid.uuid4()
        stamp = _now().strftime("%Y%m%d_%H%M%S")
        filename = f"auditfabric_imported_{stamp}_{run_id.hex[:8]}.dump"
        final_path = _backup_dir() / filename
        partial_path = final_path.with_suffix(final_path.suffix + ".partial")
        total = 0

        try:
            with partial_path.open("wb") as handle:
                while True:
                    chunk = await file.read(1024 * 1024)
                    if not chunk:
                        break
                    total += len(chunk)
                    if total > MAX_UPLOAD_BYTES:
                        raise HTTPException(
                            status_code=413,
                            detail=f"El backup supera el máximo permitido de {MAX_UPLOAD_BYTES // (1024 * 1024)} MB",
                        )
                    handle.write(chunk)

            if total == 0:
                raise HTTPException(status_code=400, detail="El archivo de backup está vacío")

            code, stdout, stderr = await _run_command(pg_restore, "--list", str(partial_path), timeout=120)
            if code != 0:
                raise HTTPException(
                    status_code=400,
                    detail="El archivo no es un dump PostgreSQL custom válido: " + (stderr.strip()[-500:] or "validación fallida"),
                )
            if not stdout.strip():
                raise HTTPException(status_code=400, detail="El dump PostgreSQL no contiene un catálogo restaurable")

            os.replace(partial_path, final_path)
            sha256 = await _hash_file(final_path)
            sidecar = final_path.with_suffix(final_path.suffix + ".sha256")
            sidecar.write_text(f"{sha256}  {filename}\n", encoding="utf-8")

            await db.execute(
                text("""
                    INSERT INTO backup_runs (
                        id, backup_type, filename, status, size_bytes, sha256,
                        started_at, completed_at, initiated_by,
                        integrity_verified, integrity_checked_at, file_available
                    ) VALUES (
                        :id, 'imported', :filename, 'completed', :size_bytes, :sha256,
                        NOW(), NOW(), CAST(:initiated_by AS uuid),
                        TRUE, NOW(), TRUE
                    )
                """),
                {
                    "id": run_id,
                    "filename": filename,
                    "size_bytes": total,
                    "sha256": sha256,
                    "initiated_by": str(current_user.id),
                },
            )
            await db.commit()

            policy = await _policy(db)
            await _enforce_retention(db, policy["retention_count"])
            row = await _get_run(db, str(run_id))
            data = _serialize_run(row)
            data["original_filename"] = original_name
            data["catalog_validated"] = True
            return data
        except HTTPException:
            partial_path.unlink(missing_ok=True)
            final_path.unlink(missing_ok=True)
            raise
        except Exception as exc:
            partial_path.unlink(missing_ok=True)
            final_path.unlink(missing_ok=True)
            raise HTTPException(status_code=500, detail=f"No se pudo importar el backup: {exc}")
        finally:
            await file.close()


@router.post("/run")
async def create_backup_now(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    try:
        return await _execute_backup(db, "manual", str(current_user.id))
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"No se pudo crear el backup: {exc}")


@router.post("/{run_id}/verify")
async def verify_backup(
    run_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    return await _verify_run(db, run_id)


@router.post("/{run_id}/restore-test")
async def restore_test(
    run_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    return await _restore_test(db, run_id)
