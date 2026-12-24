"""Proof Engine: validaciones reproducibles y evidencia verificable."""

import hashlib
import json
import asyncio
import socket
import ssl
from datetime import date, datetime, timezone
from typing import Any, Optional
from urllib.parse import urlparse

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, Field
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from auth import User, get_current_user, get_project_for_user
from database import get_db
from routers.roe import build_readiness_status, build_tool_policy

router = APIRouter()

LEVELS = {"v0", "v1", "v2", "v3", "v4"}
STATUSES = {"candidate", "in_progress", "review", "validated", "rejected"}
CONFIDENCE = {"low", "medium", "high", "confirmed"}
STEP_RESULTS = {"pending", "passed", "failed", "blocked", "skipped"}

RECIPES = {
    "http-baseline": {
        "name": "Baseline HTTP seguro",
        "description": "Confirma respuesta, servidor y cabeceras sin seguir redirecciones ni guardar el cuerpo.",
        "level_on_success": "v1", "risk": "low", "method": "GET",
    },
    "http-security-headers": {
        "name": "Cabeceras de seguridad HTTP",
        "description": "Comprueba cabeceras defensivas mediante una única petición GET.",
        "level_on_success": "v1", "risk": "low", "method": "GET",
    },
    "http-cors-reflection": {
        "name": "Reflexión CORS con credenciales",
        "description": "Envía un Origin canario y comprueba si es reflejado junto con credenciales.",
        "level_on_success": "v2", "risk": "low", "method": "GET",
    },
    "tls-certificate": {
        "name": "Certificado y negociación TLS",
        "description": "Realiza un handshake TLS y registra protocolo, cifrado y vigencia del certificado.",
        "level_on_success": "v1", "risk": "low", "method": "TLS handshake",
    },
}

SENSITIVE_HEADERS = {"set-cookie", "cookie", "authorization", "proxy-authorization"}


class ValidationCreate(BaseModel):
    project_id: str
    vulnerability_id: Optional[str] = None
    title: str = Field(min_length=3, max_length=512)
    claim: str = Field(min_length=3)
    target: str = Field(min_length=1, max_length=1024)
    validation_level: str = "v0"
    confidence: str = "low"
    status: str = "candidate"
    source: Optional[str] = None
    recipe_id: Optional[str] = None
    expected_result: Optional[str] = None
    observed_result: Optional[str] = None
    limitations: Optional[str] = None
    reproduction: Optional[str] = None
    safe_stop_reason: Optional[str] = None
    metadata: dict[str, Any] = Field(default_factory=dict)


class ValidationUpdate(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=512)
    claim: Optional[str] = Field(default=None, min_length=3)
    target: Optional[str] = Field(default=None, min_length=1, max_length=1024)
    validation_level: Optional[str] = None
    confidence: Optional[str] = None
    status: Optional[str] = None
    source: Optional[str] = None
    recipe_id: Optional[str] = None
    expected_result: Optional[str] = None
    observed_result: Optional[str] = None
    limitations: Optional[str] = None
    reproduction: Optional[str] = None
    safe_stop_reason: Optional[str] = None
    metadata: Optional[dict[str, Any]] = None


class StepCreate(BaseModel):
    position: Optional[int] = None
    title: str = Field(min_length=1, max_length=255)
    instruction: str = Field(min_length=1)
    expected_result: Optional[str] = None
    observed_result: Optional[str] = None
    result: str = "pending"
    command_preview: Optional[str] = None


class ArtifactCreate(BaseModel):
    name: str = Field(min_length=1, max_length=512)
    artifact_type: str = "text"
    description: Optional[str] = None
    content: Optional[str] = None
    mime_type: Optional[str] = "text/plain"
    is_sanitized: bool = False
    metadata: dict[str, Any] = Field(default_factory=dict)


class ExecuteRecipeRequest(BaseModel):
    recipe_id: Optional[str] = None


def _validate_enums(level=None, status=None, confidence=None):
    if level is not None and level.lower() not in LEVELS:
        raise HTTPException(400, "Nivel inválido. Usar V0, V1, V2, V3 o V4")
    if status is not None and status not in STATUSES:
        raise HTTPException(400, "Estado inválido")
    if confidence is not None and confidence not in CONFIDENCE:
        raise HTTPException(400, "Confianza inválida")


def _json(value):
    if value is None or isinstance(value, (dict, list)):
        return value
    try:
        return json.loads(value)
    except Exception:
        return {}


def _serialize(row) -> dict:
    item = dict(row)
    for key, value in list(item.items()):
        if hasattr(value, "isoformat"):
            item[key] = value.isoformat()
        elif key == "metadata":
            item[key] = _json(value)
        elif value is not None and key.endswith("_id"):
            item[key] = str(value)
    if "id" in item:
        item["id"] = str(item["id"])
    return item


async def _validation(db: AsyncSession, validation_id: str, user: User):
    result = await db.execute(text("SELECT * FROM proof_validations WHERE id=:id"), {"id": validation_id})
    row = result.mappings().first()
    if not row:
        raise HTTPException(404, "Validación no encontrada")
    await get_project_for_user(db, str(row["project_id"]), user)
    return row


async def _check_vulnerability(db: AsyncSession, vulnerability_id: Optional[str], project_id: str):
    if not vulnerability_id:
        return
    result = await db.execute(text(
        "SELECT id FROM vulnerabilities WHERE id=:id AND project_id=:project_id"
    ), {"id": vulnerability_id, "project_id": project_id})
    if not result.first():
        raise HTTPException(400, "La vulnerabilidad no pertenece al proyecto")


def _safe_headers(headers) -> dict:
    return {k: ("<REDACTED>" if k.lower() in SENSITIVE_HEADERS else v)
            for k, v in headers.items()}


def _tls_probe(host: str, port: int) -> dict:
    context = ssl.create_default_context()
    with socket.create_connection((host, port), timeout=10) as raw:
        with context.wrap_socket(raw, server_hostname=host) as conn:
            cert = conn.getpeercert()
            cipher = conn.cipher() or (None, None, None)
            return {
                "protocol": conn.version(), "cipher": cipher[0], "cipher_bits": cipher[2],
                "subject": dict(x[0] for x in cert.get("subject", [])),
                "issuer": dict(x[0] for x in cert.get("issuer", [])),
                "not_before": cert.get("notBefore"), "not_after": cert.get("notAfter"),
                "subject_alt_names": [value for kind, value in cert.get("subjectAltName", []) if kind == "DNS"][:25],
            }


async def _execute_recipe(recipe_id: str, target: str) -> dict:
    parsed = urlparse(target if "://" in target else f"https://{target}")
    if recipe_id == "tls-certificate":
        host = parsed.hostname
        if not host:
            raise HTTPException(400, "Target TLS inválido")
        port = parsed.port or 443
        data = await asyncio.wait_for(asyncio.to_thread(_tls_probe, host, port), timeout=15)
        return {
            "passed": True,
            "summary": f"Handshake confirmado: {data.get('protocol')} / {data.get('cipher')}",
            "expected": "El servidor completa un handshake TLS y presenta un certificado verificable.",
            "observed": json.dumps(data, ensure_ascii=False, indent=2),
            "artifact_type": "tls", "artifact": data,
        }

    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise HTTPException(400, "Las recetas HTTP requieren una URL http:// o https:// válida")
    headers = {"User-Agent": "AuditFabric-ProofEngine/1.0"}
    if recipe_id == "http-cors-reflection":
        headers["Origin"] = "https://auditfabric-proof.invalid"
    try:
        async with httpx.AsyncClient(timeout=10, follow_redirects=False, verify=True) as client:
            response = await client.get(target, headers=headers)
    except httpx.HTTPError as exc:
        raise HTTPException(502, f"La prueba segura no pudo completarse: {type(exc).__name__}")
    safe = _safe_headers(response.headers)
    base = {"status_code": response.status_code, "url": str(response.url), "headers": safe}
    if recipe_id == "http-baseline":
        return {"passed": True, "summary": f"HTTP {response.status_code} observado",
                "expected": "Obtener una respuesta HTTP sin seguir redirecciones.",
                "observed": f"HTTP {response.status_code}; {len(safe)} cabeceras registradas.",
                "artifact_type": "response", "artifact": base}
    if recipe_id == "http-security-headers":
        expected = ["strict-transport-security", "content-security-policy", "x-content-type-options", "referrer-policy"]
        missing = [name for name in expected if name not in response.headers]
        base["expected_headers"] = expected
        base["missing_headers"] = missing
        return {"passed": len(missing) > 0,
                "summary": f"Faltan {len(missing)} de {len(expected)} cabeceras evaluadas" if missing else "Cabeceras evaluadas presentes",
                "expected": "Las cabeceras defensivas aplicables están presentes.",
                "observed": "Ausentes: " + (", ".join(missing) if missing else "ninguna"),
                "artifact_type": "response", "artifact": base}
    allowed_origin = response.headers.get("access-control-allow-origin")
    credentials = response.headers.get("access-control-allow-credentials", "").lower() == "true"
    reflected = allowed_origin == "https://auditfabric-proof.invalid"
    base["canary_origin"] = "https://auditfabric-proof.invalid"
    base["origin_reflected"] = reflected
    base["credentials_allowed"] = credentials
    confirmed = reflected and credentials
    return {"passed": confirmed,
            "summary": "Origen canario reflejado con credenciales" if confirmed else "No se confirmó reflexión CORS explotable",
            "expected": "Un origen no confiable no debe reflejarse junto con Access-Control-Allow-Credentials: true.",
            "observed": f"origin_reflected={reflected}; credentials_allowed={credentials}",
            "artifact_type": "response", "artifact": base}


@router.get("/levels")
async def levels(current_user: User = Depends(get_current_user)):
    return [
        {"id": "v0", "name": "Candidato", "description": "Señal no confirmada; no debe publicarse como vulnerabilidad demostrada."},
        {"id": "v1", "name": "Presencia confirmada", "description": "La condición o componente fue observado directamente."},
        {"id": "v2", "name": "Vulnerabilidad reproducida", "description": "Una prueba segura y repetible confirmó el comportamiento vulnerable."},
        {"id": "v3", "name": "Explotabilidad demostrada", "description": "Se demostró una capacidad concreta dentro del RoE."},
        {"id": "v4", "name": "Impacto demostrado", "description": "La prueba se conectó con un objetivo o impacto de negocio autorizado."},
    ]


@router.get("/recipes")
async def recipes(current_user: User = Depends(get_current_user)):
    return [{"id": key, **value} for key, value in RECIPES.items()]


@router.get("/")
async def list_validations(
    project_id: Optional[str] = Query(None),
    status: Optional[str] = Query(None),
    level: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    clauses, params = [], {}
    if project_id:
        await get_project_for_user(db, project_id, current_user)
        clauses.append("pv.project_id=:project_id")
        params["project_id"] = project_id
    else:
        # Reutiliza la autorización existente: admin ve todo; el resto sólo sus proyectos.
        if current_user.role != "admin":
            clauses.append("p.owner_id=:user_id")
            params["user_id"] = str(current_user.id)
    if status:
        _validate_enums(status=status)
        clauses.append("pv.status=:status")
        params["status"] = status
    if level:
        _validate_enums(level=level)
        clauses.append("pv.validation_level=:level")
        params["level"] = level.lower()
    where = " WHERE " + " AND ".join(clauses) if clauses else ""
    result = await db.execute(text(f"""
        SELECT pv.*, p.name AS project_name, v.title AS vulnerability_title,
               u.username AS reviewer_name,
               (SELECT COUNT(*) FROM proof_validation_steps s WHERE s.validation_id=pv.id) AS step_count,
               (SELECT COUNT(*) FROM proof_artifacts a WHERE a.validation_id=pv.id) AS artifact_count
        FROM proof_validations pv
        JOIN projects p ON p.id=pv.project_id
        LEFT JOIN vulnerabilities v ON v.id=pv.vulnerability_id
        LEFT JOIN users u ON u.id=pv.reviewed_by
        {where}
        ORDER BY pv.updated_at DESC
    """), params)
    return [_serialize(row) for row in result.mappings().all()]


@router.get("/summary")
async def summary(
    project_id: Optional[str] = Query(None),
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    params = {}
    where = ""
    if project_id:
        await get_project_for_user(db, project_id, current_user)
        where = "WHERE pv.project_id=:project_id"
        params["project_id"] = project_id
    elif current_user.role != "admin":
        where = "WHERE p.owner_id=:user_id"
        params["user_id"] = str(current_user.id)
    result = await db.execute(text(f"""
        SELECT pv.validation_level, pv.status, COUNT(*) AS total
        FROM proof_validations pv JOIN projects p ON p.id=pv.project_id
        {where} GROUP BY pv.validation_level, pv.status
    """), params)
    by_level = {level: 0 for level in sorted(LEVELS)}
    by_status = {status: 0 for status in sorted(STATUSES)}
    total = 0
    for row in result.mappings():
        count = int(row["total"])
        by_level[row["validation_level"]] = by_level.get(row["validation_level"], 0) + count
        by_status[row["status"]] = by_status.get(row["status"], 0) + count
        total += count
    return {"total": total, "by_level": by_level, "by_status": by_status,
            "demonstrated": sum(by_level.get(x, 0) for x in ("v2", "v3", "v4"))}


@router.post("/{validation_id}/execute")
async def execute_recipe(
    validation_id: str,
    request: ExecuteRecipeRequest,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    validation = await _validation(db, validation_id, current_user)
    recipe_id = request.recipe_id or validation.get("recipe_id")
    if recipe_id not in RECIPES:
        raise HTTPException(400, "Seleccioná una receta segura disponible")

    project = await get_project_for_user(db, str(validation["project_id"]), current_user)
    roe_result = await db.execute(text(
        "SELECT * FROM rules_of_engagement WHERE project_id=:project_id"
    ), {"project_id": str(project.id)})
    roe = roe_result.mappings().first()
    roe = dict(roe) if roe else None
    readiness = build_readiness_status(roe, project.scope)
    policy = build_tool_policy("proof-safe-http", readiness, roe, project.scope, validation["target"])

    blockers = []
    if not readiness["ready"]:
        blockers.append("RoE incompleto: " + ", ".join(readiness["missing"]))
    if policy["scope_status"].get("in_scope") is not True:
        blockers.append("El target no coincide de forma verificable con el alcance")
    if not policy["allowed"]:
        blockers.extend(policy.get("warnings") or policy.get("missing_checks") or ["Política de ejecución bloqueada"])
    today = date.today()
    if roe and roe.get("start_date") and today < roe["start_date"]:
        blockers.append("La ventana autorizada todavía no comenzó")
    if roe and roe.get("end_date") and today > roe["end_date"]:
        blockers.append("La ventana autorizada está vencida")
    if blockers:
        raise HTTPException(403, {"message": "Ejecución bloqueada por guardrails", "blockers": list(dict.fromkeys(blockers)), "policy": policy})

    started = datetime.now(timezone.utc)
    result = await _execute_recipe(recipe_id, validation["target"])
    completed = datetime.now(timezone.utc)
    recipe = RECIPES[recipe_id]
    artifact_content = json.dumps({
        "recipe_id": recipe_id, "target": validation["target"],
        "started_at": started.isoformat(), "completed_at": completed.isoformat(),
        "result": result["artifact"],
    }, ensure_ascii=False, indent=2)
    digest = hashlib.sha256(artifact_content.encode("utf-8")).hexdigest()

    await db.execute(text("""
        INSERT INTO proof_validation_steps
        (validation_id, position, title, instruction, expected_result, observed_result, result, command_preview)
        VALUES (:id,
          (SELECT COALESCE(MAX(position),0)+1 FROM proof_validation_steps WHERE validation_id=:id),
          :title, :instruction, :expected, :observed, :result, :command)
    """), {
        "id": validation_id, "title": f"Ejecución automática: {recipe['name']}",
        "instruction": recipe["description"], "expected": result["expected"],
        "observed": result["observed"], "result": "passed" if result["passed"] else "failed",
        "command": f"auditfabric-proof run {recipe_id} <TARGET_AUTORIZADO>",
    })
    await db.execute(text("""
        INSERT INTO proof_artifacts
        (validation_id, name, artifact_type, description, content, mime_type, sha256,
         size_bytes, is_sanitized, metadata, created_by)
        VALUES (:id, :name, :type, :description, :content, 'application/json', :sha,
                :size, TRUE, CAST(:metadata AS JSONB), :user_id)
    """), {
        "id": validation_id, "name": f"{recipe_id}-{started.strftime('%Y%m%dT%H%M%SZ')}.json",
        "type": result["artifact_type"], "description": result["summary"],
        "content": artifact_content, "sha": digest, "size": len(artifact_content.encode("utf-8")),
        "metadata": json.dumps({"automatic": True, "recipe_id": recipe_id, "risk": recipe["risk"]}),
        "user_id": str(current_user.id),
    })
    current_level = validation["validation_level"]
    promoted_level = recipe["level_on_success"] if result["passed"] else current_level
    if int(promoted_level[1]) < int(current_level[1]):
        promoted_level = current_level
    await db.execute(text("""
        UPDATE proof_validations SET recipe_id=:recipe_id, validation_level=:level,
            confidence=:confidence, status='review', expected_result=:expected,
            observed_result=:observed, metadata=COALESCE(metadata, '{}'::jsonb) || CAST(:run_meta AS JSONB),
            updated_at=NOW() WHERE id=:id
    """), {
        "id": validation_id, "recipe_id": recipe_id, "level": promoted_level,
        "confidence": "high" if result["passed"] else validation["confidence"],
        "expected": result["expected"], "observed": result["observed"],
        "run_meta": json.dumps({"last_recipe_run": {"recipe_id": recipe_id, "passed": result["passed"], "at": completed.isoformat()}}),
    })
    await db.commit()
    return {"message": result["summary"], "passed": result["passed"],
            "validation_level": promoted_level, "artifact_sha256": digest, "policy": policy}


@router.post("/", status_code=201)
async def create_validation(
    data: ValidationCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await get_project_for_user(db, data.project_id, current_user)
    await _check_vulnerability(db, data.vulnerability_id, data.project_id)
    _validate_enums(data.validation_level, data.status, data.confidence)
    values = data.model_dump()
    values["validation_level"] = values["validation_level"].lower()
    values["created_by"] = str(current_user.id)
    values["metadata"] = json.dumps(values["metadata"])
    result = await db.execute(text("""
        INSERT INTO proof_validations
        (project_id, vulnerability_id, title, claim, target, validation_level, confidence, status,
         source, recipe_id, expected_result, observed_result, limitations, reproduction,
         safe_stop_reason, metadata, created_by)
        VALUES (:project_id, :vulnerability_id, :title, :claim, :target, :validation_level,
                :confidence, :status, :source, :recipe_id, :expected_result, :observed_result,
                :limitations, :reproduction, :safe_stop_reason, CAST(:metadata AS JSONB), :created_by)
        RETURNING *
    """), values)
    row = result.mappings().first()
    await db.commit()
    return _serialize(row)


@router.get("/{validation_id}")
async def get_validation(
    validation_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    row = await _validation(db, validation_id, current_user)
    steps = await db.execute(text(
        "SELECT * FROM proof_validation_steps WHERE validation_id=:id ORDER BY position, created_at"
    ), {"id": validation_id})
    artifacts = await db.execute(text(
        "SELECT id, validation_id, name, artifact_type, description, mime_type, sha256, size_bytes, "
        "is_sanitized, metadata, created_by, created_at FROM proof_artifacts WHERE validation_id=:id ORDER BY created_at"
    ), {"id": validation_id})
    item = _serialize(row)
    item["steps"] = [_serialize(x) for x in steps.mappings().all()]
    item["artifacts"] = [_serialize(x) for x in artifacts.mappings().all()]
    return item


@router.patch("/{validation_id}")
async def update_validation(
    validation_id: str,
    data: ValidationUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    row = await _validation(db, validation_id, current_user)
    values = data.model_dump(exclude_none=True)
    if not values:
        return _serialize(row)
    _validate_enums(values.get("validation_level"), values.get("status"), values.get("confidence"))
    if "validation_level" in values:
        values["validation_level"] = values["validation_level"].lower()
    assignments = []
    for key in values:
        if key == "metadata":
            values[key] = json.dumps(values[key])
            assignments.append("metadata=CAST(:metadata AS JSONB)")
        else:
            assignments.append(f"{key}=:{key}")
    if values.get("status") in {"validated", "rejected"}:
        values["reviewed_by"] = str(current_user.id)
        assignments.extend(["reviewed_by=:reviewed_by", "reviewed_at=NOW()"])
    values["id"] = validation_id
    result = await db.execute(text(
        f"UPDATE proof_validations SET {', '.join(assignments)}, updated_at=NOW() WHERE id=:id RETURNING *"
    ), values)
    updated = result.mappings().first()
    await db.commit()
    return _serialize(updated)


@router.delete("/{validation_id}", status_code=204)
async def delete_validation(
    validation_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await _validation(db, validation_id, current_user)
    await db.execute(text("DELETE FROM proof_validations WHERE id=:id"), {"id": validation_id})
    await db.commit()


@router.post("/{validation_id}/steps", status_code=201)
async def add_step(
    validation_id: str,
    data: StepCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await _validation(db, validation_id, current_user)
    if data.result not in STEP_RESULTS:
        raise HTTPException(400, "Resultado de paso inválido")
    values = data.model_dump()
    if values["position"] is None:
        pos = await db.execute(text(
            "SELECT COALESCE(MAX(position),0)+1 FROM proof_validation_steps WHERE validation_id=:id"
        ), {"id": validation_id})
        values["position"] = int(pos.scalar() or 1)
    values["validation_id"] = validation_id
    result = await db.execute(text("""
        INSERT INTO proof_validation_steps
        (validation_id, position, title, instruction, expected_result, observed_result, result, command_preview)
        VALUES (:validation_id, :position, :title, :instruction, :expected_result, :observed_result, :result, :command_preview)
        RETURNING *
    """), values)
    row = result.mappings().first()
    await db.execute(text("UPDATE proof_validations SET updated_at=NOW() WHERE id=:id"), {"id": validation_id})
    await db.commit()
    return _serialize(row)


@router.post("/{validation_id}/artifacts", status_code=201)
async def add_artifact(
    validation_id: str,
    data: ArtifactCreate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await _validation(db, validation_id, current_user)
    content = data.content or ""
    digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
    values = data.model_dump()
    values.update({
        "validation_id": validation_id,
        "sha256": digest,
        "size_bytes": len(content.encode("utf-8")),
        "metadata": json.dumps(data.metadata),
        "created_by": str(current_user.id),
    })
    result = await db.execute(text("""
        INSERT INTO proof_artifacts
        (validation_id, name, artifact_type, description, content, mime_type, sha256,
         size_bytes, is_sanitized, metadata, created_by)
        VALUES (:validation_id, :name, :artifact_type, :description, :content, :mime_type,
                :sha256, :size_bytes, :is_sanitized, CAST(:metadata AS JSONB), :created_by)
        RETURNING id, validation_id, name, artifact_type, description, mime_type, sha256,
                  size_bytes, is_sanitized, metadata, created_by, created_at
    """), values)
    row = result.mappings().first()
    await db.execute(text("UPDATE proof_validations SET updated_at=NOW() WHERE id=:id"), {"id": validation_id})
    await db.commit()
    return _serialize(row)


@router.get("/{validation_id}/artifacts/{artifact_id}")
async def get_artifact(
    validation_id: str,
    artifact_id: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    await _validation(db, validation_id, current_user)
    result = await db.execute(text(
        "SELECT * FROM proof_artifacts WHERE id=:artifact_id AND validation_id=:validation_id"
    ), {"artifact_id": artifact_id, "validation_id": validation_id})
    row = result.mappings().first()
    if not row:
        raise HTTPException(404, "Artefacto no encontrado")
    return _serialize(row)
