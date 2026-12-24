"""
Router de RoE (Rules of Engagement, reglas de compromiso) + Evidence Manager + Retesting + Detection Rules
"""
import os, base64
import ipaddress
from urllib.parse import urlparse
from typing import Optional, List
from datetime import timezone
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import text
from pydantic import BaseModel
from datetime import date, datetime

from database import get_db
from auth import get_current_user, get_project_for_user, User

router = APIRouter()

# ─── RoE (Rules of Engagement, reglas de compromiso) ────────

class RoECreate(BaseModel):
    project_id: str
    start_date: Optional[date] = None
    end_date: Optional[date] = None
    testing_hours: Optional[str] = None
    excluded_ips: Optional[str] = None
    excluded_paths: Optional[str] = None
    max_request_rate: int = 100
    emergency_contact: Optional[str] = None
    authorization_letter: Optional[str] = None
    methodology: str = "PTES"
    pentest_type: str = "blackbox"
    notes: Optional[str] = None
    signed_by: Optional[str] = None


class ToolPolicyRequest(BaseModel):
    tool: str
    target: Optional[str] = None


def build_readiness_status(roe: Optional[dict], project_scope: Optional[str]) -> dict:
    if not roe:
        return {
            "ready": False,
            "score": 0,
            "status": "missing",
            "checks": {
                "authorization_letter": False,
                "date_window": False,
                "testing_hours": False,
                "methodology": False,
                "signed_by": False,
                "scope_defined": bool(project_scope and project_scope.strip()),
                "rate_limit_defined": False,
            },
            "missing": [
                "RoE (Rules of Engagement, reglas de compromiso) no cargadas",
            ],
        }

    checks = {
        "authorization_letter": bool(roe.get("authorization_letter")),
        "date_window": bool(roe.get("start_date") and roe.get("end_date")),
        "testing_hours": bool(roe.get("testing_hours")),
        "methodology": bool(roe.get("methodology")),
        "signed_by": bool(roe.get("signed_by")),
        "scope_defined": bool(project_scope and project_scope.strip()),
        "rate_limit_defined": roe.get("max_request_rate") is not None and int(roe.get("max_request_rate") or 0) >= 0,
    }
    missing = [k for k, ok in checks.items() if not ok]
    score = int((sum(1 for ok in checks.values() if ok) / len(checks)) * 100)
    return {
        "ready": len(missing) == 0,
        "score": score,
        "status": "ready" if len(missing) == 0 else "partial",
        "checks": checks,
        "missing": missing,
    }


def _target_scope_status(project_scope: Optional[str], target: Optional[str], strict: bool = False) -> dict:
    scope = (project_scope or "").strip()
    tgt = (target or "").strip()
    if not tgt:
        return {"in_scope": None, "reason": "sin_target"}
    if not scope:
        return {"in_scope": None, "reason": "scope_no_definido"}

    normalized_target = tgt.lower()
    parsed = urlparse(tgt if "://" in tgt else f"scheme://{tgt}")
    target_host = (parsed.hostname or "").lower()
    target_path = (parsed.path or "").lower()

    try:
        target_ip = ipaddress.ip_address(target_host or tgt)
    except ValueError:
        target_ip = None

    scope_entries = _normalize_list(scope)
    for entry in scope_entries:
        if normalized_target == entry:
            return {"in_scope": True, "reason": "match_exacto"}

        try:
            network = ipaddress.ip_network(entry, strict=False)
            if target_ip and target_ip in network:
                return {"in_scope": True, "reason": "match_cidr"}
        except ValueError:
            pass

        if target_host:
            host_entry = entry
            if "://" in entry:
                host_entry = (urlparse(entry).hostname or "").lower()
            if host_entry and (target_host == host_entry or target_host.endswith(f".{host_entry}")):
                return {"in_scope": True, "reason": "match_host"}

        if not strict and entry.startswith("/") and target_path and target_path.startswith(entry):
            return {"in_scope": True, "reason": "match_path"}

        if not strict and entry in normalized_target:
            return {"in_scope": True, "reason": "match_textual"}

    return {"in_scope": False, "reason": "target_no_encontrado_en_scope"}


def build_tool_policy(tool: str, readiness: dict, roe: Optional[dict], project_scope: Optional[str], target: Optional[str]) -> dict:
    tool_key = (tool or "").strip().lower()
    scope_status = _target_scope_status(project_scope, target, strict=tool_key in {"nmap", "nuclei", "zap"})
    hours_status = _time_in_window(roe.get("testing_hours") if roe else None)
    high_impact = {"hydra", "masscan", "sqlmap", "kerbrute", "impacket", "netexec", "exploit-validation"}
    medium_impact = {"nmap", "nuclei", "zap", "ffuf", "gobuster", "enum4linux", "sslscan"}

    required = ["scope_defined"]
    if tool_key in high_impact:
        required += ["authorization_letter", "date_window", "rate_limit_defined"]
    elif tool_key in medium_impact:
        required += ["date_window"]
    if tool_key in {"nmap", "nuclei", "zap"}:
        required += ["authorization_letter", "testing_hours", "methodology", "signed_by", "rate_limit_defined"]

    missing = [check for check in required if not readiness["checks"].get(check, False)]
    warnings = []
    if tool_key in {"nmap", "nuclei", "zap"} and readiness["checks"].get("date_window"):
        try:
            start = date.fromisoformat(str(roe["start_date"]))
            end = date.fromisoformat(str(roe["end_date"]))
            if not start <= datetime.now(timezone.utc).date() <= end:
                warnings.append("fuera_de_ventana_de_fechas")
        except (ValueError, TypeError):
            warnings.append("ventana_de_fechas_invalida")
    if scope_status["in_scope"] is False:
        warnings.append("target_fuera_de_scope_textual")
    excluded_ips = _normalize_list(roe.get("excluded_ips") if roe else "")
    excluded_paths = _normalize_list(roe.get("excluded_paths") if roe else "")
    lowered_target = (target or "").strip().lower()
    if lowered_target and any(item in lowered_target for item in excluded_ips):
        warnings.append("target_marcado_como_excluido")
    if lowered_target and any(item in lowered_target for item in excluded_paths):
        warnings.append("path_marcado_como_excluido")
    if tool_key in high_impact:
        warnings.append("tecnica_de_alto_impacto")
    if tool_key in {"nmap", "nuclei", "zap"} and hours_status["active"] is None:
        warnings.append("ventana_horaria_invalida")
    if hours_status["defined"] and hours_status["active"] is False:
        warnings.append("fuera_de_ventana_horaria")

    return {
        "tool": tool_key,
        "allowed": len(missing) == 0
            and scope_status["in_scope"] is True
            and "target_marcado_como_excluido" not in warnings
            and "path_marcado_como_excluido" not in warnings
            and "fuera_de_ventana_de_fechas" not in warnings
            and "ventana_de_fechas_invalida" not in warnings
            and "fuera_de_ventana_horaria" not in warnings
            and "ventana_horaria_invalida" not in warnings,
        "risk_tier": "high" if tool_key in high_impact else "medium" if tool_key in medium_impact else "low",
        "required_checks": required,
        "missing_checks": missing,
        "warnings": warnings,
        "scope_status": scope_status,
        "hours_status": hours_status,
        "recommended_rate_limit": roe.get("max_request_rate") if roe else None,
        "pentest_type": roe.get("pentest_type") if roe else None,
        "methodology": roe.get("methodology") if roe else None,
    }


@router.get("/roe/{project_id}")
async def get_roe(project_id: str, db: AsyncSession = Depends(get_db),
                  current_user: User = Depends(get_current_user)):
    await get_project_for_user(db, project_id, current_user)
    r = await db.execute(text("SELECT * FROM rules_of_engagement WHERE project_id = :pid"),
                         {"pid": project_id})
    row = r.fetchone()
    if not row:
        return None
    return dict(zip(r.keys(), row))


@router.post("/roe")
async def upsert_roe(data: RoECreate, db: AsyncSession = Depends(get_db),
                     current_user: User = Depends(get_current_user)):
    await get_project_for_user(db, data.project_id, current_user)
    await db.execute(text("""
        INSERT INTO rules_of_engagement
            (project_id, start_date, end_date, testing_hours, excluded_ips,
             excluded_paths, max_request_rate, emergency_contact,
             authorization_letter, methodology, pentest_type, notes, signed_by)
        VALUES
            (:pid, :sd, :ed, :th, :eips, :epaths, :rate, :ec, :al, :meth, :ptype, :notes, :sb)
        ON CONFLICT (project_id) DO UPDATE SET
            start_date = EXCLUDED.start_date,
            end_date = EXCLUDED.end_date,
            testing_hours = EXCLUDED.testing_hours,
            excluded_ips = EXCLUDED.excluded_ips,
            excluded_paths = EXCLUDED.excluded_paths,
            max_request_rate = EXCLUDED.max_request_rate,
            emergency_contact = EXCLUDED.emergency_contact,
            authorization_letter = EXCLUDED.authorization_letter,
            methodology = EXCLUDED.methodology,
            pentest_type = EXCLUDED.pentest_type,
            notes = EXCLUDED.notes,
            signed_by = EXCLUDED.signed_by,
            updated_at = NOW()
    """), {
        "pid": data.project_id, "sd": data.start_date, "ed": data.end_date,
        "th": data.testing_hours, "eips": data.excluded_ips,
        "epaths": data.excluded_paths, "rate": data.max_request_rate,
        "ec": data.emergency_contact, "al": data.authorization_letter,
        "meth": data.methodology, "ptype": data.pentest_type,
        "notes": data.notes, "sb": data.signed_by
    })
    await db.commit()
    return {"message": "RoE (Rules of Engagement, reglas de compromiso) guardadas"}


@router.get("/roe/{project_id}/readiness")
async def get_roe_readiness(project_id: str, db: AsyncSession = Depends(get_db),
                            current_user: User = Depends(get_current_user)):
    project = await get_project_for_user(db, project_id, current_user)
    r = await db.execute(text("SELECT * FROM rules_of_engagement WHERE project_id = :pid"), {"pid": project_id})
    row = r.fetchone()
    roe = dict(zip(r.keys(), row)) if row else None
    readiness = build_readiness_status(roe, project.scope)
    return {
        "project_id": project_id,
        "project_name": project.name,
        "roe": roe,
        "readiness": readiness,
    }


@router.post("/roe/{project_id}/tool-policy")
async def get_tool_policy(project_id: str, data: ToolPolicyRequest,
                          db: AsyncSession = Depends(get_db),
                          current_user: User = Depends(get_current_user)):
    project = await get_project_for_user(db, project_id, current_user)
    r = await db.execute(text("SELECT * FROM rules_of_engagement WHERE project_id = :pid"), {"pid": project_id})
    row = r.fetchone()
    roe = dict(zip(r.keys(), row)) if row else None
    readiness = build_readiness_status(roe, project.scope)
    policy = build_tool_policy(data.tool, readiness, roe, project.scope, data.target)
    return {
        "project_id": project_id,
        "project_name": project.name,
        "target": data.target,
        "readiness": readiness,
        "policy": policy,
    }


# ─── Evidence Manager ────────────────────────────────────────

class EvidenceCreate(BaseModel):
    project_id: str
    vuln_id: Optional[str] = None
    filename: str
    description: Optional[str] = None
    evidence_type: str = "screenshot"
    data: str  # base64


@router.get("/evidence")
async def list_evidence(
    project_id: Optional[str] = None,
    vuln_id: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if project_id:
        await get_project_for_user(db, project_id, current_user)
    q = "SELECT id, project_id, vuln_id, filename, description, evidence_type, size_bytes, created_at FROM evidences WHERE 1=1"
    params = {}
    if project_id: q += " AND project_id = :pid"; params["pid"] = project_id
    if vuln_id:    q += " AND vuln_id = :vid";    params["vid"] = vuln_id
    q += " ORDER BY created_at DESC"
    r = await db.execute(text(q), params)
    rows = r.fetchall()
    return [dict(zip(r.keys(), row)) for row in rows]


@router.post("/evidence", status_code=201)
async def create_evidence(data: EvidenceCreate, db: AsyncSession = Depends(get_db),
                          current_user: User = Depends(get_current_user)):
    await get_project_for_user(db, data.project_id, current_user)
    size = len(data.data.encode()) if data.data else 0
    await db.execute(text("""
        INSERT INTO evidences (project_id, vuln_id, filename, description, evidence_type, data, size_bytes, uploaded_by)
        VALUES (:pid, :vid, :fn, :desc, :etype, :data, :size, :uid)
    """), {
        "pid": data.project_id, "vid": data.vuln_id, "fn": data.filename,
        "desc": data.description, "etype": data.evidence_type,
        "data": data.data, "size": size, "uid": str(current_user.id)
    })
    await db.commit()
    return {"message": "Evidencia guardada"}


@router.get("/evidence/{evidence_id}")
async def get_evidence(evidence_id: str, db: AsyncSession = Depends(get_db),
                       current_user: User = Depends(get_current_user)):
    r = await db.execute(text("SELECT * FROM evidences WHERE id = :id"), {"id": evidence_id})
    row = r.fetchone()
    if not row:
        raise HTTPException(404, "Evidencia no encontrada")
    evidence = dict(zip(r.keys(), row))
    await get_project_for_user(db, str(evidence["project_id"]), current_user)
    return evidence


@router.delete("/evidence/{evidence_id}")
async def delete_evidence(evidence_id: str, db: AsyncSession = Depends(get_db),
                          current_user: User = Depends(get_current_user)):
    r = await db.execute(text("SELECT project_id FROM evidences WHERE id = :id"), {"id": evidence_id})
    row = r.fetchone()
    if not row:
        raise HTTPException(404, "Evidencia no encontrada")
    await get_project_for_user(db, str(row[0]), current_user)
    await db.execute(text("DELETE FROM evidences WHERE id = :id"), {"id": evidence_id})
    await db.commit()
    return {"message": "Eliminado"}


# ─── Retesting ──────────────────────────────────────────────

class RetestCreate(BaseModel):
    vuln_id: str
    project_id: str
    scheduled_date: str
    notes: str


class RetestUpdate(BaseModel):
    status: Optional[str] = None  # pending | in_progress | fixed | not_fixed | partial
    notes: Optional[str] = None
    completed_date: Optional[str] = None


def _normalize_list(value: Optional[str]) -> List[str]:
    if not value:
        return []
    for sep in ["\n", ";", "\t"]:
        value = value.replace(sep, ",")
    return [item.strip().lower() for item in value.split(",") if item.strip()]


def _time_in_window(testing_hours: Optional[str]) -> dict:
    if not testing_hours:
        return {"defined": False, "active": None, "reason": "horario_no_definido"}

    raw = testing_hours.strip().lower().replace(" ", "")
    separator = "-" if "-" in raw else "to" if "to" in raw else None
    if not separator:
        return {"defined": True, "active": None, "reason": "formato_no_reconocido", "raw": testing_hours}

    parts = raw.split(separator)
    if len(parts) != 2:
        return {"defined": True, "active": None, "reason": "rango_invalido", "raw": testing_hours}

    def parse_part(part: str) -> Optional[int]:
        if ":" in part:
            hh, mm = part.split(":", 1)
        else:
            hh, mm = part, "00"
        try:
            hour, minute = int(hh), int(mm)
            if not 0 <= hour <= 23 or not 0 <= minute <= 59:
                return None
            return hour * 60 + minute
        except ValueError:
            return None

    start = parse_part(parts[0])
    end = parse_part(parts[1])
    if start is None or end is None:
        return {"defined": True, "active": None, "reason": "hora_invalida", "raw": testing_hours}

    now = datetime.now(timezone.utc)
    current = now.hour * 60 + now.minute
    active = start <= current <= end if start <= end else (current >= start or current <= end)
    return {
        "defined": True,
        "active": active,
        "reason": "ok",
        "raw": testing_hours,
        "current_utc": now.strftime("%H:%M"),
    }


@router.get("/retests")
async def list_retests(
    project_id: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if project_id:
        await get_project_for_user(db, project_id, current_user)
    q = """
        SELECT r.*, v.title as vuln_title, v.severity as vuln_severity
        FROM retests r
        LEFT JOIN vulnerabilities v ON r.vuln_id = v.id
        WHERE 1=1
    """
    params = {}
    if project_id: q += " AND r.project_id = :pid"; params["pid"] = project_id
    q += " ORDER BY r.created_at DESC"
    result = await db.execute(text(q), params)
    rows = result.fetchall()
    return [dict(zip(result.keys(), row)) for row in rows]


@router.post("/retests", status_code=201)
async def create_retest(data: RetestCreate, db: AsyncSession = Depends(get_db),
                        current_user: User = Depends(get_current_user)):
    await get_project_for_user(db, data.project_id, current_user)
    if len((data.notes or "").strip()) < 12:
        raise HTTPException(400, "El retest requiere notas iniciales con al menos 12 caracteres")
    await db.execute(text("""
        INSERT INTO retests (vuln_id, project_id, requested_by, scheduled_date, notes)
        VALUES (:vid, :pid, :uid, :sd, :notes)
    """), {
        "vid": data.vuln_id, "pid": data.project_id,
        "uid": str(current_user.id),
        "sd": data.scheduled_date, "notes": data.notes
    })
    # Marcar vuln como in_progress
    await db.execute(text("UPDATE vulnerabilities SET status = 'in_progress' WHERE id = :vid"),
                     {"vid": data.vuln_id})
    await db.commit()
    return {"message": "Retest programado"}


@router.patch("/retests/{retest_id}")
async def update_retest(retest_id: str, data: RetestUpdate,
                        db: AsyncSession = Depends(get_db),
                        current_user: User = Depends(get_current_user)):
    scope_row = await db.execute(text("SELECT project_id, vuln_id FROM retests WHERE id = :id"), {"id": retest_id})
    row = scope_row.fetchone()
    if not row:
        raise HTTPException(404, "Retest no encontrado")
    await get_project_for_user(db, str(row[0]), current_user)
    vuln_id = str(row[1])
    final_statuses = {"fixed", "not_fixed", "partial"}

    if data.status in final_statuses and len((data.notes or "").strip()) < 12:
        raise HTTPException(400, "Para cerrar un retest se requieren notas con suficiente detalle")
    if data.status == "fixed":
        evidence_result = await db.execute(text("SELECT COUNT(*) FROM evidences WHERE vuln_id = :vid"), {"vid": vuln_id})
        if int(evidence_result.scalar() or 0) == 0:
            raise HTTPException(400, "No se puede marcar como fixed sin al menos una evidencia asociada")

    updates = []
    params = {"id": retest_id}
    if data.status:
        updates.append("status = :status")
        params["status"] = data.status
    if data.notes:
        updates.append("notes = :notes")
        params["notes"] = data.notes
    if data.completed_date:
        updates.append("completed_date = :cd")
        params["cd"] = data.completed_date
        updates.append("tested_by = :tester")
        params["tester"] = str(current_user.id)
    elif data.status in final_statuses:
        updates.append("completed_date = NOW()")
        updates.append("tested_by = :tester")
        params["tester"] = str(current_user.id)

    if updates:
        await db.execute(text(f"UPDATE retests SET {', '.join(updates)} WHERE id = :id"), params)

        # Actualizar vuln según resultado del retest
        if data.status == "fixed":
            await db.execute(text("UPDATE vulnerabilities SET status = 'resolved' WHERE id = :vid"),
                             {"vid": vuln_id})
        elif data.status in {"not_fixed", "partial"}:
            await db.execute(text("UPDATE vulnerabilities SET status = 'in_progress' WHERE id = :vid"),
                             {"vid": vuln_id})
        await db.commit()
    return {"message": "Retest actualizado"}


# ─── Detection Rules ────────────────────────────────────────

class DetectionRuleCreate(BaseModel):
    project_id: str
    vuln_id: Optional[str] = None
    rule_type: str  # sigma | yara | suricata
    title: str
    content: str
    description: Optional[str] = None
    mitre_technique: Optional[str] = None
    severity: str = "medium"


@router.get("/detection-rules")
async def list_detection_rules(
    project_id: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(get_current_user),
):
    if project_id:
        await get_project_for_user(db, project_id, current_user)
    q = "SELECT * FROM detection_rules WHERE 1=1"
    params = {}
    if project_id: q += " AND project_id = :pid"; params["pid"] = project_id
    q += " ORDER BY created_at DESC"
    result = await db.execute(text(q), params)
    rows = result.fetchall()
    return [dict(zip(result.keys(), row)) for row in rows]


@router.post("/detection-rules", status_code=201)
async def create_detection_rule(data: DetectionRuleCreate, db: AsyncSession = Depends(get_db),
                                 current_user: User = Depends(get_current_user)):
    await get_project_for_user(db, data.project_id, current_user)
    await db.execute(text("""
        INSERT INTO detection_rules (project_id, vuln_id, rule_type, title, content,
                                      description, mitre_technique, severity, generated_by)
        VALUES (:pid, :vid, :rtype, :title, :content, :desc, :mitre, :sev, 'manual')
    """), {
        "pid": data.project_id, "vid": data.vuln_id, "rtype": data.rule_type,
        "title": data.title, "content": data.content, "desc": data.description,
        "mitre": data.mitre_technique, "sev": data.severity
    })
    await db.commit()
    return {"message": "Regla guardada"}


@router.delete("/detection-rules/{rule_id}")
async def delete_detection_rule(rule_id: str, db: AsyncSession = Depends(get_db),
                                 current_user: User = Depends(get_current_user)):
    r = await db.execute(text("SELECT project_id FROM detection_rules WHERE id = :id"), {"id": rule_id})
    row = r.fetchone()
    if not row:
        raise HTTPException(404, "Regla no encontrada")
    await get_project_for_user(db, str(row[0]), current_user)
    await db.execute(text("DELETE FROM detection_rules WHERE id = :id"), {"id": rule_id})
    await db.commit()
    return {"message": "Eliminado"}
