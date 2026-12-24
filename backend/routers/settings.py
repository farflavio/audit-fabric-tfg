"""
Router de Configuración — Settings del sistema
APIs keys, AI config, proxy/privacidad, informes
"""

import os
import re
import uuid
from typing import Optional, List
from fastapi import APIRouter, Depends, HTTPException, UploadFile, File
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select, text
from pydantic import BaseModel
from datetime import datetime, timezone

from database import get_db
from auth import require_role, get_current_user, User

router = APIRouter()

# Tor/proxy deshabilitado temporalmente hasta corrección y validación.
TOR_PROXY_AVAILABLE = False

# Cache en memoria para no ir a DB en cada request
_settings_cache = {}
_cache_ts = 0
CACHE_TTL = 30  # segundos


async def get_setting(db: AsyncSession, key: str, default: str = "") -> str:
    """Obtiene un setting de la DB con cache."""
    global _settings_cache, _cache_ts
    import time
    now = time.time()
    if now - _cache_ts > CACHE_TTL:
        try:
            result = await db.execute(text("SELECT key, value FROM settings"))
            _settings_cache = {row.key: row.value for row in result}
            _cache_ts = now
        except Exception:
            return default
    if key == 'proxy_enabled' and not TOR_PROXY_AVAILABLE:
        return 'false'
    return _settings_cache.get(key, default) or default


async def get_all_settings(db: AsyncSession) -> dict:
    try:
        result = await db.execute(
            text("SELECT key, value, description, category, is_secret, updated_at FROM settings ORDER BY category, key")
        )
        rows = result.fetchall()
    except Exception:
        return {}
    settings = {}
    for row in rows:
        settings[row.key] = {
            "value": "***" if row.is_secret and row.value else row.value,
            "raw_value": row.value,
            "description": row.description,
            "category": row.category,
            "is_secret": row.is_secret,
            "updated_at": row.updated_at.isoformat() if row.updated_at else None,
            "configured": bool(row.value and row.value.strip()),
        }
    if not TOR_PROXY_AVAILABLE and 'proxy_enabled' in settings:
        settings['proxy_enabled']['value'] = 'false'
        settings['proxy_enabled']['raw_value'] = 'false'
    return settings


class SettingUpdate(BaseModel):
    value: str


class BulkSettingsUpdate(BaseModel):
    settings: dict  # {key: value}


@router.post("/upload-logo")
async def upload_logo(
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user),
):
    """Sube un logo para usar en documentos e informes."""
    allowed = {
        "image/png": ".png",
        "image/jpeg": ".jpg",
        "image/webp": ".webp",
    }
    content_type = (file.content_type or "").lower()
    if content_type not in allowed:
        raise HTTPException(400, "Formato no permitido. Usá PNG, JPG o WEBP.")

    data = await file.read()
    if len(data) > 2 * 1024 * 1024:
        raise HTTPException(400, "El logo no puede superar 2 MB.")

    upload_dir = "/app/uploads/branding"
    os.makedirs(upload_dir, exist_ok=True)
    base = re.sub(r"[^a-zA-Z0-9_-]+", "-", os.path.splitext(file.filename or "logo")[0]).strip("-")[:48] or "logo"
    filename = f"{base}-{uuid.uuid4().hex[:10]}{allowed[content_type]}"
    path = os.path.join(upload_dir, filename)
    with open(path, "wb") as f:
        f.write(data)

    return {
        "url": f"/uploads/branding/{filename}",
        "filename": filename,
        "content_type": content_type,
        "size_bytes": len(data),
    }


@router.get("/")
async def list_settings(
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    """Lista todos los settings agrupados por categoría."""
    all_settings = await get_all_settings(db)

    # Agrupar por categoría
    grouped = {}
    for key, data in all_settings.items():
        cat = data["category"]
        if cat not in grouped:
            grouped[cat] = {}
        grouped[cat][key] = {k: v for k, v in data.items() if k != "raw_value"}

    return grouped


@router.get("/{key}")
async def get_one_setting(
    key: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    result = await db.execute(
        text("SELECT key, value, description, category, is_secret FROM settings WHERE key = :key"),
        {"key": key}
    )
    row = result.fetchone()
    if not row:
        raise HTTPException(404, f"Setting '{key}' no encontrado")
    return {
        "key": row.key,
        "value": "***" if row.is_secret and row.value else row.value,
        "description": row.description,
        "category": row.category,
        "is_secret": row.is_secret,
        "configured": bool(row.value and row.value.strip()),
    }


@router.patch("/{key}")
async def update_setting(
    key: str,
    data: SettingUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    global _settings_cache, _cache_ts
    if key == 'proxy_enabled' and not TOR_PROXY_AVAILABLE and data.value.lower() != 'false':
        raise HTTPException(409, "Tor/proxy temporalmente deshabilitado")
    if key == "ai_system_prompt" and len(data.value) > 12000:
        raise HTTPException(422, "El prompt IA no puede superar 12.000 caracteres")
    result = await db.execute(
        text("SELECT key FROM settings WHERE key = :key"), {"key": key}
    )
    if not result.fetchone():
        raise HTTPException(404, f"Setting '{key}' no encontrado")

    await db.execute(
        text("UPDATE settings SET value = :value, updated_at = NOW() WHERE key = :key"),
        {"key": key, "value": data.value}
    )
    await db.commit()

    # Invalidar cache
    _settings_cache = {}
    _cache_ts = 0

    return {"message": "Actualizado", "key": key}


@router.post("/bulk")
async def bulk_update_settings(
    data: BulkSettingsUpdate,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    """Actualiza múltiples settings de una vez."""
    global _settings_cache, _cache_ts
    if not TOR_PROXY_AVAILABLE and 'proxy_enabled' in data.settings and str(data.settings['proxy_enabled']).lower() != 'false':
        raise HTTPException(409, "Tor/proxy temporalmente deshabilitado")
    if "ai_system_prompt" in data.settings and len(str(data.settings["ai_system_prompt"])) > 12000:
        raise HTTPException(422, "El prompt IA no puede superar 12.000 caracteres")
    updated = []
    for key, value in data.settings.items():
        result = await db.execute(
            text("SELECT key FROM settings WHERE key = :key"), {"key": key}
        )
        if result.fetchone():
            await db.execute(
                text("UPDATE settings SET value = :value, updated_at = NOW() WHERE key = :key"),
                {"key": key, "value": str(value)}
            )
            updated.append(key)

    await db.commit()
    _settings_cache = {}
    _cache_ts = 0
    return {"message": f"{len(updated)} settings actualizados", "updated": updated}


@router.post("/test/{service}")
async def test_api_connection(
    service: str,
    db: AsyncSession = Depends(get_db),
    current_user: User = Depends(require_role("admin")),
):
    """Prueba la conexión a un servicio externo."""
    import httpx

    all_s = await get_all_settings(db)

    if service == "hibp":
        key = all_s.get("hibp_api_key", {}).get("raw_value", "")
        if not key:
            return {"ok": False, "message": "API key no configurada"}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.get(
                    "https://haveibeenpwned.com/api/v3/breachedaccount/test@example.com",
                    headers={"hibp-api-key": key, "User-Agent": "AuditFabric"}
                )
            if r.status_code in [200, 404]:
                return {"ok": True, "message": "HIBP API key válida"}
            elif r.status_code == 401:
                return {"ok": False, "message": "API key inválida"}
            else:
                return {"ok": False, "message": f"Error HTTP {r.status_code}"}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    elif service == "abuseipdb":
        key = all_s.get("abuseipdb_api_key", {}).get("raw_value", "")
        if not key:
            return {"ok": False, "message": "API key no configurada"}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.get(
                    "https://api.abuseipdb.com/api/v2/check",
                    params={"ipAddress": "8.8.8.8", "maxAgeInDays": 1},
                    headers={"Key": key, "Accept": "application/json"}
                )
            if r.status_code == 200:
                return {"ok": True, "message": "AbuseIPDB API key válida"}
            elif r.status_code == 401:
                return {"ok": False, "message": "API key inválida"}
            else:
                return {"ok": False, "message": f"Error HTTP {r.status_code}"}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    elif service == "anthropic":
        key = all_s.get("anthropic_api_key", {}).get("raw_value", "")
        if not key:
            return {"ok": False, "message": "API key no configurada"}
        try:
            import anthropic
            client = anthropic.Anthropic(api_key=key)
            r = client.messages.create(
                model="claude-haiku-4-5-20251001",
                max_tokens=10,
                messages=[{"role": "user", "content": "hi"}]
            )
            return {"ok": True, "message": "Anthropic API key válida"}
        except Exception as e:
            return {"ok": False, "message": str(e)[:100]}

    elif service == "gemini":
        key = all_s.get("gemini_api_key", {}).get("raw_value", "")
        if not key:
            return {"ok": False, "message": "API key no configurada"}
        model = all_s.get("gemini_model", {}).get("raw_value", "") or "gemini-2.5-flash-lite"
        base = all_s.get("gemini_api_base", {}).get("raw_value", "") or "https://generativelanguage.googleapis.com/v1beta"
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                r = await client.post(
                    f"{base.rstrip('/')}/models/{model}:generateContent",
                    params={"key": key},
                    json={
                        "contents": [
                            {
                                "role": "user",
                                "parts": [{"text": "Respond only with the word OK."}],
                            }
                        ],
                        "generationConfig": {"maxOutputTokens": 4, "temperature": 0.1},
                    },
                    headers={"Content-Type": "application/json"},
                )
            if r.status_code == 200:
                return {"ok": True, "message": f"Gemini API key válida ({model})"}
            if r.status_code in [401, 403]:
                return {"ok": False, "message": "API key inválida"}
            return {"ok": False, "message": f"Error HTTP {r.status_code}"}
        except Exception as e:
            return {"ok": False, "message": str(e)[:100]}

    elif service == "shodan":
        key = (all_s.get("shodan_api_key", {}).get("raw_value", "") or "").strip()
        if not key:
            return {"ok": False, "message": "API key de Shodan no configurada"}
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                r = await client.get("https://api.shodan.io/api-info", params={"key": key})
            if r.status_code == 200:
                data = r.json()
                return {"ok": True, "message": f"Shodan OK — Plan: {data.get('plan','?')}, créditos de búsqueda: {data.get('query_credits','?')}"}
            if r.status_code == 401:
                message = "Shodan devolvió HTTP 401: clave no reconocida o no autorizada."
            elif r.status_code == 403:
                message = "Shodan devolvió HTTP 403: acceso denegado. Revisá los permisos y el plan de la cuenta."
            elif r.status_code == 429:
                message = "Shodan devolvió HTTP 429: límite de solicitudes alcanzado."
            elif r.status_code >= 500:
                message = f"Shodan devolvió HTTP {r.status_code}: error temporal del servicio."
            else:
                message = f"Shodan devolvió HTTP {r.status_code}. Revisá los límites o permisos de la cuenta."
            return {"ok": False, "message": message}
        except httpx.TimeoutException:
            return {"ok": False, "message": "Shodan: tiempo de espera agotado; revisá conectividad desde el servidor."}
        except httpx.RequestError:
            return {"ok": False, "message": "Shodan: fallo de conexión HTTPS desde el servidor (DNS, TLS o red)."}
        except (ValueError, TypeError):
            return {"ok": False, "message": "Shodan: respuesta inesperada al consultar el plan de la cuenta."}

    elif service == "hudsonrock":
        key = all_s.get("hudsonrock_api_key", {}).get("raw_value", "")
        if not key:
            return {"ok": False, "message": "API key no configurada"}
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                r = await client.post(
                    "https://api.hudsonrock.com/json/v3/search-by-domain/overview",
                    json={"domains": ["example.com"]},
                    headers={
                        "accept": "application/json",
                        "content-type": "application/json",
                        "api-key": key,
                    },
                )
            if r.status_code == 200:
                return {"ok": True, "message": "Hudson Rock API key válida"}
            if r.status_code in [401, 403]:
                return {"ok": False, "message": "API key inválida"}
            return {"ok": False, "message": f"Error HTTP {r.status_code}"}
        except Exception as e:
            return {"ok": False, "message": str(e)}

    elif service == "leakix":
        key = all_s.get("leakix_api_key", {}).get("raw_value", "") or os.getenv("LEAKIX_API_KEY", "")
        if not key:
            return {"ok": False, "message": "API key no configurada"}
        try:
            async with httpx.AsyncClient(timeout=15) as client:
                r = await client.get(
                    "https://leakix.net/domain/leakix.net",
                    headers={"Accept": "application/json", "api-key": key},
                )
            if r.status_code == 200:
                return {"ok": True, "message": "LeakIX API key válida"}
            if r.status_code in [401, 403]:
                return {"ok": False, "message": "API key inválida"}
            return {"ok": False, "message": f"Error HTTP {r.status_code}"}
        except Exception as e:
            return {"ok": False, "message": str(e)[:100]}

    elif service == "tor":
        if not TOR_PROXY_AVAILABLE:
            return {"ok": False, "message": "Tor/proxy temporalmente deshabilitado"}
        try:
            async with httpx.AsyncClient(
                proxies={"all://": "socks5://127.0.0.1:9050"}, timeout=15
            ) as client:
                r = await client.get("https://check.torproject.org/api/ip")
            data = r.json()
            if data.get("IsTor"):
                return {"ok": True, "message": f"Tor activo — IP: {data.get('IP','?')}"}
            else:
                return {"ok": False, "message": f"No usa Tor — IP: {data.get('IP','?')}"}
        except Exception as e:
            return {"ok": False, "message": f"Tor no disponible: {str(e)[:80]}"}

    raise HTTPException(400, f"Servicio '{service}' no reconocido")
