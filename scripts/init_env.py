#!/usr/bin/env python3
"""Crea configuración local aleatoria solo si .env todavía no existe."""
from pathlib import Path
import os
import re
import secrets

root = Path(__file__).resolve().parents[1]
target = root / ".env"
if target.exists():
    print("Se conserva el .env existente sin cambios.")
else:
    template = (root / ".env.example").read_text()
    def replace(match):
        return match.group(1) + "=" + secrets.token_hex(32)
    configured = re.sub(
        r"^([A-Z0-9_]*(?:PASSWORD|SECRET_KEY))=(?:CHANGE_ME|example_password|replace_with_secure_value)$",
        replace, template, flags=re.MULTILINE,
    )
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(configured)
    print(".env creado con secretos aleatorios. Consultalo localmente; no lo publiques.")
