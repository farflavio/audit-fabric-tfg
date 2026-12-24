"""Validación de secretos sin revelar valores en errores."""
import os

PLACEHOLDERS = {"change_me", "example_password", "replace_with_secure_value"}


def required_secret(name):
    value = os.getenv(name, "")
    if not value.strip() or value.strip().lower() in PLACEHOLDERS:
        raise RuntimeError(f"Configure {name} con un valor seguro en el entorno; no use placeholders.")
    return value
