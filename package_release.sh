#!/usr/bin/env bash
# AuditFabric — Empaquetador ZIP para despliegue en otro host

set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_NAME="auditfabric"
TIMESTAMP="$(date -u +%Y%m%d-%H%M%S)"
DIST_DIR="${PROJECT_DIR}/dist"
STAGING_DIR="${DIST_DIR}/${PROJECT_NAME}-${TIMESTAMP}"
ARCHIVE_PATH="${DIST_DIR}/${PROJECT_NAME}-${TIMESTAMP}.zip"

mkdir -p "${DIST_DIR}"
rm -rf "${STAGING_DIR}"
mkdir -p "${STAGING_DIR}"

copy_path() {
    local path="$1"
    cp -R "${PROJECT_DIR}/${path}" "${STAGING_DIR}/${path}"
}

copy_path backend
copy_path frontend
copy_path postgres
copy_path scripts
copy_path Dockerfile.full
copy_path docker-compose.yml
copy_path .env.example
copy_path README.md
copy_path LICENSE
copy_path install_ubuntu.sh

find "${STAGING_DIR}" -type d \( -name __pycache__ -o -name .git -o -name node_modules -o -name dist \) -prune -exec rm -rf {} +
find "${STAGING_DIR}" -type f \( -name '*.pyc' -o -name '.env' -o -name '*.log' \) -delete

cat > "${STAGING_DIR}/INSTALAR_EN_UBUNTU.txt" <<'EOF'
AuditFabric — despliegue en Ubuntu

1. Descomprimir el ZIP
2. Entrar al directorio del proyecto
3. Ejecutar:

   chmod +x install_ubuntu.sh
   ./install_ubuntu.sh

El script instala Docker, prepara .env y levanta el sistema.
EOF

(
    cd "${DIST_DIR}"
    if command -v zip >/dev/null 2>&1; then
        zip -rq "${ARCHIVE_PATH}" "$(basename "${STAGING_DIR}")"
    else
        python3 - "${ARCHIVE_PATH}" "$(basename "${STAGING_DIR}")" <<'PY'
import os
import sys
import zipfile

archive_path = sys.argv[1]
source_dir = sys.argv[2]

with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
    for root, _, files in os.walk(source_dir):
        for name in files:
            full_path = os.path.join(root, name)
            arcname = os.path.relpath(full_path, ".")
            zf.write(full_path, arcname)
PY
    fi
)

echo "ZIP generado: ${ARCHIVE_PATH}"
