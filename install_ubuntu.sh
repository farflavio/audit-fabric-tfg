#!/usr/bin/env bash
# AuditFabric — Instalador para Ubuntu 22.04+/24.04+
# Prepara Docker, genera .env seguro y levanta el stack.

set -euo pipefail

GREEN='\033[0;32m'
CYAN='\033[0;36m'
YELLOW='\033[1;33m'
RED='\033[0;31m'
NC='\033[0m'

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ENV_FILE="${PROJECT_DIR}/.env"
ENV_EXAMPLE="${PROJECT_DIR}/.env.example"
COMPOSE_FILE="${PROJECT_DIR}/docker-compose.yml"
APP_PORT_DEFAULT="8080"
COMPOSE_PROJECT_NAME="$(basename "${PROJECT_DIR}")"

log() {
    echo -e "${CYAN}→ $1${NC}"
}

ok() {
    echo -e "${GREEN}✓ $1${NC}"
}

warn() {
    echo -e "${YELLOW}⚠ $1${NC}"
}

fail() {
    echo -e "${RED}✗ $1${NC}"
    exit 1
}

require_file() {
    local file="$1"
    [ -f "$file" ] || fail "No existe ${file}"
}

run_as_root() {
    if [ "${EUID}" -eq 0 ]; then
        "$@"
    else
        sudo "$@"
    fi
}

ensure_ubuntu() {
    require_file /etc/os-release
    # shellcheck disable=SC1091
    . /etc/os-release
    case "${ID:-}" in
        ubuntu|debian) ;;
        *)
            fail "Este instalador está preparado para Ubuntu/Debian. Detectado: ${ID:-desconocido}"
            ;;
    esac
}

install_base_packages() {
    log "Instalando paquetes base"
    run_as_root apt-get update -y
    run_as_root apt-get install -y \
        ca-certificates curl gnupg lsb-release apt-transport-https \
        software-properties-common unzip zip openssl python3 sed grep gawk
    ok "Paquetes base instalados"
}

install_docker() {
    if command -v docker >/dev/null 2>&1 && docker compose version >/dev/null 2>&1; then
        ok "Docker y Docker Compose ya están disponibles"
        return
    fi

    log "Instalando Docker Engine y Compose Plugin"
    run_as_root install -m 0755 -d /etc/apt/keyrings
    curl -fsSL https://download.docker.com/linux/ubuntu/gpg | run_as_root gpg --dearmor -o /etc/apt/keyrings/docker.gpg
    run_as_root chmod a+r /etc/apt/keyrings/docker.gpg

    # shellcheck disable=SC1091
    . /etc/os-release
    echo \
        "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] \
https://download.docker.com/linux/${ID} ${VERSION_CODENAME} stable" | \
        run_as_root tee /etc/apt/sources.list.d/docker.list >/dev/null

    run_as_root apt-get update -y
    run_as_root apt-get install -y docker-ce docker-ce-cli containerd.io docker-buildx-plugin docker-compose-plugin
    run_as_root systemctl enable docker
    run_as_root systemctl start docker

    if ! getent group docker >/dev/null 2>&1; then
        run_as_root groupadd docker
    fi
    run_as_root usermod -aG docker "${SUDO_USER:-$USER}" || true

    ok "Docker instalado"
}

ensure_env() {
    require_file "${ENV_EXAMPLE}"
    python3 "${PROJECT_DIR}/scripts/init_env.py"
    ok "Archivo .env preparado; configuración existente conservada"
}

validate_project() {
    require_file "${COMPOSE_FILE}"
    require_file "${PROJECT_DIR}/Dockerfile.full"
    require_file "${PROJECT_DIR}/backend/requirements.txt"
    require_file "${PROJECT_DIR}/frontend/package.json"
}

start_stack() {
    log "Construyendo y levantando AuditFabric"
    cd "${PROJECT_DIR}"
    run_as_root docker compose down --remove-orphans || true
    run_as_root docker compose up --build -d
    ok "Contenedores iniciados"
}

wait_for_app() {
    local app_port
    app_port="$(grep '^APP_PORT=' "${ENV_FILE}" | tail -1 | cut -d= -f2)"
    app_port="${app_port:-${APP_PORT_DEFAULT}}"

    log "Esperando disponibilidad de la aplicación en el puerto ${app_port}"
    for _ in $(seq 1 60); do
        if curl -fsS "http://127.0.0.1:${app_port}/api/docs" >/dev/null 2>&1; then
            ok "La API responde correctamente"
            return
        fi
        sleep 5
    done

    warn "La API no respondió dentro del tiempo esperado"
    run_as_root docker compose logs --tail=80 app || true
}

print_summary() {
    local app_port
    local host_ip
    app_port="$(grep '^APP_PORT=' "${ENV_FILE}" | tail -1 | cut -d= -f2)"
    app_port="${app_port:-${APP_PORT_DEFAULT}}"
    host_ip="$(hostname -I 2>/dev/null | awk '{print $1}')"
    host_ip="${host_ip:-localhost}"

    echo
    echo -e "${GREEN}╔════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║  ✓ AuditFabric listo para usar            ║${NC}"
    echo -e "${GREEN}╚════════════════════════════════════════════╝${NC}"
    echo
    echo -e "  URL:       ${CYAN}http://${host_ip}:${app_port}${NC}"
    echo -e "  API docs:  ${CYAN}http://${host_ip}:${app_port}/api/docs${NC}"
    echo -e "  Usuario:   ${YELLOW}admin${NC}"
    echo "  Contraseña inicial: configurada en ADMIN_INITIAL_PASSWORD del .env local"
    echo
    echo "Comandos útiles:"
    echo "  docker compose logs -f app"
    echo "  docker compose ps"
    echo "  docker compose down"
    echo
    warn "Si el usuario actual no pertenece aún al grupo docker en esta sesión, usa sudo para los comandos Docker o vuelve a iniciar sesión."
}

main() {
    ensure_ubuntu
    validate_project
    install_base_packages
    install_docker
    ensure_env
    start_stack
    wait_for_app
    print_summary
}

main "$@"
