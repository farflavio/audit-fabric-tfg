#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

WITH_OPENVAS=false
WITH_HEAVY=false
WITH_AI=false
WITH_DEMO=false

usage() {
  cat <<'EOF'
Uso:
  ./startsistema.sh              Levanta AuditFabric core
  ./startsistema.sh --openvas    Levanta AuditFabric + OpenVAS/GVM
  ./startsistema.sh --ai         Levanta AuditFabric + IA local gratuita
  ./startsistema.sh --demo       Levanta AuditFabric + laboratorio interno Juice Shop
  ./startsistema.sh --heavy      Levanta AuditFabric + servicios pesados

URLs por defecto:
  AuditFabric: http://127.0.0.1:8080
  OpenVAS:     http://127.0.0.1:9392
  BloodHound:  http://127.0.0.1:8081
  Ollama IA:   http://127.0.0.1:11434
EOF
}

for arg in "$@"; do
  case "$arg" in
    --openvas) WITH_OPENVAS=true ;;
    --ai) WITH_AI=true ;;
    --demo) WITH_DEMO=true ;;
    --heavy) WITH_HEAVY=true ;;
    -h|--help) usage; exit 0 ;;
    *) echo "ERROR: opcion desconocida: $arg" >&2; usage; exit 1 ;;
  esac
done

if ! command -v docker >/dev/null 2>&1; then
  echo "ERROR: Docker no esta instalado o no esta en el PATH." >&2
  exit 1
fi

if ! docker compose version >/dev/null 2>&1; then
  echo "ERROR: Docker Compose v2 no esta disponible." >&2
  exit 1
fi

if [ ! -f .env ]; then
  if [ -f .env.example ]; then
    python3 scripts/init_env.py
    echo "Creado .env con secretos aleatorios. Revisalo localmente antes de compartir accesos."
  else
    echo "ERROR: falta .env y no existe .env.example para generarlo." >&2
    exit 1
  fi
fi

APP_PORT="$(sed -n 's/^APP_PORT=//p' .env | tail -n 1)"
APP_PORT="${APP_PORT:-8080}"
OPENVAS_PORT="$(sed -n 's/^OPENVAS_PORT=//p' .env | tail -n 1)"
OPENVAS_PORT="${OPENVAS_PORT:-9392}"
BLOODHOUND_PORT="$(sed -n 's/^BLOODHOUND_PORT=//p' .env | tail -n 1)"
BLOODHOUND_PORT="${BLOODHOUND_PORT:-8081}"
OLLAMA_PORT="$(sed -n 's/^OLLAMA_PORT=//p' .env | tail -n 1)"
OLLAMA_PORT="${OLLAMA_PORT:-11434}"
OLLAMA_MODEL="$(sed -n 's/^OLLAMA_MODEL=//p' .env | tail -n 1)"
OLLAMA_MODEL="${OLLAMA_MODEL:-qwen2.5:1.5b}"
HOST_IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
HOST_IP="${HOST_IP:-127.0.0.1}"

echo "Levantando AuditFabric en http://127.0.0.1:${APP_PORT}"
docker compose up --build -d

if [ "$WITH_DEMO" = true ]; then
  echo "Levantando laboratorio interno OWASP Juice Shop (sin exponer puertos al host)"
  docker compose --profile demo up -d juice-demo-proxy
fi

if [ "$WITH_OPENVAS" = true ]; then
  echo "Levantando OpenVAS/GVM en http://${HOST_IP}:${OPENVAS_PORT}"
  docker compose --profile heavy up -d openvas
fi

if [ "$WITH_AI" = true ]; then
  echo "Levantando IA local en http://${HOST_IP}:${OLLAMA_PORT}"
  docker compose --profile ai up -d ollama
  echo "Descargando/verificando modelo local ${OLLAMA_MODEL}"
  docker compose exec -T ollama ollama pull "${OLLAMA_MODEL}"
fi

if [ "$WITH_HEAVY" = true ]; then
  echo "Levantando servicios pesados en segundo plano"
  docker compose --profile heavy up -d
  echo "Descargando/verificando modelo local ${OLLAMA_MODEL}"
  docker compose exec -T ollama ollama pull "${OLLAMA_MODEL}" || true
fi

echo
docker compose ps

echo
if docker compose ps app | grep -q "Up"; then
  echo "AuditFabric iniciado: http://127.0.0.1:${APP_PORT}"
  echo "AuditFabric LAN: http://${HOST_IP}:${APP_PORT}"
  if [ "$WITH_DEMO" = true ]; then
    echo "Laboratorio Juice Shop: docker compose --profile demo ps"
    echo "Comprobacion desde la app: docker compose exec -T app curl -fsS http://juice-demo-proxy/"
  fi
  if [ "$WITH_OPENVAS" = true ] || [ "$WITH_HEAVY" = true ]; then
    echo "OpenVAS/GVM: http://${HOST_IP}:${OPENVAS_PORT}"
    echo "OpenVAS puede tardar 10-30 minutos en estar operativo en el primer arranque."
    echo "Logs OpenVAS: docker compose --profile heavy logs -f openvas"
  fi
  if [ "$WITH_AI" = true ] || [ "$WITH_HEAVY" = true ]; then
    echo "IA local Ollama: http://${HOST_IP}:${OLLAMA_PORT}"
    echo "Modelo IA: ${OLLAMA_MODEL}"
  fi
  if [ "$WITH_HEAVY" = true ]; then
    echo "BloodHound: http://${HOST_IP}:${BLOODHOUND_PORT}"
  fi
  echo "Logs: docker compose logs -f app"
else
  echo "La app no quedo en estado Up. Ultimos logs:" >&2
  docker compose logs --tail 80 app >&2
  exit 1
fi
