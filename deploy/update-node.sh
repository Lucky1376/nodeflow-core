#!/bin/bash
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log_info() { echo -e "${GREEN}[INFO]${NC} $1" >&2; }
log_err()  { echo -e "${RED}[ERROR]${NC} $1" >&2; }

AGENT_TOKEN=${1:-}
AGENT_TAG=${AGENT_TAG:-1.0.0}
AGENT_IMAGE=${AGENT_IMAGE:-"ghcr.io/lucky1376/nodeflow-core:${AGENT_TAG}"}
CONTAINER_NAME="nodeflow-core"
TLS_VOLUME="nodeflow-core-tls"
API_PORT=${API_PORT:-9090}
WG_PORT=${WG_PORT:-51820}
AWG_PORT=${AWG_PORT:-51821}
SOCKS_PORT=${SOCKS_PORT:-1080}
MTPROXY_PORT=${MTPROXY_PORT:-443}

if [ -z "$AGENT_TOKEN" ]; then
    log_err "Не передан AGENT_TOKEN."
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    log_err "Запустите скрипт от имени root (sudo)."
    exit 1
fi
if ! command -v docker &> /dev/null; then
    log_err "Docker не установлен."
    exit 1
fi

log_info "Скачивание образа ($AGENT_IMAGE)..."
docker pull "$AGENT_IMAGE"

log_info "Пересоздание контейнера $CONTAINER_NAME..."
docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
docker volume create "$TLS_VOLUME" >/dev/null

docker run -d --name "$CONTAINER_NAME" --restart=always \
    --cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
    --device /dev/net/tun:/dev/net/tun \
    -v /lib/modules:/lib/modules:ro \
    -v "$TLS_VOLUME":/etc/agent-tls \
    --ulimit nofile=65536:65536 \
    --log-opt max-size=10m --log-opt max-file=3 \
    -p "$API_PORT":9090 \
    -p "$WG_PORT":51820/udp \
    -p "$AWG_PORT":51821/udp \
    -p "$SOCKS_PORT":1080/tcp \
    -p "$MTPROXY_PORT":443/tcp \
    -e AGENT_TOKEN="$AGENT_TOKEN" \
    "$AGENT_IMAGE"

log_info "Ожидание запуска агента..."
FINGERPRINT=""
for _ in $(seq 1 20); do
    FINGERPRINT=$(docker logs "$CONTAINER_NAME" 2>&1 | grep -oE "FINGERPRINT=[A-Fa-f0-9]{64}" | tail -n1 | cut -d= -f2 | tr '[:upper:]' '[:lower:]' || true)
    [ -n "$FINGERPRINT" ] && break
    sleep 1
done

if [ -z "$FINGERPRINT" ]; then
    log_err "Не удалось получить отпечаток. Проверьте 'docker logs $CONTAINER_NAME'."
    exit 1
fi

echo -e "\n${GREEN}==========================================================${NC}"
echo -e "Nodeflow Core ${AGENT_TAG} запущен."
echo -e "SHA-256 TLS-сертификата: ${YELLOW}$FINGERPRINT${NC}"
echo -e "Проверьте отпечаток во внешнем контроллере и передайте актуальную конфигурацию сервисов."
echo -e "${GREEN}==========================================================${NC}\n"
