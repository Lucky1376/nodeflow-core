#!/bin/bash
set -euo pipefail

RED='\033[0;31m'; GREEN='\033[0;32m'; YELLOW='\033[1;33m'; NC='\033[0m'
log_info() { echo -e "${GREEN}[INFO]${NC} $1" >&2; }
log_warn() { echo -e "${YELLOW}[WARN]${NC} $1" >&2; }
log_err()  { echo -e "${RED}[ERROR]${NC} $1" >&2; }

AGENT_TOKEN=${1:-}
AGENT_TAG=${AGENT_TAG:-1.0.0}
NODE_DOMAIN=${2:-${NODE_DOMAIN:-}}
NODE_DOMAIN=${NODE_DOMAIN#NODE_DOMAIN=}
AGENT_IMAGE=${AGENT_IMAGE:-"ghcr.io/lucky1376/nodeflow-core:${AGENT_TAG}"}
CONTAINER_NAME="nodeflow-core"
TLS_VOLUME="nodeflow-core-tls"

if [ -z "$AGENT_TOKEN" ]; then
    log_err "Не передан AGENT_TOKEN."
    exit 1
fi
if [ "$(id -u)" -ne 0 ]; then
    log_err "Запустите скрипт от имени root (sudo)."
    exit 1
fi

if ! command -v docker &> /dev/null; then
    log_warn "Docker не найден. Начинаю установку..."
    curl -fsSL https://get.docker.com | sh
    systemctl enable --now docker
fi

# Переустановка не должна считать порты собственного контейнера конфликтом.
if grep -qx "$CONTAINER_NAME" <<< "$(docker ps -a --format '{{.Names}}')"; then
    log_warn "Найден существующий контейнер $CONTAINER_NAME — удаляю перед переустановкой."
    docker rm -f "$CONTAINER_NAME" >/dev/null 2>&1 || true
fi

ASSIGNED_PORTS=" "

port_busy() {
    command -v ss >/dev/null 2>&1 || return 1
    local listeners
    listeners=$(ss -lntuH 2>/dev/null | awk '{print $5}') || return 1
    grep -qE "[:.]${1}\$" <<< "$listeners"
}

check_and_ask_port() {
    local port_name=$1 current_port=$2 out_var=$3
    while true; do
        if port_busy "$current_port" || [[ "$ASSIGNED_PORTS" == *" $current_port "* ]]; then
            log_warn "Порт $current_port для сервиса '$port_name' занят."
            current_port=$((current_port + 1))
            if { : </dev/tty; } 2>/dev/null; then
                read -r -p "$(echo -e "${YELLOW}Введите свободный порт [по умолчанию $current_port]: ${NC}")" user_port </dev/tty || user_port=""
                if [[ "$user_port" =~ ^[0-9]{1,5}$ ]] && (( 10#$user_port >= 1 && 10#$user_port <= 65535 )); then
                    current_port=$((10#$user_port))
                elif [[ -n "$user_port" ]]; then
                    log_warn "«$user_port» — не номер порта (нужно число 1..65535), беру $current_port."
                fi
            else
                log_warn "Терминал недоступен — автоматически выбираю $current_port."
            fi
        else
            ASSIGNED_PORTS+="$current_port "
            printf -v "$out_var" "%s" "$current_port"
            return
        fi
    done
}

log_info "Проверка доступности портов..."
check_and_ask_port "API Nodeflow Core" 9090 API_PORT
check_and_ask_port "WireGuard" 51820 WG_PORT
check_and_ask_port "AmneziaWG" 51821 AWG_PORT
check_and_ask_port "SOCKS5" 1080 SOCKS_PORT
check_and_ask_port "MTProxy" 443 MTPROXY_PORT
log_info "Порты: API=$API_PORT, WG=$WG_PORT, AWG=$AWG_PORT, SOCKS=$SOCKS_PORT, MT=$MTPROXY_PORT"

log_info "Определение публичного IPv4 сервера..."
HOST=$(curl -4 -s --max-time 5 ifconfig.me || curl -4 -s --max-time 5 api.ipify.org || curl -4 -s --max-time 5 ident.me || echo "")
if [ -z "$HOST" ]; then
    log_err "Не удалось определить публичный IPv4."
    exit 1
fi
log_info "Публичный IP: $HOST"

if [ -n "$NODE_DOMAIN" ]; then
    if ! grep -qE '^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$' <<< "$NODE_DOMAIN"; then
        log_err "'$NODE_DOMAIN' не похож на домен. Передайте домен вторым аргументом."
        exit 1
    fi
    if grep -qE '^[0-9]+(\.[0-9]+){3}$' <<< "$NODE_DOMAIN"; then
        log_err "'$NODE_DOMAIN' — это IP-адрес, а не домен."
        exit 1
    fi
    RESOLVED=$(getent ahostsv4 "$NODE_DOMAIN" 2>/dev/null | awk '{print $1; exit}' || echo "")
    if [ -z "$RESOLVED" ]; then
        log_warn "Домен $NODE_DOMAIN сейчас не резолвится. Проверьте A-запись."
    elif [ "$RESOLVED" != "$HOST" ]; then
        log_warn "Домен $NODE_DOMAIN указывает на $RESOLVED, а публичный IP этого сервера $HOST."
    else
        log_info "Домен $NODE_DOMAIN указывает на этот сервер."
    fi
fi

log_info "Скачивание образа ($AGENT_IMAGE)..."
docker pull "$AGENT_IMAGE"
docker volume create "$TLS_VOLUME" >/dev/null

log_info "Запуск контейнера..."
# --restart=always нужен для /api/v1/system/restart, который завершает процесс с кодом 0.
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

log_info "Ожидание генерации TLS-сертификата..."
FINGERPRINT=""
for _ in $(seq 1 20); do
    FINGERPRINT=$(docker logs "$CONTAINER_NAME" 2>&1 | grep -oE "FINGERPRINT=[A-Fa-f0-9]{64}" | tail -n1 | cut -d= -f2 | tr '[:upper:]' '[:lower:]' || true)
    [ -n "$FINGERPRINT" ] && break
    sleep 1
done

if [ -z "$FINGERPRINT" ]; then
    log_err "Не удалось найти TLS-отпечаток в логах контейнера."
    docker logs "$CONTAINER_NAME"
    exit 1
fi

CONN="nodeflow://$HOST|$API_PORT|$WG_PORT|$AWG_PORT|$SOCKS_PORT|$MTPROXY_PORT|$FINGERPRINT"
[ -n "$NODE_DOMAIN" ] && CONN="$CONN|$NODE_DOMAIN"

echo -e "\n${GREEN}==========================================================${NC}"
echo -e "Установка завершена. Строка для внешнего контроллера:\n"
echo -e "${YELLOW}${CONN}${NC}"
echo -e "\nTLS-сертификат сохранён в Docker volume '$TLS_VOLUME'."
echo -e "${GREEN}==========================================================${NC}\n"
