#!/bin/bash
set -euo pipefail
umask 077

die() { echo "NodeFlow: $*" >&2; exit 1; }
sha() { printf %s "$1" | sha256sum | cut -d' ' -f1; }
[[ $EUID = 0 ]] || die "Запустите от root."
name=nodeflow-core
mode=install
if [[ ${1:-} == --update ]]; then mode=update; shift; fi
token_hash=${AGENT_TOKEN_SHA256:-}
if [[ -n ${1:-} ]]; then token_hash=$(sha "$1"); fi
[[ $token_hash =~ ^[0-9a-f]{64}$ ]] || die "Нужен токен или AGENT_TOKEN_SHA256."

if ! command -v docker >/dev/null; then
    [[ $mode == install ]] || die "Docker не установлен."
    curl -fsSL --proto '=https' https://get.docker.com | sh >&2
    systemctl enable --now docker
fi
docker info >/dev/null
[[ -c /dev/net/tun ]] || die "Нет /dev/net/tun."
command -v openssl >/dev/null || die "Нужен openssl."
exec 9>/run/nodeflow-core.lock
flock -n 9 || die "Установка уже идёт."

domain=${2:-${NODE_DOMAIN:-}}
domain=${domain#NODE_DOMAIN=}
host=${NODE_HOST:-}
bind=${NODE_BIND:-}
tls="$name-tls"
old=
previous=
if docker container inspect "$name" >/dev/null 2>&1; then
    old=$(docker inspect -f '{{.Id}}' "$name")
    previous=$(docker inspect -f '{{.State.Running}}' "$old")
    saved=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$old" | sed -n 's/^AGENT_TOKEN_SHA256=//p')
    if [[ -z $saved ]]; then
        raw=$(docker inspect -f '{{range .Config.Env}}{{println .}}{{end}}' "$old" | sed -n 's/^AGENT_TOKEN=//p')
        [[ -n $raw ]] || die "Не удалось проверить токен прежней ноды."
        saved=$(sha "$raw")
        unset raw
    fi
    [[ $saved == "$token_hash" ]] || die "Токен отличается от установленного."
    tls=$(docker inspect -f '{{range .Mounts}}{{if eq .Destination "/etc/agent-tls"}}{{.Name}}{{end}}{{end}}' "$old")
    [[ -n $tls ]] || die "Не найден Docker volume с сертификатом."
    host=${host:-$(docker inspect -f '{{index .Config.Labels "nodeflow.host"}}' "$old")}
    domain=${domain:-$(docker inspect -f '{{index .Config.Labels "nodeflow.domain"}}' "$old")}
    bind=$(docker inspect -f '{{(index (index .HostConfig.PortBindings "9090/tcp") 0).HostIp}}' "$old")
    if docker inspect "$name-previous" >/dev/null 2>&1; then die "Проверьте $name-previous перед обновлением."; fi
elif [[ $mode == update ]]; then
    die "Контейнер $name не найден."
fi

if [[ -z $host ]]; then
    host=$(curl -4fsS --max-time 8 https://api.ipify.org || curl -4fsS --max-time 8 https://ifconfig.me/ip)
fi
valid_host() {
    local label
    [[ ${#1} -le 253 && $1 =~ ^[a-zA-Z0-9.-]+$ && $1 != .* && $1 != *. && $1 != *..* ]] || return 1
    local -a labels
    IFS=. read -ra labels <<< "$1"
    for label in "${labels[@]}"; do
        [[ ${#label} -le 63 && $label != -* && $label != *- ]] || return 1
    done
    if [[ $1 =~ ^[.0-9]+$ ]]; then
        [[ ${#labels[@]} = 4 ]] || return 1
        for label in "${labels[@]}"; do
            if ! [[ $label =~ ^(0|[1-9][0-9]{0,2})$ ]] || (( 10#$label > 255 )); then return 1; fi
        done
    fi
}
valid_host "$host" || die "Проверьте NODE_HOST."
[[ -z $domain ]] || { valid_host "$domain" && [[ $domain =~ \.[a-zA-Z]{2,}$ ]]; } || die "Проверьте NODE_DOMAIN."
[[ -z $bind || $bind =~ ^[0-9.]+$ ]] || die "Нужен IPv4 для публикации портов."

ports=()
bindings=()
map_port() {
    local target=$1 port=$2 current
    if [[ -n $old ]]; then
        current=$(docker inspect -f "{{with index .HostConfig.PortBindings \"$target\"}}{{if eq (len .) 1}}{{(index . 0).HostIp}}:{{(index . 0).HostPort}}{{end}}{{end}}" "$old")
        [[ ${current%:*} == "$bind" ]] || die "Неодинаковые адреса портов. Проверьте $target."
        port=${current##*:}
    fi
    if ! [[ $port =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then die "Проверьте порт $target."; fi
    if [[ -z $old ]]; then
        while [[ " ${ports[*]} " == *" $port "* ]] || { command -v ss >/dev/null && ss -Hlnut | awk '{print $5}' | grep -E "[:.]$port\$" >/dev/null; }; do
            [[ ${NODE_STRICT_PORTS:-0} != 1 ]] || die "Порт $port для $target уже занят."
            (( ++port <= 65535 )) || die "Нет свободного порта для $target."
        done
    fi
    ports+=("$port")
    bindings+=(-p "${bind:+$bind:}$port:$target")
}
map_port 9090/tcp "${API_PORT:-9090}"
map_port 51820/udp "${WG_PORT:-51820}"
map_port 51821/udp "${AWG_PORT:-51821}"
map_port 1080/tcp "${SOCKS_PORT:-1080}"
map_port 443/tcp "${MTPROXY_PORT:-443}"

fingerprint() {
    docker cp "$1:/etc/agent-tls/cert.pem" - | tar -xO | openssl x509 -outform DER | sha256sum | cut -d' ' -f1
}
connection_line() {
    local IFS='|'
    printf 'nodeflow://%s|%s|%s%s\n' "$host" "${ports[*]}" "$1" "${domain:+|$domain}"
}
if [[ $mode == install && -n $old ]]; then
    [[ $previous == true ]] || die "Существующий контейнер остановлен."
    fp=$(fingerprint "$old")
    connection_line "$fp"
    exit 0
fi

if [[ -n ${AGENT_IMAGE:-} || -n ${AGENT_TAG:-} ]]; then
    image=${AGENT_IMAGE:-ghcr.io/lucky1376/nodeflow-core:$AGENT_TAG}
    if [[ -z ${AGENT_IMAGE:-} ]] || ! docker image inspect "$image" >/dev/null 2>&1; then
        docker pull "$image" >&2
    fi
else
    source_dir=$(cd "$(dirname "$0")/.." && pwd)
    version=${AGENT_VERSION:-dev}
    image="nodeflow-core:$version"
    docker build --build-arg "AGENT_VERSION=$version" -t "$image" "$source_dir" >&2
fi

paths=(/etc/wireguard /etc/amnezia/amneziawg /etc/3proxy /etc/telemt)
volumes=(-v "$tls:/etc/agent-tls")
migrate=()
fresh=()
for path in "${paths[@]}"; do
    volume="$name-${path##*/}"
    volumes+=(-v "$volume:$path")
    if [[ -n $old ]]; then
        mounted=$(docker inspect -f "{{range .Mounts}}{{if eq .Destination \"$path\"}}{{.Source}}{{end}}{{end}}" "$old")
        if [[ -z $mounted ]]; then
            migrate+=("$path")
        else
            [[ $mounted == "$(docker volume inspect -f '{{.Mountpoint}}' "$volume")" ]] || die "Неизвестный том $path."
            continue
        fi
    fi
    if docker volume inspect "$volume" >/dev/null 2>&1; then die "Проверьте существующий том $volume."; fi
    fresh+=("$volume")
done
expected=
new=
rollback() {
    if [[ -n $new ]]; then
        docker rm -f "$new" >/dev/null || true
        for volume in "${fresh[@]}"; do docker volume rm "$volume" >/dev/null || true; done
    fi
    if [[ -n $old ]]; then
        docker rename "$old" "$name" || true
        if [[ $previous == true ]]; then docker start "$old" >/dev/null; fi
    fi
}
if [[ -n $old ]]; then
    expected=$(fingerprint "$old")
    [[ -z ${NODE_FINGERPRINT:-} || $expected == "$NODE_FINGERPRINT" ]] || die "Не совпадает отпечаток ноды."
    docker rename "$old" "$name-previous"
    trap rollback EXIT
    docker stop "$old" >/dev/null
fi
trap rollback EXIT
export AGENT_TOKEN_SHA256="$token_hash"
new=$(docker create --name "$name" --restart=always \
    --label "nodeflow.host=$host" --label "nodeflow.domain=$domain" \
    --cap-add=NET_ADMIN --sysctl net.ipv4.ip_forward=1 \
    --device /dev/net/tun:/dev/net/tun -v /lib/modules:/lib/modules:ro \
    --ulimit nofile=65536:65536 --log-opt max-size=10m --log-opt max-file=3 \
    "${volumes[@]}" "${bindings[@]}" -e AGENT_TOKEN_SHA256 "$image")
for path in "${migrate[@]}"; do
    docker cp "$old:$path/." - | docker cp - "$new:$path"
done
docker start "$new" >/dev/null
for _ in {1..45}; do
    code=$(docker exec "$new" curl -ksS --max-time 2 -o /dev/null -w '%{http_code}' https://127.0.0.1:9090/health 2>/dev/null || true)
    [[ $code == 401 ]] && break
    sleep 1
done
[[ $code == 401 ]] || die "API не запустился."
fp=$(fingerprint "$new")
[[ -z $expected || $fp == "$expected" ]] || die "Сертификат изменился."
trap - EXIT
if [[ -n $old ]]; then docker rm "$old" >/dev/null; fi
connection_line "$fp"
