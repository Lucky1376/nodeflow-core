#!/bin/bash
set -e

AGENT_VERSION="${AGENT_VERSION:-1.0.0}"
echo "--> [Nodeflow Core] Starting v${AGENT_VERSION}..."

if [ -z "${AGENT_TOKEN:-}" ]; then
    echo "CRITICAL ERROR: AGENT_TOKEN is missing! The agent cannot start securely."
    exit 1
fi

mkdir -p /etc/wireguard /etc/amnezia/amneziawg /etc/3proxy /etc/telemt/tlsfront /etc/agent-tls
chmod 700 /etc/wireguard /etc/amnezia/amneziawg /etc/3proxy /etc/telemt /etc/telemt/tlsfront /etc/agent-tls

# Пустые конфигурации не запускают сервисы, но сохраняют ограничительные права до первого sync.
for f in /etc/wireguard/wg0.conf \
         /etc/amnezia/amneziawg/awg0.conf \
         /etc/3proxy/3proxy_socks.cfg \
         /etc/telemt/telemt.toml; do
    [ -e "$f" ] || : > "$f"
    chmod 600 "$f"
done

if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" = "1" ]; then
    echo "--> [Nodeflow Core] ip_forward is already enabled."
else
    sysctl -w net.ipv4.ip_forward=1 2>/dev/null \
      || echo "--> [Warning] ip_forward is NOT enabled. Add --sysctl net.ipv4.ip_forward=1 to docker run."
fi

echo "--> [Nodeflow Core] Ready to accept REST API commands on https://0.0.0.0:9090"

exec tini -- /usr/local/bin/nodeflow-core
