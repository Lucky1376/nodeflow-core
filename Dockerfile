FROM golang:1.26-trixie AS builder-awg
ARG AWG_GO_REF=v3.1.20260828
RUN git clone --depth 1 --branch ${AWG_GO_REF} https://github.com/amnezia-vpn/amneziawg-go.git /build-awg
WORKDIR /build-awg
RUN make

FROM debian:trixie-slim AS builder-awgtools
RUN apt-get update && apt-get install -y --no-install-recommends build-essential git ca-certificates
ARG AWG_TOOLS_REF=v3.1.20260812
RUN git clone --depth 1 --branch ${AWG_TOOLS_REF} https://github.com/amnezia-vpn/amneziawg-tools.git /build-awgtools
WORKDIR /build-awgtools/src
RUN make

FROM debian:trixie-slim AS builder-3proxy
# Линия 0.9 поддерживает TLS parent и переоткрытие лога по SIGUSR1.
RUN apt-get update && apt-get install -y --no-install-recommends \
      build-essential git ca-certificates libssl-dev
ARG THREEPROXY_REF=0.9.9.3
RUN git clone --depth 1 --branch ${THREEPROXY_REF} https://github.com/3proxy/3proxy.git /build-3proxy
WORKDIR /build-3proxy
RUN make -f Makefile.Linux && make -f Makefile.Linux install

FROM golang:1.26-trixie AS builder-agent
WORKDIR /build-agent
COPY go.mod go.sum ./
RUN go mod download
COPY . ./
RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /nodeflow-core ./cmd

FROM debian:trixie-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
      ca-certificates curl iproute2 iptables nftables conntrack \
      wireguard-tools kmod procps tini && \
    apt-get clean && rm -rf /var/lib/apt/lists/*

ARG TELEMT_VERSION=3.5.17
RUN cd /tmp && \
    ARCH="$(uname -m)" && \
    curl -fsSLO "https://github.com/telemt/telemt/releases/download/${TELEMT_VERSION}/telemt-${ARCH}-linux-gnu.tar.gz" && \
    curl -fsSLO "https://github.com/telemt/telemt/releases/download/${TELEMT_VERSION}/telemt-${ARCH}-linux-gnu.tar.gz.sha256" && \
    sha256sum -c "telemt-${ARCH}-linux-gnu.tar.gz.sha256" && \
    tar -xzf "telemt-${ARCH}-linux-gnu.tar.gz" -C /bin && \
    chmod +x /bin/telemt && \
    rm -f /tmp/telemt-* && \
    mkdir -p /etc/wireguard /etc/amnezia/amneziawg /etc/3proxy /etc/telemt/tlsfront /etc/agent-tls && \
    chmod 700 /etc/wireguard /etc/amnezia/amneziawg /etc/3proxy /etc/telemt /etc/telemt/tlsfront /etc/agent-tls

COPY --from=builder-awg /build-awg/amneziawg-go /usr/bin/amneziawg-go
COPY --from=builder-awgtools /build-awgtools/src/wg /usr/bin/awg
COPY --from=builder-awgtools /build-awgtools/src/wg-quick/linux.bash /usr/bin/awg-quick
COPY --from=builder-3proxy /bin/3proxy /usr/bin/3proxy
COPY --from=builder-agent /nodeflow-core /usr/local/bin/nodeflow-core

COPY entrypoint.sh /entrypoint.sh
COPY LICENSE /usr/share/doc/nodeflow-core/LICENSE
RUN chmod +x /entrypoint.sh /usr/bin/awg /usr/bin/awg-quick

VOLUME ["/etc/agent-tls"]
EXPOSE 9090 51820/udp 51821/udp 1080 443

ARG AGENT_VERSION=1.0.0
ENV AGENT_VERSION=${AGENT_VERSION}
RUN echo "$AGENT_VERSION" > /etc/agent-version

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD test "$(curl -sk -o /dev/null -w '%{http_code}' https://127.0.0.1:9090/health)" = 401 || exit 1

ENTRYPOINT ["/entrypoint.sh"]
