#!/usr/bin/env bash
# awg-server-install.sh — развёртывание сервера AmneziaWG (AWG2) в docker
# без приложения Amnezia (официальный Dockerfile из amnezia-client),
# совместимый с панелью awg-admin (контейнер ${CONT}, конфиг
# /opt/amnezia/awg/awg0.conf).
#
# Использование (на сервере под root, Ubuntu/Debian):
#   bash awg-server-install.sh [порт UDP]
#   bash awg-server-install.sh 43096 --with-panel
#
#   --with-panel   после сервера сразу поставить панель awg-admin
#                  из последнего релиза GitHub Releases.
set -euo pipefail

PORT=""
WITH_PANEL=0
for arg in "$@"; do
    case "$arg" in
        --with-panel) WITH_PANEL=1 ;;
        *) if [[ "$arg" =~ ^[0-9]+$ ]]; then PORT="$arg"; fi ;;
    esac
done

if [ "$(id -u)" != "0" ]; then
    echo "нужен root" >&2
    exit 1
fi

# порт по умолчанию: случайный свободный UDP
CONT="${AWG_CONTAINER_NAME:-amnezia-awg2}"
IMAGE="${AWG_IMAGE_NAME:-awg-server-local}"
if [ -z "$PORT" ]; then
    for i in $(seq 1 30); do
        P=$((RANDOM % 15000 + 40000))
        if ! ss -ulnp 2>/dev/null | grep -q ":${P} "; then PORT="$P"; break; fi
    done
    PORT="${PORT:-43096}"
fi

echo "== 1. docker и утилиты =="
if ! command -v docker >/dev/null 2>&1; then
    apt-get update -y
    DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold docker.io
fi
DEBIAN_FRONTEND=noninteractive apt-get install -y -o Dpkg::Options::=--force-confold curl openssl
systemctl enable --now docker

if docker ps -a --format '{{.Names}}' | grep -qx ${CONT}; then
    echo "контейнер ${CONT} уже существует на этом сервере — используй его или сначала останови." >&2
    exit 1
fi

echo "== 2. образ AmneziaWG по официальному Dockerfile =="
BUILD_DIR=$(mktemp -d)
trap 'rm -rf "$BUILD_DIR"' EXIT

cat > "$BUILD_DIR/Dockerfile" <<'EOF'
FROM amneziavpn/amneziawg-go:latest

LABEL maintainer="AmneziaVPN"

RUN apk add --no-cache bash curl dumb-init
RUN apk --update upgrade --no-cache

RUN mkdir -p /opt/amnezia
RUN echo -e "#!/bin/bash\ntail -f /dev/null" > /opt/amnezia/start.sh
RUN chmod a+x /opt/amnezia/start.sh

COPY start.sh /opt/amnezia/start.sh
RUN chmod a+x /opt/amnezia/start.sh

RUN echo -e " \n\
  fs.file-max = 51200 \n\
  net.core.rmem_max = 67108864 \n\
  net.core.wmem_max = 67108864 \n\
  net.core.netdev_max_backlog = 250000 \n\
  net.core.somaxconn = 4096 \n\
  net.ipv4.tcp_syncookies = 1 \n\
  net.ipv4.tcp_fin_timeout = 30 \n\
  net.ipv4.tcp_keepalive_time = 1200 \n\
  net.ipv4.ip_local_port_range = 10000 65000 \n\
  net.ipv4.tcp_max_syn_backlog = 8192 \n\
  net.ipv4.tcp_mtu_probing = 1 \n\
  net.ipv4.tcp_congestion_control = hybla \n\
  " | sed -e 's/^\s\+//g' | tee -a /etc/sysctl.conf

ENTRYPOINT [ "dumb-init", "/opt/amnezia/start.sh" ]
CMD [ "" ]
EOF

cat > "$BUILD_DIR/start.sh" <<'EOF'
#!/bin/bash

echo "Container startup"
awg-quick down /opt/amnezia/awg/awg0.conf 2>/dev/null || true
if [ -f /opt/amnezia/awg/awg0.conf ]; then (awg-quick up /opt/amnezia/awg/awg0.conf); fi

iptables -A INPUT -i awg0 -j ACCEPT
iptables -A FORWARD -i awg0 -j ACCEPT
iptables -A OUTPUT -o awg0 -j ACCEPT

iptables -A FORWARD -i awg0 -o eth0 -s 10.8.1.0/24 -j ACCEPT
iptables -A FORWARD -i awg0 -o eth1 -s 10.8.1.0/24 -j ACCEPT
iptables -A FORWARD -m state --state ESTABLISHED,RELATED -j ACCEPT

iptables -t nat -A POSTROUTING -s 10.8.1.0/24 -o eth0 -j MASQUERADE
iptables -t nat -A POSTROUTING -s 10.8.1.0/24 -o eth1 -j MASQUERADE

tail -f /dev/null
EOF

docker build -t ${IMAGE} "$BUILD_DIR"

echo "== 3. конфигурация сервера (ключи и обфускация) =="
GEN_PRIV=$(docker run --rm --entrypoint awg ${IMAGE} genkey)
GEN_PUB=$(echo "$GEN_PRIV" | docker run --rm -i --entrypoint awg ${IMAGE} pubkey)
GEN_PSK=$(docker run --rm --entrypoint awg ${IMAGE} genpsk)

# параметры обфускации AWG 1.5 (одиночные magic-числа — совместимо со всеми клиентами)
Jc=$((RANDOM % 6 + 4))
Jmin=$((RANDOM % 25 + 10))
Jmax=$((Jmin + 60 + RANDOM % 100))
S1=$((RANDOM % 80 + 20))
S2=$((S1 + 10 + RANDOM % 80))
S3=$((RANDOM % 15 + 5))
S4=$((RANDOM % 25 + 8))
H1=$((RANDOM % 2000000000 + 100000000))
H2=$((H1 + 50000000 + RANDOM % 100000000))
H3=$((H2 + 50000000 + RANDOM % 100000000))
H4=$((H3 + 50000000 + RANDOM % 100000000))

CONF=$(cat <<EOF
[Interface]
PrivateKey = $GEN_PRIV
Address = 10.8.1.0/24
ListenPort = $PORT
Jc = $Jc
Jmin = $Jmin
Jmax = $Jmax
S1 = $S1
S2 = $S2
S3 = $S3
S4 = $S4
H1 = $H1
H2 = $H2
H3 = $H3
H4 = $H4
# I1 = <r 2><b 0x858000010001000000000669636c6f756403636f6d0000010001c00c000100010000105a00044d583737>
# I2 =
# I3 =
# I4 =
# I5 =
EOF
)

echo "== 4. запуск контейнера ${CONT} =="
docker rm -f ${CONT} >/dev/null 2>&1 || true
docker run -d \
    --log-driver none \
    --restart always \
    --privileged \
    --cap-add=NET_ADMIN \
    --cap-add=SYS_MODULE \
    -p "$PORT:$PORT/udp" \
    -v /lib/modules:/lib/modules \
    --sysctl="net.ipv4.conf.all.src_valid_mark=1" \
    --name ${CONT} \
    ${IMAGE}

sleep 2
mkdir -p /tmp/awg-init
echo "$CONF" > /tmp/awg-init/awg0.conf
docker exec "$CONT" mkdir -p /opt/amnezia/awg
docker cp /tmp/awg-init/awg0.conf "$CONT":/opt/amnezia/awg/awg0.conf
echo "$GEN_PRIV" | docker exec -i ${CONT} sh -c 'cat > /opt/amnezia/awg/wireguard_server_private_key.key && chmod 600 /opt/amnezia/awg/wireguard_server_private_key.key'
echo "$GEN_PUB" | docker exec -i ${CONT} sh -c 'cat > /opt/amnezia/awg/wireguard_server_public_key.key'
echo "$GEN_PSK" | docker exec -i ${CONT} sh -c 'cat > /opt/amnezia/awg/wireguard_psk.key'
docker exec ${CONT} sh -c '[ -f /opt/amnezia/awg/clientsTable ] || echo "[]" > /opt/amnezia/awg/clientsTable'

# применяем через start.sh (поднимает интерфейс и правила NAT внутри контейнера)
docker exec -d ${CONT} sh -c 'awg-quick down /opt/amnezia/awg/awg0.conf 2>/dev/null; awg-quick up /opt/amnezia/awg/awg0.conf'
sleep 3

docker exec ${CONT} awg show awg0 >/dev/null || {
    echo "туннель не поднялся, диагностика:" >&2
    docker exec ${CONT} awg-quick up /opt/amnezia/awg/awg0.conf >&2 || true
    exit 1
}

PUBLIC_IP=$(curl -4 -s --max-time 5 ifconfig.me || echo "<IP сервера>")
echo
echo "======================================================"
echo "AmneziaWG сервер поднят"
echo "  контейнер: ${CONT}"
echo "  порт:      $PORT/udp"
echo "  endpoint:  $PUBLIC_IP:$PORT"
echo "  pubkey:    $GEN_PUB"
echo "======================================================"

if [ "$WITH_PANEL" = "1" ]; then
    echo "== 5. установка панели awg-admin =="
    cd /root
    curl -fsSL https://github.com/nikedrenator-hue/awg-web-adm/releases/latest/download/awg-admin-linux-amd64 -o awg-admin
    curl -fsSL https://github.com/nikedrenator-hue/awg-web-adm/releases/latest/download/install.sh -o install.sh
    chmod +x install.sh
    ./install.sh ./awg-admin
    echo "Ссылка на панель: https://$PUBLIC_IP:8443/$(cat /opt/awg-admin/data/secret_path | tr -d '/')/"
fi
