#!/usr/bin/env bash
# install.sh — установка панели awg-admin на сервер с AmneziaWG.
#
# Использование (на сервере, из каталога с бинарником):
#   sudo ./install.sh [--harden] [путь/к/awg-admin]
#
#   --harden   обновить ОС, включить автообновления безопасности и ufw
#              (SSH, порт панели и UDP-порт awg останутся открытыми)
#
# Переменные окружения (все опциональны):
#   AWGADM_DIR        каталог панели (по умолчанию /opt/awg-admin)
#   AWGADM_ADDR       адрес прослушивания (по умолчанию :8443)
#   AWGADM_CONTAINER  контейнер с awg; если пусто — панель найдёт сама,
#                     а контейнер отсутствует — будет режим host
#                     (amneziawg-tools на сервере)
set -euo pipefail

HARDEN=0
BIN=""
for arg in "$@"; do
    case "$arg" in
        --harden) HARDEN=1 ;;
        *) BIN="$arg" ;;
    esac
done
BIN="${BIN:-./awg-admin}"

DEST="${AWGADM_DIR:-/opt/awg-admin}"
ADDR="${AWGADM_ADDR:-:8443}"
PORT="${ADDR##*:}"

if [ "$(id -u)" != "0" ]; then
    echo "нужен root: sudo $0 $*" >&2
    exit 1
fi

if ! command -v docker >/dev/null 2>&1 && ! command -v awg >/dev/null 2>&1; then
    echo "не найден ни docker, ни awg: панели нужен контейнер с AmneziaWG" >&2
    echo "или установленные amneziawg-tools (awg, awg-quick)." >&2
    exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "нужен openssl (генерация самоподписанного сертификата)" >&2
    exit 1
fi

[ -f "$BIN" ] || { echo "бинарник не найден: $BIN" >&2; exit 1; }

# ---------- hardening: обновления ОС + автопатчи + файрвол ----------

harden_os() {
    # conffile policy: держим существующие конфиги (на VPS их обычно
    # правил хостер) и не задаём вопросов на неинтерактивном stdin
    local APT_OPTS="-o Dpkg::Options::=--force-confold -o Dpkg::Options::=--force-confdef"

    echo "== обновление пакетов =="
    apt-get update -y
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get $APT_OPTS full-upgrade -y

    echo "== автоматические обновления безопасности =="
    # shellcheck disable=SC2086
    DEBIAN_FRONTEND=noninteractive apt-get $APT_OPTS install -y unattended-upgrades
    cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
    dpkg-reconfigure -f noninteractive unattended-upgrades 2>/dev/null || true

    echo "== файрвол ufw =="
    # shellcheck disable=SC2086
    command -v ufw >/dev/null 2>&1 || DEBIAN_FRONTEND=noninteractive apt-get $APT_OPTS install -y ufw

    # SSH-порт: из конфигурации sshd, иначе 22.
    # Важно: без awk 'exit' (ранний выход awk даёт SIGPIPE в sshd, а при
    # set -o pipefail скрипт падает). awk читает весь вход до конца.
    local ssh_out ssh_port
    ssh_out=$(sshd -T 2>/dev/null || true)
    ssh_port=$(printf '%s\n' "$ssh_out" | awk '$1=="port" && !s {v=$2; s=1} END {if (s) print v; else print 22}')
    echo "  ssh порт: ${ssh_port}"

    # UDP-порт awg: из конфига туннеля (контейнер — ищем сами, если не задан — или хост)
    local awg_port=""
    local conf="${AWGADM_CONF:-/etc/amneziawg/awg0.conf}"
    if command -v docker >/dev/null 2>&1; then
        local cname="${AWGADM_CONTAINER:-}"
        if [ -z "$cname" ]; then
            cname=$(docker ps --format '{{.Names}}' 2>/dev/null | awk 'tolower($0) ~ /awg/ && !s {print $0; s=1}')
        fi
        if [ -n "$cname" ]; then
            local cconf="${AWGADM_CONF:-/opt/amnezia/awg/awg0.conf}"
            local ctext
            ctext=$(docker exec "$cname" cat "$cconf" 2>/dev/null || true)
            awg_port=$(printf '%s\n' "$ctext" | awk -F= '$1 ~ /^ListenPort/ && !s {v=$2; gsub(/[ \t\r]/,"",v); s=1} END {print v}')
            echo "  контейнер: ${cname}, udp порт: ${awg_port:-не найден}"
        fi
    fi
    if [ -z "$awg_port" ] && [ -f "$conf" ]; then
        local htext
        htext=$(cat "$conf" 2>/dev/null || true)
        awg_port=$(printf '%s\n' "$htext" | awk -F= '$1 ~ /^ListenPort/ && !s {v=$2; gsub(/[ \t\r]/,"",v); s=1} END {print v}')
    fi

    ufw default deny incoming
    ufw default allow outgoing
    ufw allow "${ssh_port}/tcp" comment 'ssh'
    ufw allow "${PORT}/tcp" comment 'awg-admin panel'
    if [ -n "$awg_port" ]; then
        ufw allow "${awg_port}/udp" comment 'amneziawg'
    else
        echo "ВНИМАНИЕ: UDP-порт awg не определён — открой его в ufw вручную!" >&2
    fi
    ufw --force enable
    echo "ufw: ssh ${ssh_port}/tcp, панель ${PORT}/tcp$( [ -n "$awg_port" ] && echo ", awg ${awg_port}/udp" )"
}

if [ "$HARDEN" = "1" ]; then
    harden_os
else
    echo "подсказка: повтори с --harden для обновления ОС, автопатчей и настройки ufw"
fi

# ---------- установка панели ----------

install -Dm700 "$BIN" "$DEST/awg-admin"
mkdir -p "$DEST/data/backups"

cat > /etc/systemd/system/awg-admin.service <<EOF
[Unit]
Description=AmneziaWG web admin panel
After=network-online.target
Wants=network-online.target

[Service]
ExecStart=$DEST/awg-admin
Restart=always
RestartSec=3
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$DEST
EOF

if [ -n "${AWGADM_CONTAINER:-}" ]; then
    echo "Environment=AWGADM_CONTAINER=$AWGADM_CONTAINER" >> /etc/systemd/system/awg-admin.service
fi
if [ -n "${AWGADM_ADDR:-}" ]; then
    echo "Environment=AWGADM_ADDR=$AWGADM_ADDR" >> /etc/systemd/system/awg-admin.service
fi

cat >> /etc/systemd/system/awg-admin.service <<EOF

[Install]
WantedBy=multi-user.target
EOF

systemctl daemon-reload
systemctl enable --now awg-admin
sleep 2
systemctl is-active --quiet awg-admin || {
    echo "сервис не поднялся, смотри: journalctl -u awg-admin -e" >&2
    exit 1
}

# открываем порт панели в ufw, если он активен
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "${PORT}/tcp" >/dev/null
    echo "порт ${PORT}/tcp открыт в ufw"
fi

echo
echo "панель запущена: https://$(curl -4 -s --max-time 5 ifconfig.me 2>/dev/null || echo '<IP сервера>'):${PORT}"
journalctl -u awg-admin --no-pager | grep -m1 "Пароль администратора" || \
    echo "пароль уже задавался ранее, он хранится в $DEST/data/admin.pass"
