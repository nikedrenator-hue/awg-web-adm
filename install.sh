#!/usr/bin/env bash
# install.sh — установка панели awg-admin на сервер с AmneziaWG.
#
# Использование (на сервере, из каталога с бинарником):
#   sudo ./install.sh [путь/к/awg-admin]
#
# Переменные окружения (все опциональны):
#   AWGADM_DIR        каталог панели (по умолчанию /opt/awg-admin)
#   AWGADM_ADDR       адрес прослушивания (по умолчанию :8443)
#   AWGADM_CONTAINER  контейнер с awg; если пусто — панель найдёт сама,
#                     а контейнер отсутствует — будет режим host
#                     (amneziawg-tools на сервере)
set -euo pipefail

BIN="${1:-./awg-admin}"
DEST="${AWGADM_DIR:-/opt/awg-admin}"
ADDR="${AWGADM_ADDR:-:8443}"
PORT="${ADDR##*:}"

if [ "$(id -u)" != "0" ]; then
    echo "нужен root: sudo $0 $*" >&2
    exit 1
fi

if ! command -v docker >/dev/null 2>&1 && ! command -v awg >/dev/null 2>&1; then
    echo "не найден ни docker, ни awg: панеле нужен контейнер с AmneziaWG" >&2
    echo "или установленные amneziawg-tools (awg, awg-quick)." >&2
    exit 1
fi

if ! command -v openssl >/dev/null 2>&1; then
    echo "нужен openssl (генерация самоподписанного сертификата)" >&2
    exit 1
fi

[ -f "$BIN" ] || { echo "бинарник не найден: $BIN" >&2; exit 1; }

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

# открываем порт в ufw, если он активен
if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q "Status: active"; then
    ufw allow "${PORT}/tcp" >/dev/null
    echo "порт ${PORT}/tcp открыт в ufw"
fi

echo
echo "панель запущена: https://$(curl -4 -s --max-time 5 ifconfig.me 2>/dev/null || echo '<IP сервера>'):${PORT}"
journalctl -u awg-admin --no-pager | grep -m1 "Пароль администратора" || \
    echo "пароль уже задавался ранее, он хранится в $DEST/data/admin.pass"
