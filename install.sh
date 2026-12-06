#!/usr/bin/env bash
# Install mtsocks as a systemd service.  Usage:  sudo ./install.sh [panel-password]
#                                         Remove: sudo ./install.sh uninstall
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" -eq 0 ] || { echo "run with sudo"; exit 1; }

if [ "${1:-}" = "uninstall" ]; then
  systemctl disable --now mtsocks 2>/dev/null || true
  rm -f /etc/systemd/system/mtsocks.service
  systemctl daemon-reload
  rm -rf /opt/mtsocks
  echo "removed (config kept in /var/lib/mtsocks)"
  exit 0
fi

[ -x ./mtsocks ] || { echo "./mtsocks not found, run ./build.sh first"; exit 1; }

id mtsocks >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin mtsocks
install -d -m 755 /opt/mtsocks
install -d -m 700 -o mtsocks -g mtsocks /var/lib/mtsocks
systemctl stop mtsocks 2>/dev/null || true
install -m 755 ./mtsocks /opt/mtsocks/mtsocks
install -m 644 ./mtsocks.service /etc/systemd/system/mtsocks.service

PASS="${1:-}"
if [ -n "$PASS" ] || [ ! -f /var/lib/mtsocks/config.json ]; then
  [ -n "$PASS" ] || PASS="$(head -c 18 /dev/urandom | base64 | tr -dc 'A-Za-z0-9' | head -c 14)"
  sudo -u mtsocks /opt/mtsocks/mtsocks -data /var/lib/mtsocks/config.json \
    -admin-user admin -admin-pass "$PASS" -set-admin-only
  SHOWPASS=1
fi

systemctl daemon-reload
systemctl enable --now mtsocks
sleep 1
systemctl --no-pager --lines=0 status mtsocks || true

IP="$(hostname -I 2>/dev/null | awk '{print $1}')"
echo
echo "panel: http://${IP:-SERVER_IP}:54655"
if [ "${SHOWPASS:-}" = 1 ]; then echo "login: admin / $PASS"; fi
echo "open the firewall for 54655 and your SOCKS5 ports, e.g.:  sudo ufw allow 54655/tcp"
