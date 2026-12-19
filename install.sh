#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
if [[ $EUID -ne 0 ]]; then exec sudo bash "$PWD/install.sh"; fi
owner="${SUDO_UID:-}"
if [[ -z "$owner" || "$owner" == 0 ]]; then echo 'Запусти ./install.sh от обычного пользователя'; exit 1; fi
command -v pacman >/dev/null || { echo 'Этот установщик для Arch Linux'; exit 1; }
if [[ -f /etc/zapret-hub-owner ]]; then exec bash "$PWD/update.sh"; fi
pacman -S --needed python pyside6 qt6-svg qt6-wayland sing-box openvpn curl nftables python-cryptography yt-dlp iputils
"$PWD/scripts/ensure-zapret-service.sh"
install -d -m 755 /opt/zapret-hub
cp -r zapret_hub assets /opt/zapret-hub/
chown -R root:root /opt/zapret-hub
chmod -R go-w /opt/zapret-hub
install -d -m 700 /var/lib/zapret-hub
if [[ ! -d /var/lib/zapret-hub/original ]]; then
 mkdir -m 700 /var/lib/zapret-hub/original
 cp -a /opt/zapret/config /opt/zapret/ipset /var/lib/zapret-hub/original/
fi
printf '%s\n' "$owner" > /etc/zapret-hub-owner
cat > /etc/systemd/system/zapret-hub.service <<'UNIT'
[Unit]
Description=zhub local network controller
After=network-online.target zapret.service
Wants=network-online.target
[Service]
Type=simple
WorkingDirectory=/opt/zapret-hub
ExecStart=/usr/bin/python -m zapret_hub.service
RuntimeDirectory=zapret-hub
RuntimeDirectoryMode=0755
UMask=0077
Restart=on-failure
RestartSec=5
KillMode=control-group
TimeoutStopSec=15
[Install]
WantedBy=multi-user.target
UNIT
cat > /usr/local/bin/zapret-hub <<'LAUNCH'
#!/bin/sh
cd /opt/zapret-hub
exec /usr/bin/python -m zapret_hub.app "$@"
LAUNCH
chmod 755 /usr/local/bin/zapret-hub
cat > /usr/share/applications/zapret-hub.desktop <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=zhub
Comment=Network and VPN controller
Exec=/usr/local/bin/zapret-hub
Icon=/opt/zapret-hub/assets/zhub.svg
Categories=Network;
StartupWMClass=zhub
Terminal=false
DESKTOP
systemctl daemon-reload
systemctl enable --now zapret-hub.service
echo 'Установлено. Запусти zhub из меню приложений.'
