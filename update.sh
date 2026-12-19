#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
if [[ $EUID -ne 0 ]]; then exec sudo bash "$PWD/update.sh"; fi
[[ -d /opt/zapret-hub && -f /etc/zapret-hub-owner ]] || { echo 'Сначала запусти install.sh'; exit 1; }
pacman -S --needed qt6-svg qt6-wayland python-cryptography yt-dlp iputils
# Do not terminate an ongoing scan or a VPN connection owned by this service.
python3 - <<'PY'
import json,socket
from pathlib import Path
if Path('/run/zapret-hub/control.sock').exists():
 with socket.socket(socket.AF_UNIX) as s:
  s.settimeout(10);s.connect('/run/zapret-hub/control.sock');s.sendall(b'{"op":"status"}\n');r=json.loads(s.makefile('rb').readline())
  if not r.get('ok'):raise SystemExit('Не удалось проверить состояние службы')
  d=r['data']
  if d.get('busy'):raise SystemExit('Дождись завершения проверки или отмени её в Hub. Затем повтори обновление.')
  if d.get('mode')=='vpn':raise SystemExit('Сначала отключи VPN в Hub. Затем повтори обновление.')
PY
"$PWD/scripts/ensure-zapret-service.sh" --no-start
python3 scripts/check-python-syntax.py zapret_hub
backup="/opt/zapret-hub-backup-$(date +%Y%m%d-%H%M%S)"
cp -a /opt/zapret-hub "$backup"
systemctl stop zapret-hub
restore() {
  echo 'Обновление не запустилось. Возвращаю предыдущую версию.'
  rm -rf /opt/zapret-hub/zapret_hub
  cp -a "$backup/zapret_hub" /opt/zapret-hub/
  systemctl start zapret-hub
}
trap restore ERR
cp -r zapret_hub/. /opt/zapret-hub/zapret_hub/
install -d -m 755 /opt/zapret-hub/assets
install -m 644 assets/zhub.svg assets/check-light.svg assets/check-dark.svg /opt/zapret-hub/assets/
chown -R root:root /opt/zapret-hub/zapret_hub /opt/zapret-hub/assets/zhub.svg /opt/zapret-hub/assets/check-light.svg /opt/zapret-hub/assets/check-dark.svg
chmod -R go-w /opt/zapret-hub/zapret_hub /opt/zapret-hub/assets/zhub.svg /opt/zapret-hub/assets/check-light.svg /opt/zapret-hub/assets/check-dark.svg
systemctl start zapret-hub
python3 - <<'PY'
import json,socket,time
for _ in range(30):
 try:
  with socket.socket(socket.AF_UNIX) as s:
   s.settimeout(5);s.connect('/run/zapret-hub/control.sock');s.sendall(b'{"op":"status"}\n');r=json.loads(s.makefile('rb').readline())
  if r.get('ok') and r['data'].get('api_version', 0)>=8:break
 except (OSError,ValueError):pass
 time.sleep(.5)
else:raise SystemExit('Новая служба не ответила')
print('Служба обновлена до API v8. Автопроверка и подбор стратегии настраиваются отдельно.')
PY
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
trap - ERR
