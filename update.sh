#!/usr/bin/env bash
set -euo pipefail
cd -- "$(dirname -- "$0")"
if [[ $EUID -ne 0 ]]; then exec sudo bash "$PWD/update.sh"; fi
[[ -d /opt/zapret-hub && -f /etc/zapret-hub-owner ]] || { echo 'Сначала запусти install.sh'; exit 1; }
pacman -S --needed python-cryptography yt-dlp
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
install -m 644 assets/zhub.svg /opt/zapret-hub/assets/zhub.svg
chown -R root:root /opt/zapret-hub/zapret_hub /opt/zapret-hub/assets/zhub.svg
chmod -R go-w /opt/zapret-hub/zapret_hub /opt/zapret-hub/assets/zhub.svg
systemctl start zapret-hub
python3 - <<'PY'
import json,socket,time
for _ in range(30):
 try:
  with socket.socket(socket.AF_UNIX) as s:
   s.settimeout(5);s.connect('/run/zapret-hub/control.sock');s.sendall(b'{"op":"status"}\n');r=json.loads(s.makefile('rb').readline())
  if r.get('ok') and r['data'].get('api_version')==6:break
 except (OSError,ValueError):pass
 time.sleep(.5)
else:raise SystemExit('Новая служба не ответила')
print('Служба обновлена до API v6. Почасовой подбор всех стратегий активен согласно настройкам Hub.')
PY
cat > /usr/share/applications/zapret-hub.desktop <<'DESKTOP'
[Desktop Entry]
Type=Application
Name=zhub
Comment=Purple network and VPN controller
Exec=/usr/local/bin/zapret-hub
Icon=/opt/zapret-hub/assets/zhub.svg
Categories=Network;
StartupWMClass=zhub
Terminal=false
DESKTOP
trap - ERR
