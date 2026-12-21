#!/usr/bin/env bash
set -euo pipefail

PURGE=0

usage() {
  cat <<'EOF'
Использование: bash scripts/uninstall-linux.sh [--purge]

Опции:
  --purge    Также удалить /etc/zhub и /var/lib/zhub
  -h, --help Показать эту справку
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --purge)
      PURGE=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      echo "[zhub] Неизвестная опция: $1" >&2
      usage >&2
      exit 2
      ;;
  esac
done

if [[ "$EUID" -ne 0 ]]; then
  command -v sudo >/dev/null 2>&1 || {
    echo "[zhub] ОШИБКА: нужны права root (sudo) для удаления zhub." >&2
    exit 1
  }
  ARGS=()
  [[ "$PURGE" -eq 1 ]] && ARGS+=(--purge)
  exec sudo bash "${BASH_SOURCE[0]}" "${ARGS[@]}"
fi

echo "[zhub] Останавливаю и отключаю systemd-юниты..."
if command -v systemctl >/dev/null 2>&1; then
  systemctl disable --now zhub-daemon.service zhub-daemon.socket 2>/dev/null || true
fi

echo "[zhub] Удаляю правила firewall (если остались)..."
if command -v nft >/dev/null 2>&1; then
  nft delete table inet zhub_zapret 2>/dev/null || true
fi
for ipt in iptables ip6tables; do
  if command -v "$ipt" >/dev/null 2>&1; then
    while "$ipt" -t mangle -D POSTROUTING -j ZHUB_ZAPRET_OUT 2>/dev/null; do :; done
    while "$ipt" -t mangle -D PREROUTING -j ZHUB_ZAPRET_IN 2>/dev/null; do :; done
    while "$ipt" -t raw -D OUTPUT -j ZHUB_ZAPRET_RAW 2>/dev/null; do :; done
    "$ipt" -t mangle -F ZHUB_ZAPRET_OUT 2>/dev/null || true
    "$ipt" -t mangle -X ZHUB_ZAPRET_OUT 2>/dev/null || true
    "$ipt" -t mangle -F ZHUB_ZAPRET_IN 2>/dev/null || true
    "$ipt" -t mangle -X ZHUB_ZAPRET_IN 2>/dev/null || true
    "$ipt" -t raw -F ZHUB_ZAPRET_RAW 2>/dev/null || true
    "$ipt" -t raw -X ZHUB_ZAPRET_RAW 2>/dev/null || true
  fi
done

echo "[zhub] Удаляю установленные файлы..."
rm -f \
  /usr/local/bin/zhub \
  /usr/local/bin/zhub-daemon \
  /usr/local/bin/tg-ws-proxy \
  /etc/systemd/system/zhub-daemon.service \
  /etc/systemd/system/zhub-daemon.socket \
  /etc/sysusers.d/zhub.conf \
  /etc/tmpfiles.d/zhub.conf \
  /usr/share/applications/zhub.desktop \
  /usr/share/icons/hicolor/scalable/apps/zhub.svg \
  /usr/share/polkit-1/actions/io.github.othoryel.zhub.policy \
  /run/zhub/zhub.sock
rmdir /run/zhub 2>/dev/null || true

if command -v systemctl >/dev/null 2>&1; then
  systemctl daemon-reload 2>/dev/null || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true
fi
if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database -q /usr/share/applications 2>/dev/null || true
fi

if [[ "$PURGE" -eq 1 ]]; then
  echo "[zhub] Удаляю /etc/zhub и /var/lib/zhub (--purge)..."
  rm -rf /etc/zhub /var/lib/zhub
  echo "[zhub] Полностью удалён. При желании удалите группу вручную: sudo groupdel zhub"
else
  echo "[zhub] Удалён. Конфигурация и данные сохранены в /etc/zhub и /var/lib/zhub (для полного удаления используйте --purge)."
fi
