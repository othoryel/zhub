#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd -- "$SCRIPT_DIR/.." && pwd)"

usage() {
  cat <<'EOF'
Использование: bash scripts/install-linux.sh [опции]

Опции:
  --uninstall [--purge]  Удалить zhub (делегирует scripts/uninstall-linux.sh)
  --skip-deps            Пропустить установку системных зависимостей
  --no-start             Установить и включить systemd-юниты без запуска
  -h, --help             Показать эту справку
EOF
}

SKIP_DEPS=0
NO_START=0
INTERNAL_INSTALL=0

while [[ $# -gt 0 ]]; do
  case "$1" in
    --uninstall)
      shift
      exec bash "$SCRIPT_DIR/uninstall-linux.sh" "$@"
      ;;
    --skip-deps)
      SKIP_DEPS=1
      shift
      ;;
    --no-start)
      NO_START=1
      shift
      ;;
    --internal-install)
      INTERNAL_INSTALL=1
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

log() {
  printf '[zhub] %s\n' "$*"
}

die() {
  printf '[zhub] ОШИБКА: %s\n' "$*" >&2
  exit 1
}

read_os_release_field() {
  local key="$1"
  local file=""
  if [[ -r /etc/os-release ]]; then
    file=/etc/os-release
  elif [[ -r /usr/lib/os-release ]]; then
    file=/usr/lib/os-release
  else
    return 0
  fi
  awk -F= -v k="$key" '
    $1 == k {
      v = substr($0, length(k) + 2)
      gsub(/^["'\'']|["'\'']$/, "", v)
      print tolower(v)
      exit
    }
  ' "$file"
}

detect_pkg_manager() {
  local os_id os_like
  os_id="$(read_os_release_field ID)"
  os_like="$(read_os_release_field ID_LIKE)"

  case " ${os_id} ${os_like} " in
    *" arch "*|*" cachyos "*|*" endeavouros "*|*" manjaro "*|*" omarchy "*|*" garuda "*|*" arcolinux "*|*" artix "*)
      if command -v pacman >/dev/null 2>&1; then
        echo "pacman"
        return 0
      fi
      ;;
    *" fedora "*|*" nobara "*|*" rhel "*|*" centos "*|*" rocky "*|*" almalinux "*)
      if command -v dnf >/dev/null 2>&1; then
        echo "dnf"
        return 0
      fi
      ;;
    *" debian "*|*" ubuntu "*|*" linuxmint "*|*" pop "*|*" elementary "*|*" zorin "*|*" kali "*|*" parrot "*|*" mx "*)
      if command -v apt-get >/dev/null 2>&1; then
        echo "apt"
        return 0
      fi
      ;;
    *" opensuse"*|*" suse "*|*" sles "*|*" tumbleweed "*|*" leap "*)
      if command -v zypper >/dev/null 2>&1; then
        echo "zypper"
        return 0
      fi
      ;;
  esac

  if command -v pacman >/dev/null 2>&1; then
    echo "pacman"
  elif command -v dnf >/dev/null 2>&1; then
    echo "dnf"
  elif command -v apt-get >/dev/null 2>&1; then
    echo "apt"
  elif command -v zypper >/dev/null 2>&1; then
    echo "zypper"
  else
    echo "unknown"
  fi
}

resolve_target_user() {
  if [[ "$INTERNAL_INSTALL" -eq 1 ]]; then
    TARGET_USER="${ZHUB_TARGET_USER:-root}"
    TARGET_UID="${ZHUB_TARGET_UID:-0}"
  elif [[ "$EUID" -eq 0 && -n "${SUDO_USER:-}" && "${SUDO_USER}" != "root" ]]; then
    TARGET_USER="$SUDO_USER"
    TARGET_UID="${SUDO_UID:-$(id -u "$SUDO_USER")}"
  elif [[ "$EUID" -eq 0 ]]; then
    TARGET_USER="root"
    TARGET_UID="0"
  else
    TARGET_USER="$(id -un)"
    TARGET_UID="$(id -u)"
  fi

  if [[ ! "$TARGET_UID" =~ ^[0-9]+$ ]]; then
    die "Некорректный UID пользователя: $TARGET_UID"
  fi

  TARGET_HOME=""
  if command -v getent >/dev/null 2>&1; then
    TARGET_HOME="$(getent passwd "$TARGET_USER" 2>/dev/null | cut -d: -f6 || true)"
  fi
  if [[ -z "$TARGET_HOME" ]]; then
    if [[ "$TARGET_USER" == "root" ]]; then
      TARGET_HOME="/root"
    else
      TARGET_HOME="${HOME:-/home/$TARGET_USER}"
    fi
  fi
}

run_privileged() {
  if [[ "$EUID" -eq 0 ]]; then
    "$@"
  else
    command -v sudo >/dev/null 2>&1 || die "Нужен sudo для установки системных файлов и зависимостей."
    sudo "$@"
  fi
}

run_as_target_user() {
  if [[ "$EUID" -ne 0 || "$TARGET_USER" == "root" ]]; then
    "$@"
    return $?
  fi

  local target_path="${TARGET_HOME}/.cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  if command -v runuser >/dev/null 2>&1; then
    runuser -u "$TARGET_USER" -- env HOME="$TARGET_HOME" USER="$TARGET_USER" LOGNAME="$TARGET_USER" PATH="$target_path" "$@"
  else
    local cmd_str=""
    local arg
    for arg in "$@"; do
      cmd_str+="$(printf '%q ' "$arg")"
    done
    su -s /bin/bash "$TARGET_USER" -c "export HOME=$(printf '%q' "$TARGET_HOME") PATH=$(printf '%q' "$target_path"); ${cmd_str}"
  fi
}

install_deps() {
  local pm="$1"
  local need_node="$2"
  local need_rust="$3"
  local -a pkgs=()

  if [[ "$pm" == "unknown" ]]; then
    log "Не удалось определить пакетный менеджер — пропускаю установку зависимостей."
    log "Убедитесь вручную, что установлены WebKit2GTK 4.1, GTK 3, libayatana-appindicator, librsvg, openssl, nftables, iproute2, curl, polkit."
    return 0
  fi

  log "Пакетный менеджер: $pm (нужен Node.js: $need_node, нужен Rust: $need_rust)"

  case "$pm" in
    pacman)
      pkgs=(webkit2gtk-4.1 gtk3 libayatana-appindicator librsvg openssl nftables iproute2 curl polkit)
      if [[ "$need_rust" -eq 1 ]]; then
        pkgs+=(base-devel pkgconf)
        if ! command -v rustup >/dev/null 2>&1 && ! pacman -Q rustup >/dev/null 2>&1; then
          if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
            pkgs+=(rust)
          fi
        fi
      fi
      if [[ "$need_node" -eq 1 ]]; then
        if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
          pkgs+=(nodejs npm)
        fi
      fi
      run_privileged pacman -S --needed --noconfirm "${pkgs[@]}"
      ;;
    dnf)
      pkgs=(webkit2gtk4.1 gtk3 libayatana-appindicator-gtk3 librsvg2 openssl nftables iproute curl polkit)
      if [[ "$need_rust" -eq 1 ]]; then
        pkgs+=(webkit2gtk4.1-devel gtk3-devel libayatana-appindicator-gtk3-devel librsvg2-devel openssl-devel gcc gcc-c++ make pkgconf-pkg-config)
        if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
          pkgs+=(rust cargo)
        fi
      fi
      if [[ "$need_node" -eq 1 ]]; then
        if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
          pkgs+=(nodejs npm)
        fi
      fi
      run_privileged dnf install -y "${pkgs[@]}"
      ;;
    apt)
      local polkit_pkg="polkitd"
      if ! apt-cache show polkitd >/dev/null 2>&1; then
        polkit_pkg="policykit-1"
      fi
      pkgs=(libwebkit2gtk-4.1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg2-2 libssl3 nftables iproute2 curl "$polkit_pkg")
      # Debian splits the privilege prompt from the polkit daemon.
      if apt-cache show pkexec >/dev/null 2>&1; then
        pkgs+=(pkexec)
      fi
      if [[ "$need_rust" -eq 1 ]]; then
        pkgs+=(build-essential pkg-config libwebkit2gtk-4.1-dev libgtk-3-dev libayatana-appindicator3-dev librsvg2-dev libssl-dev)
        if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
          pkgs+=(cargo rustc)
        fi
      fi
      if [[ "$need_node" -eq 1 ]]; then
        if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
          pkgs+=(nodejs npm)
        fi
      fi
      run_privileged apt-get update
      run_privileged env DEBIAN_FRONTEND=noninteractive apt-get install -y "${pkgs[@]}"
      ;;
    zypper)
      pkgs=(libwebkit2gtk-4_1-0 libgtk-3-0 libayatana-appindicator3-1 librsvg-2-2 libopenssl3 nftables iproute2 curl polkit)
      if [[ "$need_rust" -eq 1 ]]; then
        pkgs+=(webkit2gtk3-devel gtk3-devel libayatana-appindicator3-devel librsvg-devel libopenssl-devel gcc gcc-c++ make pkg-config)
        if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
          pkgs+=(rust cargo)
        fi
      fi
      if [[ "$need_node" -eq 1 ]]; then
        if ! command -v node >/dev/null 2>&1 || ! command -v npm >/dev/null 2>&1; then
          pkgs+=(nodejs npm)
        fi
      fi
      run_privileged zypper --non-interactive install --no-recommends "${pkgs[@]}"
      ;;
  esac
}

print_optional_hints() {
  local pm="$1"
  local -a missing=()
  command -v sing-box >/dev/null 2>&1 || missing+=("sing-box-lx (VPN-движок: VLESS, WireGuard, AmneziaWG 1.0–3.x)")

  if [[ "${#missing[@]}" -gt 0 ]]; then
    echo ""
    echo "Опциональные пакеты (по желанию):"
    local item
    for item in "${missing[@]}"; do
      echo "  - $item"
    done
    case "$pm" in
      pacman|dnf|apt|zypper)
        echo "  Установите sing-box-lx через GUI: VPN → Компоненты VPN (загрузка с проверкой SHA-256)"
        ;;
    esac
  fi
}

do_privileged_install() {
  local bin_dir="${ZHUB_BIN_DIR:-}"
  local pm="${ZHUB_PKG_MANAGER:-unknown}"
  [[ "$EUID" -eq 0 ]] || die "Внутренняя фаза установки требует прав root."
  [[ -n "$bin_dir" && -f "$bin_dir/zhub" && -f "$bin_dir/zhub-daemon" && -f "$bin_dir/tg-ws-proxy" ]] || die "Не найдены собранные бинарники zhub, zhub-daemon и tg-ws-proxy в '$bin_dir'."

  log "Создаю группу zhub и настраиваю каталоги..."
  groupadd -f zhub
  if [[ "$TARGET_USER" != "root" ]] && id "$TARGET_USER" >/dev/null 2>&1; then
    usermod -aG zhub "$TARGET_USER"
  fi

  install -d -m 0750 -o root -g zhub /etc/zhub
  install -d -m 0755 -o root -g root /var/lib/zhub
  install -d -m 0755 -o root -g root /run/zhub

  if [[ "$TARGET_UID" != "0" ]]; then
    local tmp_uid
    tmp_uid="$(mktemp /etc/zhub/.owner-uid.XXXXXX)"
    printf '%s\n' "$TARGET_UID" > "$tmp_uid"
    chown root:zhub "$tmp_uid"
    chmod 0640 "$tmp_uid"
    mv -f "$tmp_uid" /etc/zhub/owner-uid
  fi

  log "Устанавливаю бинарники в /usr/local/bin..."
  install -Dm755 "$bin_dir/zhub" /usr/local/bin/zhub
  install -Dm755 "$bin_dir/zhub-daemon" /usr/local/bin/zhub-daemon
  install -Dm755 "$bin_dir/tg-ws-proxy" /usr/local/bin/tg-ws-proxy

  log "Устанавливаю ярлык, иконку, Polkit и systemd-юниты..."
  install -Dm644 "$ROOT/assets/zhub.svg" /usr/share/icons/hicolor/scalable/apps/zhub.svg
  sed 's|^Exec=zhub$|Exec=/usr/local/bin/zhub|' "$ROOT/packaging/linux/zhub.desktop" \
    | install -Dm644 /dev/stdin /usr/share/applications/zhub.desktop
  install -Dm644 "$ROOT/packaging/linux/io.github.othoryel.zhub.policy" \
    /usr/share/polkit-1/actions/io.github.othoryel.zhub.policy
  install -Dm644 "$ROOT/packaging/linux/zhub-sysusers.conf" /etc/sysusers.d/zhub.conf
  install -Dm644 "$ROOT/packaging/linux/zhub-tmpfiles.conf" /etc/tmpfiles.d/zhub.conf
  install -Dm644 "$ROOT/packaging/linux/zhub-daemon.socket" /etc/systemd/system/zhub-daemon.socket

  local nft_bin chgrp_bin
  nft_bin="$(command -v nft || { [[ -x /usr/sbin/nft ]] && echo /usr/sbin/nft; } || { [[ -x /sbin/nft ]] && echo /sbin/nft; } || echo /usr/bin/nft)"
  chgrp_bin="$(command -v chgrp || echo /usr/bin/chgrp)"
  sed \
    -e "s|/usr/bin/nft|${nft_bin}|g" \
    -e "s|/usr/bin/chgrp|${chgrp_bin}|g" \
    "$ROOT/packaging/linux/zhub-daemon.service" \
    | install -Dm644 /dev/stdin /etc/systemd/system/zhub-daemon.service

  if [[ -f "$ROOT/THIRD_PARTY_NOTICES.md" ]]; then
    install -Dm644 "$ROOT/THIRD_PARTY_NOTICES.md" /usr/local/share/licenses/zhub/THIRD_PARTY_NOTICES.md
  fi
  for lic in "$ROOT/assets/zapret2/licenses/"*; do
    [[ -f "$lic" ]] && install -Dm644 "$lic" "/usr/local/share/licenses/zhub/$(basename "$lic")"
  done
  if [[ -f "$ROOT/scripts/uninstall-linux.sh" ]]; then
    install -Dm755 "$ROOT/scripts/uninstall-linux.sh" /usr/local/share/zhub/uninstall-linux.sh
  fi

  if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /etc/tmpfiles.d/zhub.conf 2>/dev/null || true
  fi
  if command -v gtk-update-icon-cache >/dev/null 2>&1; then
    gtk-update-icon-cache -q /usr/share/icons/hicolor 2>/dev/null || true
  fi
  if command -v update-desktop-database >/dev/null 2>&1; then
    update-desktop-database -q /usr/share/applications 2>/dev/null || true
  fi

  local sock_ready=0
  if command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    log "Перезагружаю systemd и запускаю zhub-daemon..."
    systemctl daemon-reload
    if [[ "$NO_START" -eq 1 ]]; then
      systemctl enable zhub-daemon.socket zhub-daemon.service
      log "Юниты включены (--no-start)."
    else
      systemctl enable zhub-daemon.socket zhub-daemon.service
      systemctl restart zhub-daemon.socket zhub-daemon.service
      local attempt
      for attempt in $(seq 1 10); do
        if [[ -S /run/zhub/zhub.sock ]]; then
          sock_ready=1
          break
        fi
        sleep 0.5
      done
      if [[ "$sock_ready" -eq 1 ]]; then
        log "Сокет /run/zhub/zhub.sock активен."
      else
        log "ВНИМАНИЕ: сокет /run/zhub/zhub.sock ещё не появился. Журнал службы:"
        journalctl -u zhub-daemon.service -n 20 --no-pager || true
      fi
    fi
  else
    log "systemd не активен как PID 1 — юниты установлены в /etc/systemd/system без запуска."
  fi

  echo ""
  echo "============================================================"
  echo "  zhub успешно установлен!"
  echo "============================================================"
  echo "  Бинарники: /usr/local/bin/zhub, /usr/local/bin/zhub-daemon, /usr/local/bin/tg-ws-proxy"
  echo "  Конфиг:    /etc/zhub (владелец UID: ${TARGET_UID})"
  echo "  Данные:    /var/lib/zhub"
  echo "  Сокет:     /run/zhub/zhub.sock ($([[ "$sock_ready" -eq 1 ]] && echo 'работает' || echo 'не запущен'))"
  echo ""
  if [[ "$TARGET_UID" != "0" ]]; then
    echo "  Запускайте «zhub» из меню приложений или терминала ПРЯМО СЕЙЧАС:"
    echo "  повторный вход в систему НЕ требуется (доступ настроен через /etc/zhub/owner-uid)."
    echo "  Пользователь ${TARGET_USER} также добавлен в группу zhub."
  else
    echo "  Запускайте «zhub» из терминала или меню приложений."
    echo "  Для обычного пользователя: sudo usermod -aG zhub <user> и запишите его UID в /etc/zhub/owner-uid."
  fi
  print_optional_hints "$pm"
  echo ""
  echo "  Удаление: sudo bash \"$SCRIPT_DIR/uninstall-linux.sh\"  (или --purge)"
  echo "============================================================"
}

resolve_target_user

if [[ "$INTERNAL_INSTALL" -eq 1 ]]; then
  do_privileged_install
  exit 0
fi

# Sanity check packaging metadata
for required_file in \
  "$ROOT/packaging/linux/zhub-daemon.socket" \
  "$ROOT/packaging/linux/zhub-daemon.service" \
  "$ROOT/packaging/linux/zhub-sysusers.conf" \
  "$ROOT/packaging/linux/zhub-tmpfiles.conf" \
  "$ROOT/packaging/linux/io.github.othoryel.zhub.policy" \
  "$ROOT/packaging/linux/zhub.desktop" \
  "$ROOT/assets/zhub.svg"; do
  [[ -f "$required_file" ]] || die "Не найден файл пакета: $required_file"
done

PKG_MANAGER="$(detect_pkg_manager)"

NEED_NODE=1
if [[ -f "$ROOT/ui/dist/index.html" ]]; then
  NEED_NODE=0
  log "Найден готовый UI (ui/dist/index.html) — пропускаю Node.js и npm."
fi

NEED_RUST=1
BIN_DIR=""
if [[ -f "$ROOT/bin/zhub" && -f "$ROOT/bin/zhub-daemon" && -f "$ROOT/bin/tg-ws-proxy" ]]; then
  NEED_RUST=0
  BIN_DIR="$ROOT/bin"
  log "Найдены готовые бинарники (bin/zhub, bin/zhub-daemon, bin/tg-ws-proxy) — пропускаю сборку Rust."
fi

if [[ "$SKIP_DEPS" -eq 0 ]]; then
  install_deps "$PKG_MANAGER" "$NEED_NODE" "$NEED_RUST"
else
  log "Пропускаю установку системных зависимостей (--skip-deps)."
fi

if [[ "$NEED_NODE" -eq 1 || "$NEED_RUST" -eq 1 ]]; then
  if [[ "$EUID" -eq 0 && "$TARGET_USER" != "root" ]]; then
    if ! run_as_target_user test -r "$ROOT/Cargo.toml"; then
      die "Каталог $ROOT недоступен пользователю $TARGET_USER. Запустите установщик без sudo: bash scripts/install-linux.sh"
    fi
  fi
fi

if [[ "$NEED_NODE" -eq 1 ]]; then
  [[ -f "$ROOT/ui/package.json" ]] || die "Не найден ui/package.json и отсутствует готовый ui/dist/index.html."
  log "Собираю интерфейс (ui/) от имени пользователя ${TARGET_USER}..."
  if [[ -f "$ROOT/ui/package-lock.json" ]]; then
    run_as_target_user env npm_config_audit=false npm_config_fund=false bash -c "cd $(printf '%q' "$ROOT/ui") && npm ci && npm run build"
  else
    run_as_target_user env npm_config_audit=false npm_config_fund=false bash -c "cd $(printf '%q' "$ROOT/ui") && npm install && npm run build"
  fi
  [[ -f "$ROOT/ui/dist/index.html" ]] || die "Сборка UI не создала ui/dist/index.html."
fi

if [[ "$NEED_RUST" -eq 1 ]]; then
  [[ -f "$ROOT/Cargo.toml" ]] || die "Не найден Cargo.toml."
  if [[ "$EUID" -eq 0 && "$TARGET_USER" != "root" ]]; then
    if run_as_target_user test -w "$ROOT"; then
      BUILD_TARGET_DIR="$ROOT/target"
    else
      BUILD_TARGET_DIR="${TARGET_HOME}/.cache/zhub-build-target"
      run_as_target_user mkdir -p "$BUILD_TARGET_DIR"
    fi
  else
    BUILD_TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  fi

  log "Собираю Rust-бинарники (zhub, zhub-daemon и tg-ws-proxy) от имени пользователя ${TARGET_USER}..."
  # Build separately because zhub-daemon has no `custom-protocol` Cargo feature.
  run_as_target_user env CARGO_TARGET_DIR="$BUILD_TARGET_DIR" cargo build --release --locked --manifest-path "$ROOT/Cargo.toml" -p zhub-tauri --features custom-protocol
  run_as_target_user env CARGO_TARGET_DIR="$BUILD_TARGET_DIR" cargo build --release --locked --manifest-path "$ROOT/Cargo.toml" -p zhub-daemon
  BIN_DIR="$BUILD_TARGET_DIR/release"
fi

[[ -f "$BIN_DIR/zhub" && -f "$BIN_DIR/zhub-daemon" && -f "$BIN_DIR/tg-ws-proxy" ]] || die "Не удалось найти бинарники zhub, zhub-daemon и tg-ws-proxy в '$BIN_DIR'."

INTERNAL_ARGS=(--internal-install)
if [[ "$NO_START" -eq 1 ]]; then
  INTERNAL_ARGS+=(--no-start)
fi

if [[ "$EUID" -eq 0 ]]; then
  ZHUB_TARGET_USER="$TARGET_USER" \
  ZHUB_TARGET_UID="$TARGET_UID" \
  ZHUB_BIN_DIR="$BIN_DIR" \
  ZHUB_PKG_MANAGER="$PKG_MANAGER" \
    bash "$SCRIPT_DIR/install-linux.sh" "${INTERNAL_ARGS[@]}"
else
  run_privileged env \
    ZHUB_TARGET_USER="$TARGET_USER" \
    ZHUB_TARGET_UID="$TARGET_UID" \
    ZHUB_BIN_DIR="$BIN_DIR" \
    ZHUB_PKG_MANAGER="$PKG_MANAGER" \
    bash "$SCRIPT_DIR/install-linux.sh" "${INTERNAL_ARGS[@]}"
fi
