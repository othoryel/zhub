#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
ZAPRET_BUNDLE="${ZAPRET_BUNDLE:-$SCRIPT_DIR/vendor/zapret}"
ZAPRET_DIR="${ZAPRET_DIR:-/opt/zapret}"
SYSTEMD_DIR="${SYSTEMD_DIR:-/etc/systemd/system}"
SYSTEMCTL_BIN="${SYSTEMCTL_BIN:-systemctl}"
start_fresh=1

if [[ "${1:-}" == "--no-start" ]]; then
    start_fresh=0
elif [[ -n "${1:-}" ]]; then
    echo "Использование: $0 [--no-start]" >&2
    exit 2
fi

fresh_install=0
install_marker="$ZAPRET_DIR/.zhub-install-incomplete"
if [[ ! -e "$ZAPRET_DIR" ]]; then
    for required in config install_bin.sh init.d/sysv/zapret init.d/systemd/zapret.service; do
        [[ -f "$ZAPRET_BUNDLE/$required" ]] || {
            echo "В комплекте не найден файл Zapret: $required" >&2
            exit 1
        }
    done
    install -d -m 755 "$ZAPRET_DIR"
    cp -a "$ZAPRET_BUNDLE/." "$ZAPRET_DIR/"
    touch "$install_marker"
    fresh_install=1
elif [[ ! -f "$ZAPRET_DIR/config" ]]; then
    echo "$ZAPRET_DIR существует без config. Сохрани каталог и проверь установку Zapret вручную." >&2
    exit 1
elif [[ -e "$install_marker" ]]; then
    fresh_install=1
fi

[[ -x "$ZAPRET_DIR/init.d/sysv/zapret" ]] || {
    echo "Не найден запускаемый скрипт $ZAPRET_DIR/init.d/sysv/zapret" >&2
    exit 1
}
if [[ "$fresh_install" == 1 ]]; then
    [[ -x "$ZAPRET_DIR/install_bin.sh" ]] || {
        echo "Не найден скрипт установки бинарников $ZAPRET_DIR/install_bin.sh" >&2
        exit 1
    }
    (cd -- "$ZAPRET_DIR" && ./install_bin.sh)
fi

if [[ $EUID -eq 0 && "$fresh_install" == 1 ]]; then
    chown -R root:root "$ZAPRET_DIR"
    chmod -R go-w "$ZAPRET_DIR"
fi

install -d -m 755 "$SYSTEMD_DIR"
unit_path="$SYSTEMD_DIR/zapret.service"
unit_changed=0
if unit_output="$("$SYSTEMCTL_BIN" cat zapret.service 2>/dev/null)"; then
    grep -Fq '/opt/zapret/' <<<"$unit_output" || {
        echo "Уже установлена служба zapret, которая не использует /opt/zapret. Оставил её без изменений." >&2
        exit 1
    }
else
    if [[ -e "$unit_path" ]]; then
        echo "$unit_path существует, но systemd не распознаёт его. Служба не изменена." >&2
        exit 1
    fi
    unit_source="$ZAPRET_DIR/init.d/systemd/zapret.service"
    [[ -f "$unit_source" ]] || unit_source="$ZAPRET_BUNDLE/init.d/systemd/zapret.service"
    [[ -f "$unit_source" ]] || {
        echo "Не найден systemd unit службы Zapret" >&2
        exit 1
    }
    install -m 644 "$unit_source" "$unit_path"
    unit_changed=1
fi

if [[ "$unit_changed" == 1 ]]; then
    "$SYSTEMCTL_BIN" daemon-reload
fi
"$SYSTEMCTL_BIN" enable zapret.service

# A new bundled installation starts immediately. Existing installations keep
# their current running state, so installing Zhub does not restart Zapret.
if [[ "$fresh_install" == 1 && "$start_fresh" == 1 ]]; then
    "$SYSTEMCTL_BIN" start zapret.service
    "$SYSTEMCTL_BIN" is-active --quiet zapret.service || {
        echo "Служба Zapret установлена, но не запустилась. Проверь sudo systemctl status zapret." >&2
        exit 1
    }
    rm -f "$install_marker"
fi

if [[ "$fresh_install" == 1 ]]; then
    echo "Zapret установлен из комплекта Zhub."
else
    echo "Служба Zapret зарегистрирована. Существующая конфигурация сохранена."
fi
