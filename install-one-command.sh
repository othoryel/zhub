#!/usr/bin/env bash
set -euo pipefail

repo='othoryel/zhub'
branch='main'

command -v pacman >/dev/null || { echo 'Установка рассчитана на Arch Linux.' >&2; exit 1; }
command -v curl >/dev/null || { echo 'Нужен curl. Установи его и повтори команду.' >&2; exit 1; }
command -v tar >/dev/null || { echo 'Нужен tar. Установи его и повтори команду.' >&2; exit 1; }

workdir="$(mktemp -d)"
trap 'rm -rf -- "$workdir"' EXIT
archive="$workdir/zhub.tar.gz"
url="https://github.com/$repo/archive/refs/heads/$branch.tar.gz"

curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' "$url" --output "$archive"
tar --extract --gzip --file "$archive" --directory "$workdir" --no-same-owner --no-same-permissions
source_dir="$workdir/zhub-$branch"
[[ -x "$source_dir/install.sh" ]] || { echo 'В архиве не найден установщик Zhub.' >&2; exit 1; }

(cd -- "$source_dir" && bash ./install.sh "$@")
