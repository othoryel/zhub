#!/usr/bin/env bash
set -euo pipefail

# Backward-compatible wrapper delegating to the multi-distro Linux installer.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
exec bash "$SCRIPT_DIR/install-linux.sh" "$@"
