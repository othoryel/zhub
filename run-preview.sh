#!/bin/sh
cd -- "$(dirname -- "$0")"
exec python3 -m zapret_hub.app "$@"
