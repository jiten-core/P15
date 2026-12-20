#!/usr/bin/env sh
# DiodeGuard plug-and-play demo launcher (macOS/Linux).
set -eu
cd "$(dirname "$0")"
exec python3 scripts/run_demo.py "$@"
