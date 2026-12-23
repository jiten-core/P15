#!/usr/bin/env bash
# DiodeGuard one-command installer (Linux / macOS)
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

echo "== DiodeGuard Installer =="
python3 --version
if [ ! -d ".venv" ]; then
  python3 -m venv .venv
fi
.venv/bin/python -m pip install --upgrade pip -q
.venv/bin/python -m pip install -r requirements.txt -q

mkdir -p var/spool var/state var/reports var/exports var/logs var/corpus var/uploads
[ -f var/runtime_config.json ] || cp docs/runtime_config.example.json var/runtime_config.json
[ -f var/state/allowlist.json ] || echo '{"cidrs":[],"domains":[],"ports":[],"ja4s":[],"threat_classes":[]}' > var/state/allowlist.json

if [ ! -f web/dist/index.html ]; then
  if command -v npm >/dev/null 2>&1 && [ -f web/package.json ]; then
    echo "Building React SOC bundle (web/dist)..."
    (cd web && npm install --no-audit --no-fund && npm run build)
  else
    echo "  [--] web/dist missing and npm not found (install Node.js LTS to build React UI)"
  fi
else
  echo "  [OK] Pre-built React SOC bundle present (web/dist/)"
fi

echo "Passive sensor check:"
for tool in dumpcap tshark zeek suricata docker; do
  if command -v "$tool" >/dev/null 2>&1; then
    echo "  [OK] $tool: $(command -v "$tool")"
  else
    echo "  [--] $tool not installed (optional)"
  fi
done

.venv/bin/python scripts/preflight.py --config var/runtime_config.json
echo "Done. Start with: python3 scripts/start_soc.py"
