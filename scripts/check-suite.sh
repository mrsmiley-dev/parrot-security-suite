#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

for tool in \
  ../parrot-vulnerability-scanner \
  ../parrot-password-strength-analyzer \
  ../parrot-network-traffic-monitor \
  ../parrot-file-integrity-monitor \
  ../parrot-security-gui
do
  echo "== $tool =="
  if [ -x "$tool/.venv/bin/python" ]; then
    PYTHON="$tool/.venv/bin/python"
  elif [ -x .venv/bin/python ]; then
    PYTHON="$ROOT/.venv/bin/python"
  else
    PYTHON=python3
  fi
  (cd "$tool" && "$PYTHON" -m unittest discover -s tests)
done

echo "Suite checks passed."
