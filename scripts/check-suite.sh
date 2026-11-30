#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

for tool in \
  tools/parrot-vulnerability-scanner \
  tools/parrot-password-strength-analyzer \
  tools/parrot-network-traffic-monitor \
  tools/parrot-file-integrity-monitor \
  gui
do
  echo "== $tool =="
  if [ -x .venv/bin/python ]; then
    PYTHON="$ROOT/.venv/bin/python"
  else
    PYTHON=python3
  fi
  (cd "$tool" && "$PYTHON" -m unittest discover -s tests)
done

echo "Suite checks passed."
