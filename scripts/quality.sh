#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ -x .venv/bin/python ]; then
  PYTHON="$ROOT/.venv/bin/python"
else
  PYTHON=python3
fi

echo "== Compile all packages =="
for tool in \
  tools/parrot-vulnerability-scanner \
  tools/parrot-password-strength-analyzer \
  tools/parrot-network-traffic-monitor \
  tools/parrot-file-integrity-monitor \
  gui
do
  "$PYTHON" -m compileall -q -x '(\.venv|build|dist|\.git|__pycache__)' "$tool"
done

echo "== Critical lint =="
if "$PYTHON" -m ruff --version >/dev/null 2>&1; then
  "$PYTHON" -m ruff check --select E9,F63,F7,F82 tools gui
else
  echo "ruff not installed; skipping critical lint"
fi

echo "== Suite tests =="
./scripts/check-suite.sh

echo "Quality checks passed."
