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
  ../parrot-vulnerability-scanner \
  ../parrot-password-strength-analyzer \
  ../parrot-network-traffic-monitor \
  ../parrot-file-integrity-monitor \
  ../parrot-security-gui
do
  "$PYTHON" -m compileall -q -x '(\.venv|build|dist|\.git|__pycache__)' "$tool"
done

echo "== Critical lint =="
if "$PYTHON" -m ruff --version >/dev/null 2>&1; then
  "$PYTHON" -m ruff check --select E9,F63,F7,F82 \
    ../parrot-vulnerability-scanner \
    ../parrot-password-strength-analyzer \
    ../parrot-network-traffic-monitor \
    ../parrot-file-integrity-monitor \
    ../parrot-security-gui
else
  echo "ruff not installed; skipping critical lint"
fi

echo "== Suite tests =="
./scripts/check-suite.sh

echo "Quality checks passed."
