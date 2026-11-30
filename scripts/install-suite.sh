#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [ ! -d .venv ]; then
  python3 -m venv .venv
fi

source .venv/bin/activate
python -m pip install --upgrade pip

for tool in \
  tools/parrot-vulnerability-scanner \
  tools/parrot-password-strength-analyzer \
  tools/parrot-network-traffic-monitor \
  tools/parrot-file-integrity-monitor \
  gui
do
  if [ -d "$tool" ]; then
    python -m pip install -e "$tool"
  else
    echo "Missing tool directory: $tool" >&2
    exit 1
  fi
done

echo "Suite installed. Run: source .venv/bin/activate && parrot-gui"
