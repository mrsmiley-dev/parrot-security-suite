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
  ../parrot-vulnerability-scanner \
  ../parrot-password-strength-analyzer \
  ../parrot-network-traffic-monitor \
  ../parrot-file-integrity-monitor \
  ../parrot-security-gui
do
  if [ -d "$tool" ]; then
    python -m pip install -e "$tool"
  else
    echo "Missing tool directory: $tool" >&2
    exit 1
  fi
done

echo "Suite installed. Run: source .venv/bin/activate && parrot-gui"
