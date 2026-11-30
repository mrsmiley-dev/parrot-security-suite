#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
mkdir -p dist

for tool in \
  tools/parrot-vulnerability-scanner \
  tools/parrot-password-strength-analyzer \
  tools/parrot-network-traffic-monitor \
  tools/parrot-file-integrity-monitor \
  ./gui
do
  echo "Building wheel: $tool"
  python3 -m pip wheel --no-deps --no-build-isolation --wheel-dir "$ROOT/dist" "$tool"
done

(
  cd dist
  sha256sum ./*.whl > SHA256SUMS
)

echo "Artifacts written to $ROOT/dist"
ls -lh dist
