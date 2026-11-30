#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

VERSION="$(python3 -c 'import json; print(json.load(open("suite.json"))["version"])')"
BUNDLE="parrot-security-suite-${VERSION}"

./scripts/build-artifacts.sh

echo "== Verify checksums =="
(
  cd dist
  sha256sum -c SHA256SUMS
)

echo "== Build release bundle =="
mkdir -p "dist/$BUNDLE"
cp dist/*.whl "dist/$BUNDLE/"
cp dist/SHA256SUMS "dist/$BUNDLE/"
cp RELEASE_NOTES.md "dist/$BUNDLE/"
cp docs/INSTALL.md "dist/$BUNDLE/"
cp suite.json "dist/$BUNDLE/"

tar -czf "dist/$BUNDLE.tar.gz" -C dist "$BUNDLE"
sha256sum "dist/$BUNDLE.tar.gz" > "dist/$BUNDLE.tar.gz.sha256"

echo "== Release bundle =="
ls -lh "dist/$BUNDLE.tar.gz"
cat "dist/$BUNDLE.tar.gz.sha256"
