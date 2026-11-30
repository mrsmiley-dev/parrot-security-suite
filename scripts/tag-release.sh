#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(python3 -c 'import json; print(json.load(open("suite.json"))["version"])')"
TAG="v$VERSION"

if git -C "$ROOT" rev-parse "$TAG" >/dev/null 2>&1; then
  echo "Tag exists: $TAG"
else
  git -C "$ROOT" tag -a "$TAG" -m "Release $TAG"
  echo "Tagged monorepo: $TAG"
fi

echo "Local release tag ready. No tags were pushed."
