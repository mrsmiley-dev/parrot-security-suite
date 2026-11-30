#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

tag_repo() {
  local path="$1"
  local tag="$2"
  if git -C "$path" rev-parse "$tag" >/dev/null 2>&1; then
    echo "Tag exists: $path $tag"
  else
    git -C "$path" tag -a "$tag" -m "Release $tag"
    echo "Tagged: $path $tag"
  fi
}

tag_repo "$ROOT/../parrot-vulnerability-scanner" "v0.1.0"
tag_repo "$ROOT/../parrot-password-strength-analyzer" "v0.1.0"
tag_repo "$ROOT/../parrot-network-traffic-monitor" "v0.1.0"
tag_repo "$ROOT/../parrot-file-integrity-monitor" "v0.1.0"
tag_repo "$ROOT/../parrot-security-gui" "v0.8.1"
tag_repo "$ROOT" "v0.1.0"

echo "Local release tags ready. No tags were pushed."
