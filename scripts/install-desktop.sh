#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
EXEC="$ROOT/.venv/bin/parrot-gui"
ICON_NAME="parrot-security-suite"
ICON_DIR="$HOME/.local/share/icons/hicolor/256x256/apps"
APP_DIR="$HOME/.local/share/applications"

if [ ! -x "$EXEC" ]; then
  echo "Suite executable not found: $EXEC" >&2
  echo "Run ./scripts/install-suite.sh first." >&2
  exit 1
fi

mkdir -p "$ICON_DIR" "$APP_DIR"
cp "$ROOT/assets/parrot.png" "$ICON_DIR/$ICON_NAME.png"

cat > "$APP_DIR/$ICON_NAME.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=Parrot Security Suite
Comment=Local-first security console for Linux
Exec=$EXEC
Icon=$ICON_NAME
Terminal=false
Categories=Security;System;Utility;
StartupNotify=true
EOF

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$APP_DIR" >/dev/null 2>&1 || true
fi

echo "Desktop launcher installed: $APP_DIR/$ICON_NAME.desktop"
