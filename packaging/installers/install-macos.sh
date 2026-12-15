#!/usr/bin/env bash
# OverTop — Optional macOS System Installer (Requires sudo)
# Note: OverTop.app runs 100% portably from any folder without running this script.
set -euo pipefail

SRC_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
if [[ ! -d "$SRC_DIR/OverTop.app" ]]; then
  SRC_DIR="$(cd "$SRC_DIR/../../dist/overtop-portable-macos-universal" && pwd)"
fi

cp -R "$SRC_DIR/OverTop.app" /Applications/OverTop.app
ln -sf /Applications/OverTop.app/Contents/MacOS/otop /usr/local/bin/otop
/usr/local/bin/otop service install
echo "OverTop installed to /Applications/OverTop.app with LaunchDaemon active."
