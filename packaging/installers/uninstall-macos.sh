#!/usr/bin/env bash
# OverTop — Optional macOS Uninstaller (Requires sudo)
set -euo pipefail

if [[ -x /usr/local/bin/otop ]]; then
  /usr/local/bin/otop service uninstall || true
  rm -f /usr/local/bin/otop
fi
rm -rf /Applications/OverTop.app
echo "OverTop uninstalled cleanly."
