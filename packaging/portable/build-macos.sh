#!/usr/bin/env bash
# OverTop — Portable macOS Universal (Apple Silicon arm64 + Intel x86_64) Builder
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
VERSION="$(tr -d '\r\n' < "$ROOT/internal/version/VERSION")"
[[ "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || exit 1
BUILD_DIR="$(mktemp -d)"
OUT_DIR="$BUILD_DIR/portable"
APP_DIR="$OUT_DIR/OverTop.app/Contents"

mkdir -p "$BUILD_DIR" "$APP_DIR/MacOS" "$APP_DIR/Resources"
cp "$ROOT/packaging/icons/overtop.icns" "$APP_DIR/Resources/overtop.icns"

echo "[1/3] Building Universal otop CLI..."
CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 go build -C "$ROOT" -trimpath -ldflags="-s -w" -o "$BUILD_DIR/otop-arm64" ./cmd/otop
CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 go build -C "$ROOT" -trimpath -ldflags="-s -w" -o "$BUILD_DIR/otop-amd64" ./cmd/otop
lipo -create -output "$OUT_DIR/otop" "$BUILD_DIR/otop-arm64" "$BUILD_DIR/otop-amd64"
cp "$OUT_DIR/otop" "$APP_DIR/MacOS/otop"

echo "[2/3] Building Universal Cocoa/WKWebView OverTop.app..."
CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -C "$ROOT" -trimpath -ldflags="-s -w" -o "$BUILD_DIR/overtop-arm64" ./cmd/overtop
CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -C "$ROOT" -trimpath -ldflags="-s -w" -o "$BUILD_DIR/overtop-amd64" ./cmd/overtop
lipo -create -output "$APP_DIR/MacOS/overtop" "$BUILD_DIR/overtop-arm64" "$BUILD_DIR/overtop-amd64"

echo "[3/3] Writing Info.plist & portable marker..."
cat > "$APP_DIR/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleIconFile</key>
  <string>overtop.icns</string>
  <key>CFBundleName</key>
  <string>OverTop</string>
  <key>CFBundleDisplayName</key>
  <string>OverTop</string>
  <key>CFBundleIdentifier</key>
  <string>com.overtop.portable</string>
  <key>CFBundleVersion</key>
  <string>${VERSION}</string>
  <key>CFBundleShortVersionString</key>
  <string>${VERSION}</string>
  <key>CFBundleExecutable</key>
  <string>overtop</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF

printf "# OverTop Portable Mode Marker v%s\n" "$VERSION" > "$OUT_DIR/portable.toml"
plutil -lint "$APP_DIR/Info.plist"
lipo -verify_arch x86_64 arm64 "$OUT_DIR/otop"
lipo -verify_arch x86_64 arm64 "$APP_DIR/MacOS/overtop"
[[ "$("$OUT_DIR/otop" version)" == "otop (OverTop CLI) $VERSION" ]]
[[ "$("$APP_DIR/MacOS/overtop" --version)" == "OverTop GUI $VERSION" ]]
"$APP_DIR/MacOS/overtop" --self-check --data-dir "$BUILD_DIR/check" >/dev/null
NAME="overtop-${VERSION}-portable-macos-universal.zip"
mkdir -p "$ROOT/dist"
(cd "$OUT_DIR" && zip -q -r "$BUILD_DIR/$NAME" otop OverTop.app portable.toml)
cp "$BUILD_DIR/$NAME" "$ROOT/dist/"
(cd "$ROOT/dist" && shasum -a 256 "$NAME" > "$NAME.sha256")
LOCAL="$ROOT/dist/overtop-portable-macos-universal"
mkdir -p "$LOCAL"
cp "$OUT_DIR/otop" "$OUT_DIR/portable.toml" "$LOCAL/"
ditto "$OUT_DIR/OverTop.app" "$LOCAL/OverTop.app"
echo "Verified OverTop $VERSION macOS package at $ROOT/dist/$NAME"
