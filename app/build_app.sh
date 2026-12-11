#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="MacSweep"
BUILD_DIR="$ROOT_DIR/build"
APP_BUNDLE="$BUILD_DIR/${APP_NAME}.app"
INSTALL_DIR="${HOME}/Applications/${APP_NAME}.app"

mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

swiftc \
  -O \
  -parse-as-library \
  -target arm64-apple-macosx14.0 \
  -framework SwiftUI \
  -framework AppKit \
  "$ROOT_DIR/app/Models.swift" \
  "$ROOT_DIR/app/Bridge.swift" \
  "$ROOT_DIR/app/Views.swift" \
  "$ROOT_DIR/app/MacSweepApp.swift" \
  -o "$APP_BUNDLE/Contents/MacOS/${APP_NAME}"

cat > "$APP_BUNDLE/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>MacSweep</string>
  <key>CFBundleIdentifier</key>
  <string>com.macsweep.app</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>MacSweep</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>0.2.0</string>
  <key>CFBundleVersion</key>
  <string>2</string>
  <key>LSMinimumSystemVersion</key>
  <string>14.0</string>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
PLIST

codesign --force --deep --sign - "$APP_BUNDLE" >/dev/null 2>&1 || true

if [[ "${1:-}" == "--install" ]]; then
  mkdir -p "${HOME}/Applications"
  if [[ -d "$INSTALL_DIR" ]]; then
    /usr/bin/trash "$INSTALL_DIR"
  fi
  ditto "$APP_BUNDLE" "$INSTALL_DIR"
  echo "Installed $INSTALL_DIR"
else
  echo "Built $APP_BUNDLE"
fi
