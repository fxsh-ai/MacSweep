#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
APP_NAME="MacSweep"
BUILD_DIR="$ROOT_DIR/build"
APP_BUNDLE="$BUILD_DIR/${APP_NAME}.app"
INSTALL_DIR="${HOME}/Applications/${APP_NAME}.app"

INSTALL=false
UNIVERSAL=false
RELEASE=false
for arg in "$@"; do
  case "$arg" in
    --install) INSTALL=true ;;
    --universal) UNIVERSAL=true ;;
    --release) RELEASE=true ;;
    *)
      echo "Unknown option: $arg" >&2
      echo "Usage: $0 [--install] [--universal] [--release]" >&2
      exit 1
      ;;
  esac
done

mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

SDK_FLAGS=()
if [[ ! -d "/Applications/Xcode.app" && -d "/Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk" ]]; then
  SDK_FLAGS=(-sdk /Library/Developer/CommandLineTools/SDKs/MacOSX26.5.sdk)
elif [[ ! -d "/Applications/Xcode.app" && -d "/Library/Developer/CommandLineTools/SDKs/MacOSX15.2.sdk" ]]; then
  SDK_FLAGS=(-sdk /Library/Developer/CommandLineTools/SDKs/MacOSX15.2.sdk)
fi

SWIFT_FILES=(
  "$ROOT_DIR/app/Models.swift"
  "$ROOT_DIR/app/Bridge.swift"
  "$ROOT_DIR/app/Views.swift"
  "$ROOT_DIR/app/MacSweepApp.swift"
)

compile_arch() {
  local arch="$1"
  local out_bin="$2"
  swiftc \
    -O \
    -parse-as-library \
    "${SDK_FLAGS[@]}" \
    -target "${arch}-apple-macosx14.0" \
    -framework SwiftUI \
    -framework AppKit \
    -framework ApplicationServices \
    -framework UserNotifications \
    "${SWIFT_FILES[@]}" \
    -o "$out_bin"
}

if [[ "$UNIVERSAL" == true ]]; then
  compile_arch "arm64" "$BUILD_DIR/${APP_NAME}-arm64"
  compile_arch "x86_64" "$BUILD_DIR/${APP_NAME}-x86_64"
  lipo -create "$BUILD_DIR/${APP_NAME}-arm64" "$BUILD_DIR/${APP_NAME}-x86_64" \
    -output "$APP_BUNDLE/Contents/MacOS/${APP_NAME}"
  rm -f "$BUILD_DIR/${APP_NAME}-arm64" "$BUILD_DIR/${APP_NAME}-x86_64"
else
  HOST_ARCH="$(uname -m)"
  compile_arch "$HOST_ARCH" "$APP_BUNDLE/Contents/MacOS/${APP_NAME}"
fi

# Bundle the Python runtime inside the app so MacSweep.app works standalone.
rm -rf "$APP_BUNDLE/Contents/Resources/macsweep"
mkdir -p "$APP_BUNDLE/Contents/Resources/macsweep"
cp "$ROOT_DIR/macsweep/"*.py "$APP_BUNDLE/Contents/Resources/macsweep/"

ICON_SRC="$ROOT_DIR/app/icon-1024.png"
if [[ -f "$ICON_SRC" ]]; then
  ICONSET="$BUILD_DIR/AppIcon.iconset"
  mkdir -p "$ICONSET"
  for sz in 16 32 128 256 512; do
    sips -z "$sz" "$sz" "$ICON_SRC" --out "$ICONSET/icon_${sz}x${sz}.png" >/dev/null
    sz2=$((sz * 2))
    sips -z "$sz2" "$sz2" "$ICON_SRC" --out "$ICONSET/icon_${sz}x${sz}@2x.png" >/dev/null
  done
  iconutil -c icns "$ICONSET" -o "$APP_BUNDLE/Contents/Resources/AppIcon.icns"
fi

cat > "$APP_BUNDLE/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>en</string>
  <key>CFBundleExecutable</key>
  <string>MacSweep</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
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

if [[ "$RELEASE" == true ]]; then
  RELEASE_ZIP="$BUILD_DIR/${APP_NAME}-macos.zip"
  rm -f "$RELEASE_ZIP"
  ditto -c -k --sequesterRsrc --keepParent "$APP_BUNDLE" "$RELEASE_ZIP"
  echo "Packaged $RELEASE_ZIP"
fi

if [[ "$INSTALL" == true ]]; then
  mkdir -p "${HOME}/Applications"
  if pgrep -x "$APP_NAME" >/dev/null 2>&1; then
    pkill -x "$APP_NAME" || true
    sleep 1
  fi
  if [[ -d "$INSTALL_DIR" ]]; then
    /usr/bin/trash "$INSTALL_DIR"
  fi
  ditto "$APP_BUNDLE" "$INSTALL_DIR"
  echo "Installed $INSTALL_DIR"
elif [[ "$RELEASE" != true ]]; then
  echo "Built $APP_BUNDLE"
fi
