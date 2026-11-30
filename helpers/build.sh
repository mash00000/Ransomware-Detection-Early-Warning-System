#!/bin/bash
# Build native Apple Silicon (arm64) Swift/SwiftUI macOS helper app bundle.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_BUNDLE="$SCRIPT_DIR/RDEWSHelper.app"
CONTENTS="$APP_BUNDLE/Contents"
MACOS_DIR="$CONTENTS/MacOS"
MOD_CACHE="${TMPDIR:-/tmp}/rdews_swift_modcache"

mkdir -p "$MACOS_DIR" "$MOD_CACHE"
cp "$SCRIPT_DIR/Info.plist" "$CONTENTS/Info.plist"

echo "Building RDEWSHelper.app for Apple Silicon (arm64)..."
swiftc \
    -module-cache-path "$MOD_CACHE" \
    -target arm64-apple-macos13.0 \
    -parse-as-library \
    -framework SwiftUI \
    -framework AppKit \
    -framework UserNotifications \
    -framework LocalAuthentication \
    "$SCRIPT_DIR/RDEWSHelper.swift" \
    -o "$MACOS_DIR/RDEWSHelper"

# Ad-hoc code sign so macOS UserNotifications & LocalAuthentication recognize the bundle
if command -v codesign >/dev/null 2>&1; then
    codesign --force --deep --sign - "$APP_BUNDLE" >/dev/null 2>&1 || true
fi

file "$MACOS_DIR/RDEWSHelper"
echo "Built: $APP_BUNDLE"
