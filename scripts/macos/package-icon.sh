#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$root"

usage() {
  echo "usage: bash scripts/macos/package-icon.sh [--stop-only] [output-name]"
  echo "  output-name defaults to vpn-cc; writes dist/<output-name>.app and dist/<output-name>.app.zip"
  echo "  --stop-only  stop running vpn-cc instances and exit"
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  --stop-only)
    if [ "$#" -gt 1 ]; then
      echo "unexpected argument: '$2'" >&2
      usage >&2
      exit 1
    fi
    bash "$root/scripts/macos/package.sh" --stop-only
    exit 0
    ;;
esac

if [ "$(uname -s)" != "Darwin" ]; then
  echo "package-icon.sh runs on macOS only (current: $(uname -s))" >&2
  exit 1
fi

if [ "$#" -gt 1 ]; then
  echo "unexpected argument: '$2'" >&2
  usage >&2
  exit 1
fi

name="${1:-vpn-cc}"
bash "$root/scripts/macos/package.sh" "$name"

dist="$root/dist"
binary="$dist/$name"
icon="$root/src/assets/icons/macos/vpn-cc.icns"
if [ ! -f "$binary" ]; then
  echo "packaged executable not found: $binary" >&2
  exit 1
fi
if [ ! -f "$icon" ]; then
  echo "icon file not found: $icon" >&2
  exit 1
fi

app="$dist/$name.app"
zip="$dist/$name.app.zip"
if [ -e "$app" ] || [ -L "$app" ]; then
  if [ ! -d "$app" ] || [ -L "$app" ]; then
    echo "output target is not a directory: $app" >&2
    exit 1
  fi
fi
if [ -d "$zip" ]; then
  echo "output archive path is a directory: $zip" >&2
  exit 1
fi

stage_parent="$(mktemp -d "$dist/.${name}.app.tmp.XXXXXX")"
stage="$stage_parent/$name.app"
cleanup() {
  rm -rf -- "$stage_parent" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if ! mkdir -p "$stage/Contents/MacOS" "$stage/Contents/Resources"; then
  echo "cannot create app bundle: $stage" >&2
  exit 1
fi
if ! cp "$binary" "$stage/Contents/MacOS/$name"; then
  echo "cannot copy executable into app bundle" >&2
  exit 1
fi
if ! chmod 755 "$stage/Contents/MacOS/$name"; then
  echo "cannot set executable permissions: $stage/Contents/MacOS/$name" >&2
  exit 1
fi
if ! cp "$icon" "$stage/Contents/Resources/AppIcon.icns"; then
  echo "cannot copy app icon" >&2
  exit 1
fi

version="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
version="${version:-0.0.0}"
if ! cat > "$stage/Contents/Info.plist" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>CFBundleDevelopmentRegion</key>
  <string>zh_CN</string>
  <key>CFBundleDisplayName</key>
  <string>$name</string>
  <key>CFBundleExecutable</key>
  <string>$name</string>
  <key>CFBundleIconFile</key>
  <string>AppIcon</string>
  <key>CFBundleIdentifier</key>
  <string>com.relayscope.vpn-cc</string>
  <key>CFBundleInfoDictionaryVersion</key>
  <string>6.0</string>
  <key>CFBundleName</key>
  <string>$name</string>
  <key>CFBundlePackageType</key>
  <string>APPL</string>
  <key>CFBundleShortVersionString</key>
  <string>$version</string>
  <key>CFBundleVersion</key>
  <string>$version</string>
  <key>LSMinimumSystemVersion</key>
  <string>10.15</string>
  <key>LSUIElement</key>
  <true/>
  <key>NSHighResolutionCapable</key>
  <true/>
</dict>
</plist>
EOF
then
  echo "cannot write Info.plist" >&2
  exit 1
fi

if command -v codesign >/dev/null 2>&1; then
  if ! codesign --force --sign - "$stage" >/dev/null 2>&1; then
    echo "ad-hoc codesign failed: $stage" >&2
    exit 1
  fi
fi
if command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine "$stage" >/dev/null 2>&1 || true
fi

zip_stage="$stage_parent/$name.app.zip"
if ! ditto -c -k --sequesterRsrc --keepParent "$stage" "$zip_stage"; then
  echo "cannot create zip archive: $zip_stage" >&2
  exit 1
fi

if [ -e "$app" ] || [ -L "$app" ]; then
  backup="$stage_parent/previous.app"
  if ! mv "$app" "$backup"; then
    echo "cannot replace existing app bundle: $app" >&2
    exit 1
  fi
  if ! mv "$stage" "$app"; then
    mv "$backup" "$app" 2>/dev/null || true
    echo "cannot replace existing app bundle: $app" >&2
    exit 1
  fi
else
  if ! mv "$stage" "$app"; then
    echo "cannot write app bundle: $app" >&2
    exit 1
  fi
fi
if ! mv -f "$zip_stage" "$zip"; then
  echo "cannot write zip archive: $zip" >&2
  exit 1
fi
trap - EXIT HUP INT TERM
cleanup

echo "packaged macOS app bundle: $app"
echo "packaged zip archive: $zip"
echo "version: $version, author: Yumih"
