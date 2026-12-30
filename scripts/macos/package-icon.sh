#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$root"

log_scope="打包"
source "$root/scripts/common/log.sh"

usage() {
  echo "用法：bash scripts/macos/package-icon.sh [--stop-only] [输出名]"
  echo "  输出名默认为 vpn-cc，生成 dist/<输出名>.app 与 dist/<输出名>.app.zip"
  echo "  --stop-only  停止运行中的实例并退出"
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  --stop-only)
    if [ "$#" -gt 1 ]; then
      log_error "未知参数：'$2'"
      usage >&2
      exit 1
    fi
    VPN_CC_LOG_SCOPE="打包" bash "$root/scripts/macos/package.sh" --stop-only
    exit 0
    ;;
esac

if [ "$(uname -s)" != "Darwin" ]; then
  log_error "仅支持在 macOS 上运行（当前：$(uname -s)）"
  exit 1
fi

if [ "$#" -gt 1 ]; then
  log_error "未知参数：'$2'"
  usage >&2
  exit 1
fi

name="${1:-vpn-cc}"
version="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
if [ -z "$version" ]; then
  log_error "无法读取 Cargo.toml 中的版本号"
  exit 1
fi
VPN_CC_LOG_SCOPE="打包" VPN_CC_SKIP_PACKAGE_SUMMARY=1 bash "$root/scripts/macos/package.sh" "$name"

dist="$root/dist"
binary="$dist/$name"
icon="$root/src/assets/icons/macos/vpn-cc.icns"
if [ ! -f "$binary" ]; then
  log_error "未找到构建产物：$binary"
  exit 1
fi
if [ ! -f "$icon" ]; then
  log_error "未找到图标资源：$icon"
  exit 1
fi

app="$dist/$name.app"
zip="$dist/$name.app.zip"
if [ -e "$app" ] || [ -L "$app" ]; then
  if [ ! -d "$app" ] || [ -L "$app" ]; then
    log_error "输出目标不是目录：$app"
    exit 1
  fi
fi
if [ -d "$zip" ]; then
  log_error "压缩包路径为目录：$zip"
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
  log_error "无法创建应用包目录：$stage"
  exit 1
fi
if ! cp "$binary" "$stage/Contents/MacOS/$name"; then
  log_error "无法复制可执行文件到应用包"
  exit 1
fi
if ! chmod 755 "$stage/Contents/MacOS/$name"; then
  log_error "无法设置可执行权限：$stage/Contents/MacOS/$name"
  exit 1
fi
if ! cp "$icon" "$stage/Contents/Resources/AppIcon.icns"; then
  log_error "无法复制应用图标"
  exit 1
fi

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
  log_error "无法写入 Info.plist"
  exit 1
fi

if command -v codesign >/dev/null 2>&1; then
  if ! codesign --force --sign - "$stage" >/dev/null 2>&1; then
    log_error "临时签名失败：$stage"
    exit 1
  fi
fi
if command -v xattr >/dev/null 2>&1; then
  xattr -dr com.apple.quarantine "$stage" >/dev/null 2>&1 || true
fi

zip_stage="$stage_parent/$name.app.zip"
if ! ditto -c -k --sequesterRsrc --keepParent "$stage" "$zip_stage"; then
  log_error "无法生成压缩包：$zip_stage"
  exit 1
fi

if [ -e "$app" ] || [ -L "$app" ]; then
  backup="$stage_parent/previous.app"
  if ! mv "$app" "$backup"; then
    log_error "无法替换现有应用包：$app"
    exit 1
  fi
  if ! mv "$stage" "$app"; then
    mv "$backup" "$app" 2>/dev/null || true
    log_error "无法替换现有应用包：$app"
    exit 1
  fi
else
  if ! mv "$stage" "$app"; then
    log_error "无法写入应用包：$app"
    exit 1
  fi
fi
if ! mv -f "$zip_stage" "$zip"; then
  log_error "无法写入压缩包：$zip"
  exit 1
fi
trap - EXIT HUP INT TERM
cleanup

log_info "可执行文件：$binary"
log_info "应用包：$app"
log_info "压缩包：$zip"
log_info "版本：$version"
log_info "作者：Yumih"
log_info "平台：macOS $(uname -m)"
