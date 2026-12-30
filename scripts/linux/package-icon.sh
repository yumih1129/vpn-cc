#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$root"

log_scope="打包"
source "$root/scripts/common/log.sh"

usage() {
  echo "用法：bash scripts/linux/package-icon.sh [--stop-only] [输出名]"
  echo "  输出名默认为 vpn-cc，生成 dist/<输出名>-linux-icon/ 与 .tar.gz"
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
    VPN_CC_LOG_SCOPE="打包" bash "$root/scripts/linux/package.sh" --stop-only
    exit 0
    ;;
esac

if [ "$(uname -s)" != "Linux" ]; then
  log_error "仅支持在 Linux 上运行（当前：$(uname -s)）"
  exit 1
fi

if [ "$#" -gt 1 ]; then
  log_error "未知参数：'$2'"
  usage >&2
  exit 1
fi

name="${1:-vpn-cc}"
VPN_CC_LOG_SCOPE="打包" VPN_CC_SKIP_PACKAGE_SUMMARY=1 bash "$root/scripts/linux/package.sh" "$name"

dist="$root/dist"
binary="$dist/$name"
icon_root="$root/src/assets/icons"
desktop_source="$icon_root/linux/vpn-cc.desktop"
svg_source="$icon_root/vpn-cc.svg"
sizes="16 24 32 48 64 128 256 512"

if [ ! -f "$binary" ]; then
  log_error "未找到构建产物：$binary"
  exit 1
fi
for asset in "$desktop_source" "$svg_source"; do
  if [ ! -f "$asset" ]; then
    log_error "未找到图标资源：$asset"
    exit 1
  fi
done
for size in $sizes; do
  if [ ! -f "$icon_root/png/vpn-cc-$size.png" ]; then
    log_error "未找到图标资源：$icon_root/png/vpn-cc-$size.png"
    exit 1
  fi
done

pkg_name="${name}-linux-icon"
pkg_dir="$dist/$pkg_name"
archive="$dist/${pkg_name}.tar.gz"
if [ -e "$pkg_dir" ] || [ -L "$pkg_dir" ]; then
  if [ ! -d "$pkg_dir" ] || [ -L "$pkg_dir" ]; then
    log_error "输出目标不是目录：$pkg_dir"
    exit 1
  fi
fi
if [ -d "$archive" ]; then
  log_error "压缩包路径为目录：$archive"
  exit 1
fi

stage_parent="$(mktemp -d "$dist/.${pkg_name}.tmp.XXXXXX")"
stage="$stage_parent/$pkg_name"
cleanup() {
  rm -rf -- "$stage_parent" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

mkdir -p "$stage/icons/hicolor/scalable/apps"
for size in $sizes; do
  mkdir -p "$stage/icons/hicolor/${size}x${size}/apps"
  cp "$icon_root/png/vpn-cc-$size.png" "$stage/icons/hicolor/${size}x${size}/apps/vpn-cc.png"
done
cp "$svg_source" "$stage/icons/hicolor/scalable/apps/vpn-cc.svg"
cp "$binary" "$stage/vpn-cc"
chmod 755 "$stage/vpn-cc"
cp "$desktop_source" "$stage/vpn-cc.desktop"

if ! cat > "$stage/install.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
data_home="${XDG_DATA_HOME:-$HOME/.local/share}"
app_dir="$data_home/vpn-cc"
apps_dir="$data_home/applications"
icons_dir="$data_home/icons/hicolor"
bin_dir="$HOME/.local/bin"
sizes="16 24 32 48 64 128 256 512"

mkdir -p "$app_dir" "$apps_dir" "$icons_dir" "$bin_dir"

cp "$script_dir/vpn-cc" "$app_dir/vpn-cc.tmp.$$"
chmod 755 "$app_dir/vpn-cc.tmp.$$"
mv -f "$app_dir/vpn-cc.tmp.$$" "$app_dir/vpn-cc"

for size in $sizes; do
  source_icon="$script_dir/icons/hicolor/${size}x${size}/apps/vpn-cc.png"
  target_dir="$icons_dir/${size}x${size}/apps"
  mkdir -p "$target_dir"
  cp "$source_icon" "$target_dir/vpn-cc.png"
done
mkdir -p "$icons_dir/scalable/apps"
cp "$script_dir/icons/hicolor/scalable/apps/vpn-cc.svg" "$icons_dir/scalable/apps/vpn-cc.svg"

exec_path="$app_dir/vpn-cc"
exec_escaped="$(printf '%s' "$exec_path" | sed 's/[\\&|]/\\&/g')"
desktop_tmp="$apps_dir/.vpn-cc.desktop.tmp.$$"
sed "s|^Exec=.*|Exec=\"$exec_escaped\"|" "$script_dir/vpn-cc.desktop" > "$desktop_tmp"
mv -f "$desktop_tmp" "$apps_dir/vpn-cc.desktop"

ln -sfn "$exec_path" "$bin_dir/vpn-cc"

if command -v update-desktop-database >/dev/null 2>&1; then
  update-desktop-database "$apps_dir" >/dev/null 2>&1 || true
fi
if command -v gtk-update-icon-cache >/dev/null 2>&1; then
  gtk-update-icon-cache -q -t "$icons_dir" >/dev/null 2>&1 || true
fi

echo "installed: $exec_path"
echo "launcher: $apps_dir/vpn-cc.desktop"
echo "run: $exec_path"
EOF
then
  log_error "无法写入安装脚本"
  exit 1
fi
chmod 755 "$stage/install.sh"

archive_stage="$stage_parent/${pkg_name}.tar.gz"
if ! tar -czf "$archive_stage" -C "$stage_parent" "$pkg_name"; then
  log_error "无法生成压缩包：$archive_stage"
  exit 1
fi

if [ -e "$pkg_dir" ] || [ -L "$pkg_dir" ]; then
  backup="$stage_parent/previous"
  if ! mv "$pkg_dir" "$backup"; then
    log_error "无法替换现有图标包目录：$pkg_dir"
    exit 1
  fi
  if ! mv "$stage" "$pkg_dir"; then
    mv "$backup" "$pkg_dir" 2>/dev/null || true
    log_error "无法替换现有图标包目录：$pkg_dir"
    exit 1
  fi
else
  if ! mv "$stage" "$pkg_dir"; then
    log_error "无法写入图标包目录：$pkg_dir"
    exit 1
  fi
fi
if ! mv -f "$archive_stage" "$archive"; then
  log_error "无法写入压缩包：$archive"
  exit 1
fi
trap - EXIT HUP INT TERM
cleanup

version="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
if [ -z "$version" ]; then
  log_error "无法读取 Cargo.toml 中的版本号"
  exit 1
fi
log_info "可执行文件：$binary"
log_info "图标包：$pkg_dir"
log_info "压缩包：$archive"
log_info "安装：bash \"$pkg_dir/install.sh\""
log_info "版本：$version"
log_info "作者：Yumih"
log_info "平台：Linux $(uname -m)"
