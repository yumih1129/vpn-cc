#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$root"

usage() {
  echo "usage: bash scripts/linux/package-icon.sh [--stop-only] [output-name]"
  echo "  output-name defaults to vpn-cc; writes dist/<output-name>-linux-icon/ and .tar.gz"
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
    bash "$root/scripts/linux/package.sh" --stop-only
    exit 0
    ;;
esac

if [ "$(uname -s)" != "Linux" ]; then
  echo "package-icon.sh runs on Linux only (current: $(uname -s))" >&2
  exit 1
fi

if [ "$#" -gt 1 ]; then
  echo "unexpected argument: '$2'" >&2
  usage >&2
  exit 1
fi

name="${1:-vpn-cc}"
bash "$root/scripts/linux/package.sh" "$name"

dist="$root/dist"
binary="$dist/$name"
icon_root="$root/src/assets/icons"
desktop_source="$icon_root/linux/vpn-cc.desktop"
svg_source="$icon_root/vpn-cc.svg"
sizes="16 24 32 48 64 128 256 512"

if [ ! -f "$binary" ]; then
  echo "packaged executable not found: $binary" >&2
  exit 1
fi
for asset in "$desktop_source" "$svg_source"; do
  if [ ! -f "$asset" ]; then
    echo "icon asset not found: $asset" >&2
    exit 1
  fi
done
for size in $sizes; do
  if [ ! -f "$icon_root/png/vpn-cc-$size.png" ]; then
    echo "icon asset not found: $icon_root/png/vpn-cc-$size.png" >&2
    exit 1
  fi
done

pkg_name="${name}-linux-icon"
pkg_dir="$dist/$pkg_name"
archive="$dist/${pkg_name}.tar.gz"
if [ -e "$pkg_dir" ] || [ -L "$pkg_dir" ]; then
  if [ ! -d "$pkg_dir" ] || [ -L "$pkg_dir" ]; then
    echo "output target is not a directory: $pkg_dir" >&2
    exit 1
  fi
fi
if [ -d "$archive" ]; then
  echo "output archive path is a directory: $archive" >&2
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
  echo "cannot write install script" >&2
  exit 1
fi
chmod 755 "$stage/install.sh"

archive_stage="$stage_parent/${pkg_name}.tar.gz"
if ! tar -czf "$archive_stage" -C "$stage_parent" "$pkg_name"; then
  echo "cannot create archive: $archive_stage" >&2
  exit 1
fi

if [ -e "$pkg_dir" ] || [ -L "$pkg_dir" ]; then
  backup="$stage_parent/previous"
  if ! mv "$pkg_dir" "$backup"; then
    echo "cannot replace existing package directory: $pkg_dir" >&2
    exit 1
  fi
  if ! mv "$stage" "$pkg_dir"; then
    mv "$backup" "$pkg_dir" 2>/dev/null || true
    echo "cannot replace existing package directory: $pkg_dir" >&2
    exit 1
  fi
else
  if ! mv "$stage" "$pkg_dir"; then
    echo "cannot write package directory: $pkg_dir" >&2
    exit 1
  fi
fi
if ! mv -f "$archive_stage" "$archive"; then
  echo "cannot write archive: $archive" >&2
  exit 1
fi
trap - EXIT HUP INT TERM
cleanup

version="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
echo "packaged Linux icon directory: $pkg_dir"
echo "packaged Linux icon archive: $archive"
echo "install with: bash \"$pkg_dir/install.sh\""
echo "version: ${version:-unknown}, author: Yumih"
