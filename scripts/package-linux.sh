#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

usage() {
  echo "usage: bash scripts/package-linux.sh [output-name]"
  echo "  output-name defaults to vpn-cc; written to dist/<output-name>"
}

case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
esac

name="${1:-vpn-cc}"
case "$name" in
  ""|*/*|.|..)
    echo "invalid output name: '${name}' (expected a plain file name)" >&2
    usage >&2
    exit 1
    ;;
esac

if [ "$(uname -s)" != "Linux" ]; then
  echo "package-linux.sh runs on Linux only (current: $(uname -s))" >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  echo "cargo/rustc not found; install the Rust toolchain first (see README: 安装)" >&2
  exit 1
fi

if pgrep -x vpn-cc >/dev/null 2>&1 || pgrep -x vpn >/dev/null 2>&1; then
  echo "vpn-cc is running; exit the TUI before packaging." >&2
  exit 1
fi

cargo build --release --message-format short

dist="$root/dist"
mkdir -p "$dist"

exe="$root/build/release/vpn-cc"
if [ ! -f "$exe" ]; then
  echo "build artifact not found: $exe" >&2
  exit 1
fi
target="$dist/$name"
cp -f "$exe" "$target"
chmod 755 "$target"

if [ "$name" != "vpn" ] && [ -f "$dist/vpn" ]; then
  rm -f "$dist/vpn"
fi

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
echo "packaged single executable: $target"
echo "version: ${version:-unknown}, author: Yumih"
echo "first run initializes empty bin/, config/ and data/ next to the exe"
