#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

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
cp -f "$exe" "$dist/vpn-cc"

if [ -f "$dist/vpn" ]; then
  rm -f "$dist/vpn"
fi

version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
echo "packaged single executable: $dist/vpn-cc"
echo "version: ${version:-unknown}, author: Yumih"
echo "first run initializes empty bin/, config/ and data/ next to the exe"
