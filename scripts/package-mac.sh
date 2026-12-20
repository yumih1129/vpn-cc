#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

if [ "$(uname -s)" != "Darwin" ]; then
  echo "package-mac.sh runs on macOS only (current: $(uname -s))" >&2
  exit 1
fi

if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
  echo "cargo/rustc not found; install the Rust toolchain first (see README: 安装)" >&2
  exit 1
fi

host="$(rustc -vV | awk '/^host:/ { print $2 }')"
if [ -z "$host" ]; then
  echo "cannot resolve rustc host target" >&2
  exit 1
fi

if command -v rustup >/dev/null 2>&1; then
  if ! rustup target list --installed | grep -qx "$host"; then
    echo "rust target not installed: $host (run: rustup target add $host)" >&2
    exit 1
  fi
fi

if pgrep -x vpn-cc >/dev/null 2>&1; then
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

target="$dist/vpn-cc"
cp -f "$exe" "$target"
chmod 755 "$target"

if command -v codesign >/dev/null 2>&1; then
  if ! codesign --force --sign - "$target" >/dev/null 2>&1; then
    echo "warning: ad-hoc codesign failed: $target" >&2
  fi
fi

xattr -d com.apple.quarantine "$target" >/dev/null 2>&1 || true

if [ -f "$dist/vpn" ]; then
  rm -f "$dist/vpn"
fi

size="$(du -h "$target" 2>/dev/null | awk '{ print $1 }' || true)"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
echo "packaged single executable: $target"
echo "version: ${version:-unknown}, author: Yumih"
echo "arch: $(uname -m) ($host), size: ${size:-unknown}"
echo "first run initializes empty bin/, config/ and data/ next to the exe"
echo "run: $target"
