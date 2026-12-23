#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root"

usage() {
  echo "usage: bash scripts/package-mac.sh [output-name]"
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

collect_vpn_pids() {
  {
    pgrep -x vpn-cc 2>/dev/null || true
    pgrep -x vpn 2>/dev/null || true
    ps -axo pid=,comm= 2>/dev/null | while read -r pid comm; do
      [ -n "$comm" ] || continue
      case "$comm" in
        */*)
          case "$comm" in
            "$root"/*)
              base="$(basename "$comm")"
              case "$base" in
                vpn-cc|vpn-cc.exe|vpn|vpn.exe|vpn-cc-*) echo "$pid" ;;
              esac
              ;;
          esac
          ;;
        vpn-cc|vpn-cc.exe|vpn|vpn.exe|vpn-cc-*) echo "$pid" ;;
      esac
    done
  } | sort -u
}

stop_running_vpn() {
  local pids pid i
  pids="$(collect_vpn_pids)"
  if [ -z "$pids" ]; then
    echo "vpn-cc is not running."
    return 0
  fi
  echo "vpn-cc is running (PID $(printf '%s' "$pids" | tr '\n' ' ')); stopping..."
  for pid in $pids; do
    kill -TERM "$pid" 2>/dev/null || true
  done
  i=0
  while [ "$i" -lt 15 ]; do
    pids="$(collect_vpn_pids)"
    if [ -z "$pids" ]; then
      echo "vpn-cc stopped."
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  for pid in $pids; do
    echo "force stopping vpn-cc PID $pid"
    kill -KILL "$pid" 2>/dev/null || true
  done
  sleep 1
  pids="$(collect_vpn_pids)"
  if [ -n "$pids" ]; then
    echo "failed to stop vpn-cc processes: $(printf '%s' "$pids" | tr '\n' ' ')" >&2
    return 1
  fi
  echo "vpn-cc stopped."
}

stop_running_vpn

bash scripts/build-web.sh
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

if command -v codesign >/dev/null 2>&1; then
  if ! codesign --force --sign - "$target" >/dev/null 2>&1; then
    echo "warning: ad-hoc codesign failed: $target" >&2
  fi
fi

xattr -d com.apple.quarantine "$target" >/dev/null 2>&1 || true

if [ "$name" != "vpn" ] && [ -f "$dist/vpn" ]; then
  rm -f "$dist/vpn"
fi

size="$(du -h "$target" 2>/dev/null | awk '{ print $1 }' || true)"
version="$(sed -n 's/^version = "\(.*\)"/\1/p' Cargo.toml | head -1)"
echo "packaged single executable: $target"
echo "version: ${version:-unknown}, author: Yumih"
echo "arch: $(uname -m) ($host), size: ${size:-unknown}"
echo "first run initializes empty bin/, config/ and data/ next to the exe"
echo "run: $target"
