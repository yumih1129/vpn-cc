#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$root"

usage() {
  echo "usage: bash scripts/macos/package.sh [--stop-only|--check-only] [output-name]"
  echo "  output-name defaults to vpn-cc; written to dist/<output-name>"
  echo "  --stop-only   stop running vpn-cc instances and exit"
  echo "  --check-only  check for running vpn-cc instances and exit without stopping"
}

stop_only=0
check_only=0
case "${1:-}" in
  -h|--help)
    usage
    exit 0
    ;;
  --stop-only)
    stop_only=1
    shift
    ;;
  --check-only)
    check_only=1
    shift
    ;;
esac
if { [ "$stop_only" -ne 0 ] || [ "$check_only" -ne 0 ]; } && [ "$#" -gt 0 ]; then
  echo "unexpected argument: '$1'" >&2
  usage >&2
  exit 1
fi

name="${1:-vpn-cc}"
invalid_name=0
case "$name" in
  [A-Za-z0-9]*) ;;
  *) invalid_name=1 ;;
esac
case "$name" in
  *[!A-Za-z0-9._+-]*) invalid_name=1 ;;
esac
if [ "$invalid_name" -ne 0 ]; then
  echo "invalid output name: '${name}' (expected letters, digits, '.', '_', '+', '-'; first character must be a letter or digit)" >&2
  usage >&2
  exit 1
fi

if [ "$(uname -s)" != "Darwin" ]; then
  echo "package.sh runs on macOS only (current: $(uname -s))" >&2
  exit 1
fi

if [ "$stop_only" -eq 0 ] && [ "$check_only" -eq 0 ]; then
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
fi

is_project_vpn_exe() {
  local exe="$1"
  case "$exe" in
    "$root"/dist/*/*) return 1 ;;
    "$root"/dist/*|"$root"/build/debug/vpn-cc|"$root"/build/release/vpn-cc) return 0 ;;
  esac
  return 1
}

resolve_process_exe() {
  local pid="$1" comm="$2" exe=""
  exe="$(lsof -a -p "$pid" -d txt -Fn 2>/dev/null | awk '/^n/ { sub(/^n/, ""); print; exit }' || true)"
  if [ -z "$exe" ]; then
    case "$comm" in
      /*) exe="$comm" ;;
      *) return 0 ;;
    esac
  fi
  exe="${exe% (deleted)}"
  if command -v realpath >/dev/null 2>&1; then
    exe="$(realpath "$exe" 2>/dev/null || printf '%s' "$exe")"
  elif command -v perl >/dev/null 2>&1; then
    exe="$(perl -MCwd=abs_path -e 'print abs_path($ARGV[0])' "$exe" 2>/dev/null || printf '%s' "$exe")"
  fi
  printf '%s' "$exe"
}

is_vpn_process_name() {
  local base="$1"
  case "$base" in
    "$name"|vpn-cc|vpn-cc.exe|vpn|vpn-cc-*) return 0 ;;
  esac
  return 1
}

collect_suspected_vpn_pids() {
  local pid comm base exe
  ps -axo pid=,comm= 2>/dev/null | while read -r pid comm; do
    [ -n "$pid" ] && [ -n "$comm" ] || continue
    base="${comm##*/}"
    is_vpn_process_name "$base" || continue
    exe="$(resolve_process_exe "$pid" "$comm")"
    [ -z "$exe" ] || continue
    if pid_is_running "$pid"; then
      echo "$pid"
    fi
  done | sort -u
}

collect_vpn_pids() {
  local pid comm base exe
  ps -axo pid=,comm= 2>/dev/null | while read -r pid comm; do
    [ -n "$pid" ] && [ -n "$comm" ] || continue
    base="${comm##*/}"
    case "$comm" in
      "$root"/dist/*|"$root"/build/debug/vpn-cc|"$root"/build/release/vpn-cc) ;;
      *)
        is_vpn_process_name "$base" || continue
        ;;
    esac
    exe="$(resolve_process_exe "$pid" "$comm")"
    [ -n "$exe" ] || continue
    if is_project_vpn_exe "$exe"; then
      echo "$pid"
    fi
  done | sort -u
}

pid_is_running() {
  local state
  state="$(ps -o stat= -p "$1" 2>/dev/null | tr -d '[:space:]' || true)"
  [ -n "$state" ] || return 1
  case "$state" in
    Z*|X*) return 1 ;;
    *) return 0 ;;
  esac
}

process_exe() {
  local pid="$1" comm exe
  comm="$(ps -o comm= -p "$pid" 2>/dev/null | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' || true)"
  [ -n "$comm" ] || return 1
  exe="$(resolve_process_exe "$pid" "$comm")"
  [ -n "$exe" ] || return 1
  printf '%s' "$exe"
}

process_start_time() {
  local start
  start="$(LC_ALL=C ps -o lstart= -p "$1" 2>/dev/null | awk '{$1=$1; print}' || true)"
  [ -n "$start" ] || return 1
  printf '%s' "$start"
}

capture_identity() {
  local pid="$1" exe start
  exe="$(process_exe "$pid" 2>/dev/null || true)"
  start="$(process_start_time "$pid" 2>/dev/null || true)"
  [ -n "$exe" ] && [ -n "$start" ] || return 1
  printf '%s\t%s\t%s' "$pid" "$exe" "$start"
}

pid_matches_identity() {
  local pid="$1" expected_exe="$2" expected_start="$3" exe start
  pid_is_running "$pid" || return 1
  exe="$(process_exe "$pid" 2>/dev/null || true)"
  [ -n "$exe" ] && [ "$exe" = "$expected_exe" ] || return 1
  start="$(process_start_time "$pid" 2>/dev/null || true)"
  [ -n "$start" ] && [ "$start" = "$expected_start" ]
}

tracked_pids_running() {
  local records="$1" pid exe start
  while IFS=$'\t' read -r pid exe start; do
    [ -n "$pid" ] || continue
    if pid_matches_identity "$pid" "$exe" "$start"; then
      return 0
    fi
  done <<EOF
$records
EOF
  return 1
}

collect_descendants() {
  local parent="$1" child
  while read -r child; do
    [ -n "$child" ] || continue
    echo "$child"
    collect_descendants "$child"
  done < <(ps -axo pid=,ppid= 2>/dev/null | awk -v parent="$parent" '$2 == parent { print $1 }')
}

refresh_target_records() {
  local records="$1" pid exe start child
  {
    printf '%s\n' "$records"
    while IFS=$'\t' read -r pid exe start; do
      [ -n "$pid" ] || continue
      pid_matches_identity "$pid" "$exe" "$start" || continue
      for child in $(collect_descendants "$pid"); do
        capture_identity "$child" || true
        printf '\n'
      done
    done <<EOF
$records
EOF
  } | sed '/^$/d' | sort -u
}

stop_running_vpn() {
  local pids pid child raw_pids target_records exe start i suspected
  suspected="$(collect_suspected_vpn_pids)"
  if [ -n "$suspected" ]; then
    echo "detected vpn-cc process(es) that cannot be inspected (PID $(printf '%s' "$suspected" | tr '\n' ' ')); they may be running as root. Stop them with 'vpn-cc web stop' / 'vpn-cc stop' or rerun packaging as root." >&2
    return 1
  fi
  pids="$(collect_vpn_pids)"
  if [ -z "$pids" ]; then
    echo "vpn-cc is not running."
    return 0
  fi
  for pid in $pids; do
    if ! kill -0 "$pid" 2>/dev/null && pid_is_running "$pid"; then
      echo "detected vpn-cc process(es) that cannot be stopped (PID $pid); they may be running as root. Stop them with 'vpn-cc web stop' / 'vpn-cc stop' or rerun packaging as root." >&2
      return 1
    fi
  done
  echo "vpn-cc is running (PID $(printf '%s' "$pids" | tr '\n' ' ')); stopping..."
  raw_pids=""
  for pid in $pids; do
    raw_pids="$raw_pids $pid"
    for child in $(collect_descendants "$pid"); do
      raw_pids="$raw_pids $child"
    done
  done
  target_records="$(for pid in $(printf '%s\n' $raw_pids | sort -u); do
    capture_identity "$pid" || true
    printf '\n'
  done | sed '/^$/d' | sort -u)"
  target_records="$(refresh_target_records "$target_records")"
  while IFS=$'\t' read -r pid exe start; do
    [ -n "$pid" ] || continue
    if pid_matches_identity "$pid" "$exe" "$start"; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done <<EOF
$target_records
EOF

  i=0
  while [ "$i" -lt 15 ]; do
    if ! tracked_pids_running "$target_records" && [ -z "$(collect_vpn_pids)" ]; then
      echo "vpn-cc and child processes stopped."
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  target_records="$(refresh_target_records "$target_records")"
  while IFS=$'\t' read -r pid exe start; do
    [ -n "$pid" ] || continue
    if pid_matches_identity "$pid" "$exe" "$start"; then
      echo "force stopping vpn-cc process PID $pid"
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done <<EOF
$target_records
EOF
  i=0
  while [ "$i" -lt 5 ]; do
    if ! tracked_pids_running "$target_records" && [ -z "$(collect_vpn_pids)" ]; then
      echo "vpn-cc and child processes stopped."
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  echo "failed to stop vpn-cc processes or children; stop them manually and retry" >&2
  return 1
}

check_running_vpn() {
  local suspected pids
  suspected="$(collect_suspected_vpn_pids)"
  if [ -n "$suspected" ]; then
    echo "detected vpn-cc process(es) that cannot be inspected (PID $(printf '%s' "$suspected" | tr '\n' ' ')); they may be running as root. Stop them with 'vpn-cc web stop' / 'vpn-cc stop' or rerun as root." >&2
    return 1
  fi
  pids="$(collect_vpn_pids)"
  if [ -n "$pids" ]; then
    echo "vpn-cc is running (PID $(printf '%s' "$pids" | tr '\n' ' ')); stop it before cleaning, or run cleanup without --no-stop." >&2
    return 1
  fi
  echo "vpn-cc is not running."
  return 0
}

if [ "$check_only" -ne 0 ]; then
  if ! check_running_vpn; then
    exit 1
  fi
  exit 0
fi

stop_running_vpn
if [ "$stop_only" -ne 0 ]; then
  exit 0
fi

if ! bash "$root/scripts/common/build-web.sh"; then
  echo "Web UI build failed" >&2
  exit 1
fi
if ! cargo build --release --message-format short; then
  echo "cargo build --release failed" >&2
  exit 1
fi

dist="$root/dist"
if ! mkdir -p "$dist"; then
  echo "cannot create output directory: $dist" >&2
  exit 1
fi

exe="$root/build/release/vpn-cc"
if [ ! -f "$exe" ]; then
  echo "build artifact not found: $exe" >&2
  exit 1
fi
target="$dist/$name"
if [ -e "$target" ] && [ ! -f "$target" ]; then
  echo "output target is not a regular file: $target" >&2
  exit 1
fi

if ! temporary="$(mktemp "$dist/.${name}.tmp.XXXXXX")"; then
  echo "cannot create temporary artifact in: $dist" >&2
  exit 1
fi
cleanup() {
  rm -f "$temporary"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if ! cp "$exe" "$temporary"; then
  echo "cannot copy build artifact to: $temporary" >&2
  exit 1
fi
if ! chmod 755 "$temporary"; then
  echo "cannot set executable permissions: $temporary" >&2
  exit 1
fi
if command -v codesign >/dev/null 2>&1; then
  if ! codesign --force --sign - "$temporary" >/dev/null 2>&1; then
    echo "ad-hoc codesign failed: $temporary" >&2
    exit 1
  fi
fi
if ! xattr -d com.apple.quarantine "$temporary" >/dev/null 2>&1; then
  if xattr "$temporary" 2>/dev/null | grep -q 'com.apple.quarantine'; then
    echo "cannot remove quarantine attribute: $temporary" >&2
    exit 1
  fi
fi
if ! mv -f "$temporary" "$target"; then
  echo "cannot replace packaged artifact: $target" >&2
  exit 1
fi
trap - EXIT HUP INT TERM

if [ "$name" != "vpn" ] && { [ -f "$dist/vpn" ] || [ -L "$dist/vpn" ]; }; then
  if ! rm -f "$dist/vpn"; then
    echo "cannot remove stale alias: $dist/vpn" >&2
    exit 1
  fi
fi

size="$(du -h "$target" 2>/dev/null | awk '{ print $1 }' || true)"
version="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
echo "packaged single executable: $target"
echo "version: ${version:-unknown}, author: Yumih"
echo "arch: $(uname -m) ($host), size: ${size:-unknown}"
echo "first run initializes empty bin/, config/ and data/ next to the exe"
echo "run: $target"
