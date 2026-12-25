#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$root"

usage() {
  echo "usage: bash scripts/macos/clean.sh [--deps] [--no-stop]"
  echo "  --deps     also remove web/node_modules"
  echo "  --no-stop  skip stopping running vpn-cc processes; cleanup still aborts if any are detected"
}

deps=0
no_stop=0
for arg in "$@"; do
  case "$arg" in
    -h|--help)
      usage
      exit 0
      ;;
    --deps)
      deps=1
      ;;
    --no-stop)
      no_stop=1
      ;;
    *)
      echo "unknown option: '$arg'" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [ "$(uname -s)" != "Darwin" ]; then
  echo "clean.sh runs on macOS only (current: $(uname -s))" >&2
  exit 1
fi

if [ "$no_stop" -eq 0 ]; then
  bash "$root/scripts/macos/package.sh" --stop-only
else
  bash "$root/scripts/macos/package.sh" --check-only
fi

targets=(build dist web/dist)
if [ "$deps" -eq 1 ]; then
  targets+=(web/node_modules)
fi

removed=0
for target in "${targets[@]}"; do
  if [ ! -e "$target" ] && [ ! -L "$target" ]; then
    continue
  fi
  if ! rm -rf -- "$target"; then
    echo "cannot remove: $target" >&2
    exit 1
  fi
  echo "removed: $target"
  removed=$((removed + 1))
done

if [ "$removed" -eq 0 ]; then
  echo "nothing to clean."
else
  echo "clean completed ($removed removed)."
fi
