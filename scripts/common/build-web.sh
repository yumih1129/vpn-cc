#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$root"

if ! command -v node >/dev/null 2>&1; then
  echo "node not found; install Node.js 20+ before building the Web UI" >&2
  exit 1
fi

if command -v pnpm >/dev/null 2>&1; then
  COREPACK_ENABLE_STRICT=0 pnpm --dir web install --frozen-lockfile
  COREPACK_ENABLE_STRICT=0 pnpm --dir web build
elif command -v npm >/dev/null 2>&1; then
  npm --prefix web install
  npm --prefix web run build
else
  echo "pnpm or npm not found; install pnpm (recommended) before building the Web UI" >&2
  exit 1
fi

if [ ! -f web/dist/index.html ]; then
  echo "web/dist/index.html not found after Web UI build" >&2
  exit 1
fi

echo "Web UI built: web/dist"
