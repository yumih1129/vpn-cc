#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$root"

log_scope="${VPN_CC_LOG_SCOPE:-构建}"
source "$root/scripts/common/log.sh"

if ! command -v node >/dev/null 2>&1; then
  log_error "未找到 node，请先安装 Node.js 20+"
  exit 1
fi

if command -v pnpm >/dev/null 2>&1; then
  if ! COREPACK_ENABLE_STRICT=0 pnpm --dir web install --frozen-lockfile; then
    log_error "Web UI 依赖安装失败"
    exit 1
  fi
  if ! COREPACK_ENABLE_STRICT=0 pnpm --dir web build; then
    log_error "Web UI 构建失败"
    exit 1
  fi
elif command -v npm >/dev/null 2>&1; then
  if ! npm --prefix web install; then
    log_error "Web UI 依赖安装失败"
    exit 1
  fi
  if ! npm --prefix web run build; then
    log_error "Web UI 构建失败"
    exit 1
  fi
else
  log_error "未找到 pnpm 或 npm，请先安装 pnpm（推荐）"
  exit 1
fi

if [ ! -f web/dist/index.html ]; then
  log_error "未找到构建产物：web/dist/index.html"
  exit 1
fi

log_info "Web UI 构建完成：web/dist"
