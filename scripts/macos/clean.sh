#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$root"

log_scope="清理"
source "$root/scripts/common/log.sh"

usage() {
  echo "用法：bash scripts/macos/clean.sh [--deps] [--no-stop]"
  echo "  --deps     同时移除 web/node_modules"
  echo "  --no-stop  不自动停止运行中的实例；发现实例时仍中止清理"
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
      log_error "未知参数：'$arg'"
      usage >&2
      exit 1
      ;;
  esac
done

if [ "$(uname -s)" != "Darwin" ]; then
  log_error "仅支持在 macOS 上运行（当前：$(uname -s)）"
  exit 1
fi

if [ "$no_stop" -eq 0 ]; then
  VPN_CC_LOG_SCOPE="清理" bash "$root/scripts/macos/package.sh" --stop-only
else
  VPN_CC_LOG_SCOPE="清理" bash "$root/scripts/macos/package.sh" --check-only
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
    log_error "无法移除：$target"
    exit 1
  fi
  log_info "移除：$target"
  removed=$((removed + 1))
done

if [ "$removed" -eq 0 ]; then
  log_info "无需清理"
else
  log_info "完成：共移除 $removed 项"
fi
