#!/usr/bin/env bash
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd "$root"

log_scope="${VPN_CC_LOG_SCOPE:-打包}"
source "$root/scripts/common/log.sh"
source "$root/scripts/common/process-prompt.sh"

usage() {
  echo "用法：bash scripts/macos/package.sh [--stop-only|--check-only] [输出名]"
  echo "  输出名默认为 vpn-cc，写入 dist/<输出名>"
  echo "  --stop-only   停止运行中的实例并退出"
  echo "  --check-only  仅检查运行中的实例，不自动停止"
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
if [ "$check_only" -ne 0 ] && [ -z "${VPN_CC_LOG_SCOPE:-}" ]; then
  log_scope="清理"
fi
if { [ "$stop_only" -ne 0 ] || [ "$check_only" -ne 0 ]; } && [ "$#" -gt 0 ]; then
  log_error "未知参数：'$1'"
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
  log_error "输出名无效：'${name}'（仅允许字母、数字、.、_、+、-，且首字符须为字母或数字）"
  usage >&2
  exit 1
fi

if [ "$(uname -s)" != "Darwin" ]; then
  log_error "仅支持在 macOS 上运行（当前：$(uname -s)）"
  exit 1
fi

if [ "$stop_only" -eq 0 ] && [ "$check_only" -eq 0 ]; then
  if ! command -v cargo >/dev/null 2>&1 || ! command -v rustc >/dev/null 2>&1; then
    log_error "未找到 cargo 或 rustc，请先安装 Rust 工具链（见 README：安装）"
    exit 1
  fi

  host="$(rustc -vV | awk '/^host:/ { print $2 }')"
  if [ -z "$host" ]; then
    log_error "无法解析 rustc 主机目标"
    exit 1
  fi

  if command -v rustup >/dev/null 2>&1; then
    if ! rustup target list --installed | grep -qx "$host"; then
      log_error "未安装 Rust 目标：$host（请执行 rustup target add $host）"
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

process_name_for_pid() {
  local comm
  comm="$(ps -o comm= -p "$1" 2>/dev/null | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' || true)"
  printf '%s' "${comm##*/}"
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

running_record_pids() {
  local records="$1" pid exe start result=""
  while IFS=$'\t' read -r pid exe start; do
    [ -n "$pid" ] || continue
    if pid_matches_identity "$pid" "$exe" "$start"; then
      if [ -n "$result" ]; then
        result="${result}"$'\n'"${pid}"
      else
        result="$pid"
      fi
    fi
  done <<EOF
$records
EOF
  printf '%s' "$result"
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
  local pids pid child raw_pids target_records exe start i suspected remaining_pids current_pids
  suspected="$(collect_suspected_vpn_pids)"
  if [ -n "$suspected" ]; then
    show_uninspectable_prompt "$suspected"
    return 1
  fi
  pids="$(collect_vpn_pids)"
  if [ -z "$pids" ]; then
    log_info "未检测到运行中的实例"
    return 0
  fi
  for pid in $pids; do
    if ! kill -0 "$pid" 2>/dev/null && pid_is_running "$pid"; then
      show_unstoppable_prompt "$pid" "该进程可能以 root 或其他用户身份运行，当前用户无法停止它。"
      return 1
    fi
  done
  log_info "检测到运行中的实例：PID $(format_pid_list "$pids")"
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
      log_info "已停止运行中的实例"
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  target_records="$(refresh_target_records "$target_records")"
  while IFS=$'\t' read -r pid exe start; do
    [ -n "$pid" ] || continue
    if pid_matches_identity "$pid" "$exe" "$start"; then
      log_info "强制结束实例：PID $pid"
      kill -KILL "$pid" 2>/dev/null || true
    fi
  done <<EOF
$target_records
EOF
  i=0
  while [ "$i" -lt 5 ]; do
    if ! tracked_pids_running "$target_records" && [ -z "$(collect_vpn_pids)" ]; then
      log_info "已停止运行中的实例"
      return 0
    fi
    sleep 1
    i=$((i + 1))
  done
  remaining_pids="$(running_record_pids "$target_records")"
  current_pids="$(collect_vpn_pids || true)"
  if [ -n "$current_pids" ]; then
    remaining_pids="$(printf '%s\n%s\n' "$remaining_pids" "$current_pids" | sed '/^$/d' | sort -u)"
  fi
  [ -n "$remaining_pids" ] || remaining_pids="$pids"
  show_unstoppable_prompt "$remaining_pids" "已尝试正常停止和强制结束相关进程，但进程仍在运行，可能以 root 或其他用户身份运行或受系统保护。"
  return 1
}

check_running_vpn() {
  local suspected pids
  suspected="$(collect_suspected_vpn_pids)"
  if [ -n "$suspected" ]; then
    show_uninspectable_prompt "$suspected"
    return 1
  fi
  pids="$(collect_vpn_pids)"
  if [ -n "$pids" ]; then
    show_check_only_running_prompt "$pids"
    return 1
  fi
  log_info "未检测到运行中的实例"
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

log_info "开始构建 Web UI"
if ! VPN_CC_LOG_SCOPE="$log_scope" bash "$root/scripts/common/build-web.sh"; then
  exit 1
fi
log_info "开始编译 Release"
if ! cargo build --release --message-format short; then
  log_error "Release 编译失败"
  exit 1
fi

dist="$root/dist"
if ! mkdir -p "$dist"; then
  log_error "无法创建输出目录：$dist"
  exit 1
fi

exe="$root/build/release/vpn-cc"
if [ ! -f "$exe" ]; then
  log_error "未找到构建产物：$exe"
  exit 1
fi
target="$dist/$name"
if [ -e "$target" ] && [ ! -f "$target" ]; then
  log_error "输出目标不是普通文件：$target"
  exit 1
fi

if ! temporary="$(mktemp "$dist/.${name}.tmp.XXXXXX")"; then
  log_error "无法在输出目录创建临时产物：$dist"
  exit 1
fi
cleanup() {
  rm -f "$temporary"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if ! cp "$exe" "$temporary"; then
  log_error "无法复制构建产物：$temporary"
  exit 1
fi
if ! chmod 755 "$temporary"; then
  log_error "无法设置可执行权限：$temporary"
  exit 1
fi
if command -v codesign >/dev/null 2>&1; then
  if ! codesign --force --sign - "$temporary" >/dev/null 2>&1; then
    log_error "临时签名失败：$temporary"
    exit 1
  fi
fi
if ! xattr -d com.apple.quarantine "$temporary" >/dev/null 2>&1; then
  if xattr "$temporary" 2>/dev/null | grep -q 'com.apple.quarantine'; then
    log_error "无法移除隔离属性：$temporary"
    exit 1
  fi
fi
if ! mv -f "$temporary" "$target"; then
  log_error "无法替换产物：$target"
  exit 1
fi
trap - EXIT HUP INT TERM

if [ "$name" != "vpn" ] && { [ -f "$dist/vpn" ] || [ -L "$dist/vpn" ]; }; then
  if ! rm -f "$dist/vpn"; then
    log_error "无法移除旧版别名：$dist/vpn"
    exit 1
  fi
fi

version="$(awk -F'"' '/^version = /{print $2; exit}' Cargo.toml)"
if [ -z "$version" ]; then
  log_error "无法读取 Cargo.toml 中的版本号"
  exit 1
fi
if [ "${VPN_CC_SKIP_PACKAGE_SUMMARY:-0}" != "1" ]; then
  log_info "产物：$target"
  log_info "版本：$version"
  log_info "作者：Yumih"
  log_info "平台：macOS $(uname -m)"
  log_info "运行：$target"
  log_info "说明：首次运行时将在同级目录初始化 bin/、config/、data/"
fi
