if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
  case "${TERM:-}" in
    dumb)
      _prompt_red=''
      _prompt_yellow=''
      _prompt_cyan=''
      _prompt_gray=''
      _prompt_reset=''
      ;;
    *)
      _prompt_red=$'\033[31m'
      _prompt_yellow=$'\033[33m'
      _prompt_cyan=$'\033[36m'
      _prompt_gray=$'\033[90m'
      _prompt_reset=$'\033[0m'
      ;;
  esac
else
  _prompt_red=''
  _prompt_yellow=''
  _prompt_cyan=''
  _prompt_gray=''
  _prompt_reset=''
fi

format_process_list() {
  local pids="$1" pid name item list=""
  for pid in $pids; do
    [ -n "$pid" ] || continue
    name="$(process_name_for_pid "$pid" 2>/dev/null || true)"
    if [ -n "$name" ]; then
      item="${pid}（${name}）"
    else
      item="${pid}"
    fi
    if [ -n "$list" ]; then
      list="${list}、${item}"
    else
      list="$item"
    fi
  done
  printf '%s' "$list"
}

print_process_prompt() {
  local title="$1" processes="$2" reason="$3" footer="$4"
  shift 4
  printf '\n%s%s%s\n\n' "$_prompt_red" "$title" "$_prompt_reset" >&2
  printf '%s  PID：%s%s\n' "$_prompt_yellow" "$processes" "$_prompt_reset" >&2
  printf '%s  原因：%s%s\n\n' "$_prompt_yellow" "$reason" "$_prompt_reset" >&2
  printf '%s  处理方式（任选其一）：%s\n' "$_prompt_cyan" "$_prompt_reset" >&2
  local line
  for line in "$@"; do
    printf '%s%s%s\n' "$_prompt_cyan" "$line" "$_prompt_reset" >&2
  done
  printf '\n%s  %s%s\n\n' "$_prompt_gray" "$footer" "$_prompt_reset" >&2
}

show_uninspectable_prompt() {
  local pids="$1"
  print_process_prompt \
    "[${log_scope}] 失败：检测到无法检查的 vpn-cc 进程" \
    "$(format_process_list "$pids")" \
    "该进程可能以 root 或其他用户身份运行，当前用户无法读取其路径，也无法安全停止它。" \
    "完成后重新运行${log_scope}命令。" \
    "  1. 使用 sudo 或切换到运行该进程的用户，执行：" \
    "       vpn-cc web stop" \
    "       vpn-cc stop" \
    "  2. 执行 sudo kill <PID>（必要时 sudo kill -9 <PID>），或退出 VPN-CC"
}

show_unstoppable_prompt() {
  local pids="$1" reason="$2"
  print_process_prompt \
    "[${log_scope}] 失败：无法停止运行中的 vpn-cc 进程" \
    "$(format_process_list "$pids")" \
    "$reason" \
    "完成后重新运行${log_scope}命令。" \
    "  1. 使用 sudo 或切换到运行该进程的用户，执行：" \
    "       vpn-cc web stop" \
    "       vpn-cc stop" \
    "  2. 执行 sudo kill <PID>（必要时 sudo kill -9 <PID>），或退出 VPN-CC"
}

show_check_only_running_prompt() {
  local pids="$1"
  print_process_prompt \
    "[${log_scope}] 失败：检测到正在运行的 vpn-cc 进程" \
    "$(format_process_list "$pids")" \
    "当前为仅检查模式，不会自动停止运行中的进程。" \
    "完成后重新运行${log_scope}命令。" \
    "  1. 使用 sudo 或切换到运行该进程的用户，执行：" \
    "       vpn-cc web stop" \
    "       vpn-cc stop" \
    "  2. 执行 sudo kill <PID>（必要时 sudo kill -9 <PID>），或退出 VPN-CC"
}
