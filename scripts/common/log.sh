log_info() {
  printf '[%s] %s\n' "${log_scope}" "$*"
}

log_error() {
  printf '[%s] 错误：%s\n' "${log_scope}" "$*" >&2
}

format_pid_list() {
  local pids="$1" pid list=""
  for pid in $pids; do
    [ -n "$pid" ] || continue
    if [ -n "$list" ]; then
      list="${list}、${pid}"
    else
      list="$pid"
    fi
  done
  printf '%s' "$list"
}
