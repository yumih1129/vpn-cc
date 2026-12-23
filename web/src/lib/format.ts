export function formatBytes(value: number, perSecond = false) {
  const safe = Number.isFinite(value) && value > 0 ? value : 0
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let size = safe
  let index = 0
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024
    index += 1
  }
  const digits = index === 0 ? 0 : size >= 100 ? 0 : size >= 10 ? 1 : 2
  return `${size.toFixed(digits)} ${units[index]}${perSecond ? '/s' : ''}`
}

export function formatRate(value: number) {
  return formatBytes(value, true)
}

export function formatDelay(delay?: number | null, alive?: boolean | null) {
  if (alive === false) return '超时'
  if (delay === null || delay === undefined) return '—'
  return `${delay} ms`
}

export function delayClass(delay?: number | null, alive?: boolean | null) {
  if (alive === false) return 'text-destructive'
  if (delay === null || delay === undefined) return 'text-muted-foreground'
  if (delay < 120) return 'text-emerald-500 dark:text-emerald-400'
  if (delay < 300) return 'text-amber-500 dark:text-amber-400'
  return 'text-rose-500 dark:text-rose-400'
}

export function formatTime(value?: string | null) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleString('zh-CN', { hour12: false })
}

export function formatClock(value?: string | null) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return value
  return date.toLocaleTimeString('zh-CN', { hour12: false })
}

export function errorMessage(error: unknown) {
  if (error instanceof Error) return error.message
  if (typeof error === 'string') return error
  return '操作失败'
}
