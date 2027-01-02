import { useEffect, useState } from 'react'
import {
  Activity,
  ArrowDownToLine,
  ArrowUpFromLine,
  Cable,
  Cpu,
  Database,
  Eraser,
  Hash,
  Link2,
  Network,
  Timer,
  Waypoints,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import {
  Card,
  CardAction,
  CardContent,
  CardHeader,
  CardTitle,
} from '@/components/ui/card'
import {
  Item,
  ItemActions,
  ItemContent,
  ItemMedia,
  ItemTitle,
} from '@/components/ui/item'
import { TrafficChart } from '@/components/traffic-chart'
import { api } from '@/lib/api'
import { errorMessage, formatBytes, formatDelay } from '@/lib/format'
import { toast } from '@/lib/toast'
import { cn } from '@/lib/utils'
import type { ViewProps } from './types'

interface OverviewViewProps extends ViewProps {
  coreBusy: string | null
  onStartCore: () => void
  onStopCore: () => void
}

type InfoItemProps = {
  icon: typeof Cpu
  label: string
  value: string
  mono?: boolean
}

function InfoItem({ icon: Icon, label, value, mono }: InfoItemProps) {
  return (
    <Item
      variant="outline"
      className="flex-nowrap items-center py-4"
    >
      <ItemMedia
        variant="icon"
        className="size-8 self-center rounded-lg bg-muted/60 text-muted-foreground"
      >
        <Icon className="size-4" />
      </ItemMedia>
      <ItemContent className="min-w-0 flex-row items-center justify-between gap-3 self-center">
        <span className="shrink-0 text-sm text-muted-foreground">{label}</span>
        <ItemTitle
          className={cn(
            'min-w-0 flex-1 justify-end truncate text-right text-sm',
            mono && 'font-mono',
          )}
        >
          {value}
        </ItemTitle>
      </ItemContent>
    </Item>
  )
}

function formatLogTimestamp(timestamp: string) {
  const value = timestamp.trim()
  if (value.length >= 19 && value[10] === 'T') {
    return `${value.slice(0, 10)} ${value.slice(11, 19)}`
  }
  return value
}

function formatLogLevel(level: string) {
  const value = level.toLowerCase()
  if (['error', 'err', 'fatal', 'panic'].includes(value)) return 'ERROR'
  if (value === 'warn' || value === 'warning') return 'WARN'
  if (value === 'debug' || value === 'trace') return 'DEBUG'
  return 'INFO'
}

function logLevelClass(level: string) {
  switch (formatLogLevel(level)) {
    case 'ERROR':
      return 'text-destructive'
    case 'WARN':
      return 'text-amber-600 dark:text-amber-400'
    case 'DEBUG':
      return 'text-muted-foreground'
    default:
      return 'text-sky-600 dark:text-sky-400'
  }
}

function formatLogChain(chain?: string | null) {
  if (!chain) return '[--]'
  return `[${chain.toUpperCase()}]`
}

function logChainClass(chain?: string | null) {
  if (chain === 'DIRECT') return 'text-emerald-600 dark:text-emerald-400'
  if (chain === 'PROXY') return 'text-violet-600 dark:text-violet-400'
  return 'text-muted-foreground'
}

export function OverviewView({
  data,
  refresh,
  coreBusy,
  onStartCore,
  onStopCore,
}: OverviewViewProps) {
  const { status, connections, logs, traffic } = data
  const [clearingLogs, setClearingLogs] = useState(false)
  const core = status.core
  const selectedNodeData = data.nodes.find((node) => node.selected)
  const selectedNode =
    selectedNodeData?.name ??
    status.subscription.selected ??
    '未选择'
  const forwardDelay =
    selectedNodeData?.delay == null
      ? '未测速'
      : formatDelay(selectedNodeData.delay, selectedNodeData.alive)
  const availableNodes = data.nodes.filter((node) => node.alive === true).length
  const totalNodes = status.subscription.nodes || data.nodes.length
  const coreActionDisabled =
    coreBusy !== null ||
    core.busy ||
    (core.running ? core.state !== 'running' : core.state !== 'stopped')

  const clearLogs = async () => {
    if (clearingLogs) return
    setClearingLogs(true)
    try {
      const result = await api.clearLogs()
      toast.success(result.message ?? '运行日志已清理')
      await refresh({ silent: true })
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setClearingLogs(false)
    }
  }

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.repeat || event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (target?.closest('input, textarea, select, [contenteditable="true"]')) return
      if (event.key.toLowerCase() === 'r') {
        event.preventDefault()
        if (coreBusy === null) void refresh()
      }
      if (event.key.toLowerCase() === 's') {
        event.preventDefault()
        if (!coreActionDisabled) {
          if (core.running) onStopCore()
          else onStartCore()
        }
      }
      if (event.key.toLowerCase() === 'c') {
        event.preventDefault()
        if (!clearingLogs) void clearLogs()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [
    clearingLogs,
    coreActionDisabled,
    core.running,
    coreBusy,
    refresh,
    onStartCore,
    onStopCore,
  ])

  return (
    <div className="flex h-full min-h-0 flex-col gap-4 text-sm">
      <div className="grid shrink-0 gap-3 sm:grid-cols-2 xl:grid-cols-4">
        <Item variant="muted" className="flex-nowrap justify-between py-4">
          <ItemContent className="flex-row items-center gap-2 self-center">
            <ItemMedia
              variant="icon"
              className="size-8 self-center rounded-lg bg-muted/60 text-muted-foreground"
            >
              <ArrowDownToLine className="size-4" />
            </ItemMedia>
            <ItemTitle className="text-sm font-normal text-muted-foreground">下载总量</ItemTitle>
          </ItemContent>
          <ItemActions>
            <span className="font-mono text-base font-semibold tabular-nums text-sky-600 dark:text-sky-400">
              {formatBytes(connections.downloadTotal)}
            </span>
          </ItemActions>
        </Item>
        <Item variant="muted" className="flex-nowrap justify-between py-4">
          <ItemContent className="flex-row items-center gap-2 self-center">
            <ItemMedia
              variant="icon"
              className="size-8 self-center rounded-lg bg-muted/60 text-muted-foreground"
            >
              <ArrowUpFromLine className="size-4" />
            </ItemMedia>
            <ItemTitle className="text-sm font-normal text-muted-foreground">上传总量</ItemTitle>
          </ItemContent>
          <ItemActions>
            <span className="font-mono text-base font-semibold tabular-nums text-violet-600 dark:text-violet-400">
              {formatBytes(connections.uploadTotal)}
            </span>
          </ItemActions>
        </Item>
        <Item variant="muted" className="flex-nowrap justify-between py-4">
          <ItemContent className="flex-row items-center gap-2 self-center">
            <ItemMedia
              variant="icon"
              className="size-8 self-center rounded-lg bg-muted/60 text-muted-foreground"
            >
              <Cable className="size-4" />
            </ItemMedia>
            <ItemTitle className="text-sm font-normal text-muted-foreground">活动连接</ItemTitle>
          </ItemContent>
          <ItemActions>
            <span className="font-mono text-base font-semibold tabular-nums text-amber-600 dark:text-amber-400">
              {connections.connections.length}
            </span>
          </ItemActions>
        </Item>
        <Item variant="muted" className="flex-nowrap justify-between py-4">
          <ItemContent className="flex-row items-center gap-2 self-center">
            <ItemMedia
              variant="icon"
              className="size-8 self-center rounded-lg bg-muted/60 text-muted-foreground"
            >
              <Waypoints className="size-4" />
            </ItemMedia>
            <ItemTitle className="text-sm font-normal text-muted-foreground">可用节点</ItemTitle>
          </ItemContent>
          <ItemActions>
            <span className="font-mono text-base font-semibold tabular-nums">
              <span className="text-emerald-600 dark:text-emerald-400">{availableNodes}</span>
              <span> / {totalNodes}</span>
            </span>
          </ItemActions>
        </Item>
      </div>

      <TrafficChart traffic={traffic} />

      <div className="grid shrink-0 gap-3 md:grid-cols-3">
        <InfoItem icon={Cpu} label="核心类型" value={status.kind} mono />
        <InfoItem icon={Database} label="核心版本" value={core.version || '—'} mono />
        <InfoItem icon={Hash} label="进程号" value={core.pid?.toString() ?? '—'} mono />
        <InfoItem
          icon={Link2}
          label="订阅来源"
          value={status.subscription.origin ?? '尚未配置'}
          mono
        />
        <InfoItem icon={Network} label="当前节点" value={selectedNode} />
        <InfoItem icon={Timer} label="转发延迟" value={forwardDelay} />
      </div>

      <Card className="min-h-0 flex-1 flex-col gap-0 [--card-spacing:--spacing(4)]">
        <CardHeader className="shrink-0 pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <Activity className="h-4 w-4 text-muted-foreground" /> 运行日志
          </CardTitle>
          <CardAction>
            <Button
              variant="ghost"
              size="icon-sm"
              disabled={clearingLogs}
              aria-label="清理运行日志"
              title="清理运行日志 (c)"
              onClick={() => void clearLogs()}
            >
              <Eraser />
            </Button>
          </CardAction>
        </CardHeader>
        <CardContent className="min-h-0 flex-1 overflow-hidden">
          <div className="h-full overflow-x-hidden overflow-y-auto rounded-xl border border-border/60 bg-muted/30 p-4 font-mono text-sm leading-6">
            {logs.length === 0 ? (
              <div className="text-muted-foreground">暂无运行日志</div>
            ) : (
              <div className="space-y-1">
                {logs.map((entry, index) => (
                  <div
                    key={`${entry.timestamp}-${index}`}
                    className="flex flex-wrap items-start gap-x-2 gap-y-0.5"
                  >
                    <span className="w-[19ch] shrink-0 text-muted-foreground">
                      {formatLogTimestamp(entry.timestamp)}
                    </span>
                    <span
                      className={cn(
                        'w-[7ch] shrink-0 font-semibold',
                        logLevelClass(entry.level),
                      )}
                    >
                      [{formatLogLevel(entry.level)}]
                    </span>
                    <span
                      className={cn(
                        'w-[8ch] shrink-0 font-semibold',
                        logChainClass(entry.chain),
                      )}
                    >
                      {formatLogChain(entry.chain)}
                    </span>
                    <span className="min-w-[24ch] flex-1 whitespace-pre-wrap break-all text-foreground">
                      {entry.message}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
