import { useEffect, useMemo, useRef, useState } from 'react'
import { Activity, ArrowDownToLine, ArrowUpFromLine, Cable } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import {
  Item,
  ItemActions,
  ItemContent,
  ItemMedia,
  ItemTitle,
} from '@/components/ui/item'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { TableEmptyState } from '@/components/table-empty-state'
import {
  ConnectionsEmptyIllustration,
  ConnectionsHistoryEmptyIllustration,
  CoreStoppedIllustration,
} from '@/components/table-empty-illustrations'
import { formatBytes, formatClock } from '@/lib/format'
import { cn } from '@/lib/utils'
import type { ViewProps } from './types'

type ConnectionsViewProps = ViewProps & {
  coreBusy: string | null
  onStartCore: () => void
  onStopCore: () => void
}

export function ConnectionsView({
  data,
  refresh,
  coreBusy,
  onStartCore,
  onStopCore,
}: ConnectionsViewProps) {
  const { connections, status } = data
  const rows = connections.connections
  const [activeIndex, setActiveIndex] = useState<number | null>(null)
  const activeRowRef = useRef<HTMLTableRowElement>(null)
  const history =
    connections.connectionHistory === true ||
    (status.core.running && status.kind === 'xray' && !connections.bytesKnown)
  const connectionLabel = history ? '访问日志记录' : '活动连接'
  const coreActionDisabled =
    coreBusy !== null ||
    status.core.busy ||
    (status.core.running
      ? status.core.state !== 'running'
      : status.core.state !== 'stopped')

  useEffect(() => {
    if (rows.length === 0) {
      setActiveIndex(null)
      return
    }
    setActiveIndex((current) =>
      current === null ? null : Math.min(current, rows.length - 1),
    )
  }, [rows.length])

  useEffect(() => {
    if (activeIndex !== null) {
      activeRowRef.current?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
    }
  }, [activeIndex])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.repeat || event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      if (
        target?.closest(
          'input, textarea, select, [contenteditable="true"], [role="listbox"], [role="option"]',
        )
      ) {
        return
      }
      const key = event.key.toLowerCase()
      if (key === 'r') {
        event.preventDefault()
        void refresh()
        return
      }
      if (key === 's') {
        event.preventDefault()
        if (!coreActionDisabled) {
          if (status.core.running) onStopCore()
          else onStartCore()
        }
        return
      }
      if (target?.closest('button, a, [role="button"]')) return
      if (rows.length === 0) return
      if (key === 'arrowdown' || key === 'j') {
        event.preventDefault()
        setActiveIndex((current) =>
          current === null ? 0 : Math.min(rows.length - 1, current + 1),
        )
        return
      }
      if (key === 'arrowup' || key === 'k') {
        event.preventDefault()
        setActiveIndex((current) =>
          current === null ? 0 : Math.max(0, current - 1),
        )
        return
      }
      if (key === 'home') {
        event.preventDefault()
        setActiveIndex(0)
        return
      }
      if (key === 'end') {
        event.preventDefault()
        setActiveIndex(rows.length - 1)
        return
      }
      if (key === 'pagedown') {
        event.preventDefault()
        setActiveIndex((current) => Math.min(rows.length - 1, (current ?? -1) + 10))
        return
      }
      if (key === 'pageup') {
        event.preventDefault()
        setActiveIndex((current) => Math.max(0, (current ?? rows.length) - 10))
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [
    coreActionDisabled,
    onStartCore,
    onStopCore,
    refresh,
    rows.length,
    status.core.running,
  ])
  return (
    <div className="flex h-full min-h-0 flex-col gap-4">
      <div className="grid shrink-0 gap-3 sm:grid-cols-3">
        <Item variant="muted" className="flex-nowrap justify-between">
          <ItemContent className="flex-row items-center gap-2">
            <ItemMedia
              variant="icon"
              className="size-8 rounded-lg bg-muted/60 text-muted-foreground"
            >
              <Cable className="size-4" />
            </ItemMedia>
            <ItemTitle className="text-sm font-normal text-muted-foreground">{connectionLabel}</ItemTitle>
          </ItemContent>
          <ItemActions>
            <span className="font-mono text-base font-semibold tabular-nums text-amber-500">
              {rows.length}
            </span>
          </ItemActions>
        </Item>
        <Item variant="muted" className="flex-nowrap justify-between">
          <ItemContent className="flex-row items-center gap-2">
            <ItemMedia
              variant="icon"
              className="size-8 rounded-lg bg-muted/60 text-muted-foreground"
            >
              <ArrowDownToLine className="size-4" />
            </ItemMedia>
            <ItemTitle className="text-sm font-normal text-muted-foreground">累计下载</ItemTitle>
          </ItemContent>
          <ItemActions>
            <span className="font-mono text-base font-semibold tabular-nums text-sky-600 dark:text-sky-400">
              {formatBytes(connections.downloadTotal)}
            </span>
          </ItemActions>
        </Item>
        <Item variant="muted" className="flex-nowrap justify-between">
          <ItemContent className="flex-row items-center gap-2">
            <ItemMedia
              variant="icon"
              className="size-8 rounded-lg bg-muted/60 text-muted-foreground"
            >
              <ArrowUpFromLine className="size-4" />
            </ItemMedia>
            <ItemTitle className="text-sm font-normal text-muted-foreground">累计上传</ItemTitle>
          </ItemContent>
          <ItemActions>
            <span className="font-mono text-base font-semibold tabular-nums text-violet-600 dark:text-violet-400">
              {formatBytes(connections.uploadTotal)}
            </span>
          </ItemActions>
        </Item>
      </div>

      <Card className="min-h-0 flex-1 flex-col gap-0 py-0 [--card-spacing:--spacing(4)]">
        <CardHeader className="shrink-0 px-4 pt-4 pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <Activity className="h-4 w-4" />
            {history ? '访问日志历史' : '连接监控'}
          </CardTitle>
        </CardHeader>
        <CardContent className="flex min-h-0 flex-1 flex-col px-4 pb-4">
          <div className="min-h-0 flex-1 overflow-auto rounded-xl border border-border/60 bg-background/25 [&_[data-slot=table-container]]:overflow-visible">
            <TooltipProvider>
              <Table className="min-w-[1080px] table-fixed">
                <colgroup>
                  <col style={{ width: 300 }} />
                  <col style={{ width: 200 }} />
                  <col style={{ width: 80 }} />
                  <col style={{ width: 240 }} />
                  <col style={{ width: 110 }} />
                  <col style={{ width: 100 }} />
                  <col style={{ width: 110 }} />
                </colgroup>
                <TableHeader className="sticky top-0 z-10 bg-muted">
                  <TableRow>
                    <TableHead className="text-left">目标</TableHead>
                    <TableHead className="text-center">进程</TableHead>
                    <TableHead className="text-center">网络</TableHead>
                    <TableHead className="text-center">代理链路</TableHead>
                    <TableHead className="text-center">下载</TableHead>
                    <TableHead className="text-center">上传</TableHead>
                    <TableHead className="text-center">开始时间</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody className={rows.length > 0 ? '[&_tr:last-child]:border-b' : undefined}>
                  {rows.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={7} className="h-[320px] p-0">
                        <TableEmptyState
                          illustration={
                            history ? (
                              <ConnectionsHistoryEmptyIllustration />
                            ) : status.core.running ? (
                              <ConnectionsEmptyIllustration />
                            ) : (
                              <CoreStoppedIllustration />
                            )
                          }
                          title={
                            history
                              ? '暂无访问日志'
                              : status.core.running
                                ? '暂无活动连接'
                                : '核心未运行'
                          }
                          description={
                            history
                              ? '有新的访问记录后将在此显示'
                              : status.core.running
                                ? '有新的连接后将在此显示'
                                : '启动核心后显示活动连接'
                          }
                        />
                      </TableCell>
                    </TableRow>
                  ) : (
                    rows.map((row, index) => (
                      <TableRow
                        key={row.id}
                        ref={index === activeIndex ? activeRowRef : undefined}
                        className={cn(index === activeIndex && 'bg-muted/60')}
                      >
                        <TableCell className="truncate text-left font-mono">
                          {row.host}:{row.port}
                        </TableCell>
                        <TableCell className="truncate text-center">
                          {row.process}
                        </TableCell>
                        <TableCell className="text-center">
                          <Badge variant="secondary">{row.network}</Badge>
                        </TableCell>
                        <TableCell className="text-center">
                          <div className="flex flex-wrap items-center justify-center gap-1">
                            {row.chains.length === 0 ? (
                              <span className="text-muted-foreground">—</span>
                            ) : (
                              row.chains.map((chain, chainIndex) => {
                                const rawChains = (row.rawChains ?? []).filter(Boolean)
                                const fullPath = rawChains.join(' → ')
                                const badgeClass =
                                  chain === 'DIRECT'
                                    ? 'max-w-[180px] truncate bg-muted text-muted-foreground'
                                    : chain === 'REJECT'
                                      ? 'max-w-[180px] truncate border-destructive/20 bg-destructive/10 text-destructive'
                                      : 'max-w-[180px] truncate'
                                return (
                                  <span
                                    key={`${row.id}-${chainIndex}`}
                                    className="flex min-w-0 items-center gap-1"
                                  >
                                    {chainIndex > 0 && (
                                      <span className="text-muted-foreground">→</span>
                                    )}
                                    <Tooltip>
                                      <TooltipTrigger
                                        render={
                                          <Badge
                                            variant={chain === 'DIRECT' ? 'secondary' : 'outline'}
                                            className={badgeClass}
                                          >
                                            {chain}
                                          </Badge>
                                        }
                                      />
                                      <TooltipContent
                                        side="bottom"
                                        align="center"
                                        className="flex-col items-start gap-0.5"
                                      >
                                        <span>节点：{chain}</span>
                                        {fullPath && fullPath !== chain && (
                                          <span className="text-background/80">
                                            完整路径：{fullPath}
                                          </span>
                                        )}
                                      </TooltipContent>
                                    </Tooltip>
                                  </span>
                                )
                              })
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-center font-mono">
                          {connections.bytesKnown ? formatBytes(row.download) : '—'}
                        </TableCell>
                        <TableCell className="text-center font-mono">
                          {connections.bytesKnown ? formatBytes(row.upload) : '—'}
                        </TableCell>
                        <TableCell className="whitespace-nowrap text-center text-muted-foreground">
                          {formatClock(row.start)}
                        </TableCell>
                      </TableRow>
                    ))
                  )}
                </TableBody>
              </Table>
            </TooltipProvider>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
