import { useEffect, useRef, useState } from 'react'
import { Activity, ArrowDownToLine, ArrowUpFromLine, Cable, Network, Table2 } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Card, CardAction, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Tabs, TabsContent, TabsList, TabsTrigger } from '@/components/ui/tabs'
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
import { ConnectionsTopology } from '@/components/connections-topology'
import { api } from '@/lib/api'
import { TableEmptyState } from '@/components/table-empty-state'
import {
  ConnectionsEmptyIllustration,
  ConnectionsHistoryEmptyIllustration,
  CoreStoppedIllustration,
} from '@/components/table-empty-illustrations'
import { useConnectionRates } from '@/lib/connections-topology'
import { formatBytes, formatClock } from '@/lib/format'
import { cn } from '@/lib/utils'
import type { ViewProps } from './types'

type ConnectionsViewProps = ViewProps & {
  coreBusy: string | null
  onStartCore: () => void
  onStopCore: () => void
}

const COMPACT_TAB_TRIGGER_CLASS =
  "h-[18px] gap-1 rounded-md px-2 py-0 text-xs leading-none [&_svg:not([class*='size-'])]:size-3"

const VIEW_STORAGE_KEY = 'vpn-cc-connections-view'

type ConnectionsViewMode = 'table' | 'topology'

function readConnectionsView(): ConnectionsViewMode {
  try {
    return localStorage.getItem(VIEW_STORAGE_KEY) === 'topology' ? 'topology' : 'table'
  } catch {
    return 'table'
  }
}

function writeConnectionsView(view: ConnectionsViewMode) {
  try {
    localStorage.setItem(VIEW_STORAGE_KEY, view)
  } catch {
    // 存储不可用时仅保留当前会话状态
  }
}

function persistConnectionsView(view: ConnectionsViewMode) {
  writeConnectionsView(view)
  void api.setConnectionsView(view).catch(() => {})
}

function proxyNodeLabel(chain: string) {
  const key = chain.trim().toUpperCase()
  if (key === 'DIRECT' || key === 'PASS' || key === 'COMPATIBLE') return '直连'
  if (key === 'REJECT' || key === 'REJECT-DROP' || key === 'REJECT-TINYGIF') {
    return '拒绝'
  }
  return chain
}

function proxyChainLabel(chains: string[]) {
  return chains.map(proxyNodeLabel).join(' → ')
}

function RuleCell({
  rule,
  globalMode,
}: {
  rule?: string | null
  globalMode: boolean
}) {
  if (globalMode) {
    return (
      <Tooltip>
        <TooltipTrigger
          render={
            <span className="block truncate text-muted-foreground">
              全局代理
            </span>
          }
        />
        <TooltipContent side="bottom" align="center">
          当前为全局代理模式，不进行规则匹配，流量固定走当前出口。
        </TooltipContent>
      </Tooltip>
    )
  }
  const text = rule?.trim()
  if (!text) {
    return (
      <Tooltip>
        <TooltipTrigger
          render={
            <span className="block truncate text-muted-foreground">--</span>
          }
        />
        <TooltipContent side="bottom" align="center">
          当前核心不提供规则命中信息
        </TooltipContent>
      </Tooltip>
    )
  }
  return (
    <Tooltip>
      <TooltipTrigger
        render={<span className="block truncate font-mono">{text}</span>}
      />
      <TooltipContent side="bottom" align="center" className="max-w-md break-all">
        {text}
      </TooltipContent>
    </Tooltip>
  )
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
  const [view, setView] = useState<ConnectionsViewMode>(() => readConnectionsView())
  const viewTouchedRef = useRef(false)
  const activeRowRef = useRef<HTMLTableRowElement>(null)
  const rateState = useConnectionRates(connections)
  const history =
    connections.connectionHistory === true ||
    (status.core.running && status.kind === 'xray' && !connections.bytesKnown)
  const connectionLabel = history ? '访问日志记录' : '活动连接'
  const globalMode = status.core.proxyMode === 'global'
  const coreActionDisabled =
    coreBusy !== null ||
    status.core.busy ||
    (status.core.running
      ? status.core.state !== 'running'
      : status.core.state !== 'stopped')

  useEffect(() => {
    let cancelled = false
    void api
      .getUiState()
      .then((state) => {
        if (cancelled || viewTouchedRef.current) return
        const saved = state.connectionsView
        if (saved !== 'table' && saved !== 'topology') return
        writeConnectionsView(saved)
        setView(saved)
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [])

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
      if (view !== 'table') return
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
    view,
  ])
  return (
    <div className="flex h-full min-h-0 flex-col gap-4">
      <div className="grid shrink-0 gap-3 sm:grid-cols-3">
        <Item variant="muted" className="flex-nowrap justify-between py-4">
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
            <span className="font-mono text-base font-semibold tabular-nums text-amber-600 dark:text-amber-400">
              {rows.length}
            </span>
          </ItemActions>
        </Item>
        <Item variant="muted" className="flex-nowrap justify-between py-4">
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
        <Item variant="muted" className="flex-nowrap justify-between py-4">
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

      <Tabs
        value={view}
        onValueChange={(value) => {
          const next: ConnectionsViewMode = value === 'topology' ? 'topology' : 'table'
          viewTouchedRef.current = true
          setView(next)
          persistConnectionsView(next)
        }}
        className="flex min-h-0 flex-1 flex-col"
      >
        <Card className="min-h-0 flex-1 flex-col gap-0 [--card-spacing:--spacing(4)]">
          <CardHeader className="shrink-0 items-center pb-2">
            <CardTitle className="flex items-center gap-2 text-base">
              <Activity className="h-4 w-4 text-muted-foreground" />
              {history ? '访问日志历史' : '连接监控'}
            </CardTitle>
            <CardAction className="self-center">
              <TabsList
                aria-label="连接展示方式"
                className="h-6! rounded-lg border border-border/60 p-0.5"
              >
                <TabsTrigger value="table" title="数据表格" className={COMPACT_TAB_TRIGGER_CLASS}>
                  <Table2 className="size-3" />
                  表格
                </TabsTrigger>
                <TabsTrigger
                  value="topology"
                  title="网络拓扑"
                  className={COMPACT_TAB_TRIGGER_CLASS}
                >
                  <Network className="size-3" />
                  拓扑
                </TabsTrigger>
              </TabsList>
            </CardAction>
          </CardHeader>
          <CardContent className="flex min-h-0 flex-1 flex-col">
            <TabsContent value="table" className="flex min-h-0 flex-1 flex-col">
              <div className="min-h-0 flex-1 overflow-auto rounded-xl border border-border/60 bg-background/25 [&_[data-slot=table-container]]:overflow-visible">
                <TooltipProvider>
                  <Table className="min-w-[1200px] table-fixed">
                <colgroup>
                  <col style={{ width: 256 }} />
                  <col style={{ width: 176 }} />
                  <col style={{ width: 72 }} />
                  <col style={{ width: 216 }} />
                  <col style={{ width: 192 }} />
                  <col style={{ width: 96 }} />
                  <col style={{ width: 96 }} />
                  <col style={{ width: 96 }} />
                </colgroup>
                <TableHeader className="sticky top-0 z-10 bg-muted">
                  <TableRow>
                    <TableHead className="text-left">目标</TableHead>
                    <TableHead className="text-center">进程</TableHead>
                    <TableHead className="text-center">网络</TableHead>
                    <TableHead className="text-center">命中规则</TableHead>
                    <TableHead className="text-center">代理节点</TableHead>
                    <TableHead className="text-center">下载</TableHead>
                    <TableHead className="text-center">上传</TableHead>
                    <TableHead className="text-center">开始时间</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody className={rows.length > 0 ? '[&_tr:last-child]:border-b!' : undefined}>
                  {rows.length === 0 ? (
                    <TableRow>
                      <TableCell colSpan={8} className="h-[320px] p-0">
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
                        <TableCell className="min-w-0 text-center">
                          <RuleCell rule={row.rule} globalMode={globalMode} />
                        </TableCell>
                        <TableCell className="text-center">
                          <div className="flex flex-wrap items-center justify-center gap-1">
                            {row.chains.length === 0 ? (
                              <span className="text-muted-foreground">—</span>
                            ) : (
                              row.chains.map((chain, chainIndex) => {
                                const rawChains = (row.rawChains ?? []).filter(Boolean)
                                const fullPath =
                                  rawChains.length > 0
                                    ? proxyChainLabel(rawChains)
                                    : proxyChainLabel(row.chains)
                                const badgeClass =
                                  chain === 'DIRECT'
                                    ? 'max-w-full truncate bg-muted text-muted-foreground'
                                    : chain === 'REJECT'
                                      ? 'max-w-full truncate border-destructive/20 bg-destructive/10 text-destructive'
                                      : 'max-w-full truncate'
                                return (
                                  <span
                                    key={`${row.id}-${chainIndex}`}
                                    className="flex min-w-0 max-w-full items-center gap-1"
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
                                            {proxyNodeLabel(chain)}
                                          </Badge>
                                        }
                                      />
                                      <TooltipContent side="bottom" align="center">
                                        代理链路：{fullPath}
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
            </TabsContent>
            <TabsContent value="topology" className="flex min-h-0 flex-1 flex-col">
              <ConnectionsTopology data={data} rateState={rateState} />
            </TabsContent>
          </CardContent>
        </Card>
      </Tabs>
    </div>
  )
}
