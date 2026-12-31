import { useEffect, useMemo, useRef, useState } from 'react'
import {
  ArrowRightLeft,
  Check,
  Circle,
  CircleCheck,
  CircleHelp,
  CircleX,
  Globe2,
  Loader2,
  RotateCcw,
  Search,
  Shield,
  ShieldCheck,
  Zap,
} from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { useAction } from '@/hooks/use-action'
import { NodeLatencyTrend } from '@/components/node-latency-trend'
import { TableEmptyState } from '@/components/table-empty-state'
import { api } from '@/lib/api'
import { delayClass, formatDelay } from '@/lib/format'
import { cn } from '@/lib/utils'
import type { ViewProps } from './types'

type SortMode = 'default' | 'delay' | 'loss' | 'name'
type StatusFilter = 'all' | 'alive' | 'dead' | 'unknown'

const STATUS_FILTER_OPTIONS: StatusFilter[] = ['all', 'alive', 'dead', 'unknown']
const STATUS_FILTER_ITEMS: Record<StatusFilter, string> = {
  all: '全部',
  alive: '可用',
  dead: '不可用',
  unknown: '未测速',
}

const SORT_OPTIONS: SortMode[] = ['default', 'delay', 'loss', 'name']
const SORT_ITEMS: Record<SortMode, string> = {
  default: '默认排序',
  delay: '延迟升序',
  loss: '丢包升序',
  name: '名称升序',
}

function formatLossRate(lossRate?: number | null) {
  if (lossRate === null || lossRate === undefined) return '—'
  return `${lossRate.toFixed(1)}%`
}

function formatJitter(jitter?: number | null) {
  if (jitter === null || jitter === undefined) return '—'
  return `${jitter} ms`
}

type NodesViewProps = ViewProps & {
  coreBusy: string | null
  onStartCore: () => void
  onStopCore: () => void
}

export function NodesView({
  data,
  connected,
  refresh,
  coreBusy,
  onStartCore,
  onStopCore,
}: NodesViewProps) {
  const { busy, run } = useAction(connected, refresh)
  const [search, setSearch] = useState('')
  const [protocol, setProtocol] = useState<string | null>(null)
  const [statusFilter, setStatusFilter] = useState<StatusFilter | null>(null)
  const [sort, setSort] = useState<SortMode | null>(null)
  const [activeIndex, setActiveIndex] = useState<number | null>(null)
  const searchRef = useRef<HTMLInputElement>(null)
  const activeRowRef = useRef<HTMLTableRowElement>(null)

  const protocols = useMemo(() => {
    const seen = new Set<string>()
    const list: string[] = []
    for (const node of data.nodes) {
      if (seen.has(node.type)) continue
      seen.add(node.type)
      list.push(node.type)
    }
    return list
  }, [data.nodes])

  const protocolItems = useMemo<Record<string, string>>(
    () => ({
      all: '全部',
      ...Object.fromEntries(protocols.map((item) => [item, item])),
    }),
    [protocols],
  )

  const filtered = useMemo(() => {
    const keyword = search.trim().toLowerCase()
    let nodes = data.nodes.filter((node) => {
      if (protocol !== null && protocol !== 'all' && node.type !== protocol) return false
      if (statusFilter === 'alive' && node.alive !== true) return false
      if (statusFilter === 'dead' && node.alive !== false) return false
      if (statusFilter === 'unknown' && node.alive !== null) return false
      if (!keyword) return true
      return (
        node.name.toLowerCase().includes(keyword) ||
        node.server.toLowerCase().includes(keyword) ||
        node.type.toLowerCase().includes(keyword)
      )
    })
    nodes = [...nodes]
    if (sort === 'name') {
      nodes.sort((a, b) => a.name.localeCompare(b.name))
    } else if (sort === 'delay') {
      nodes.sort((a, b) => {
        if (a.alive === null && b.alive === null) return 0
        if (a.alive === null) return 1
        if (b.alive === null) return -1
        if (a.delay === null && b.delay === null) return 0
        if (a.delay === null) return 1
        if (b.delay === null) return -1
        return a.delay - b.delay
      })
    } else if (sort === 'loss') {
      nodes.sort((a, b) => {
        const left = a.lossRate ?? null
        const right = b.lossRate ?? null
        if (left === null && right === null) return 0
        if (left === null) return 1
        if (right === null) return -1
        return left - right
      })
    }
    return nodes
  }, [data.nodes, search, protocol, statusFilter, sort])

  const activeNode = activeIndex === null ? undefined : filtered[activeIndex]
  const trendNode = data.nodes.find((node) => node.selected)
  const trendRefreshKey = trendNode
    ? `${trendNode.name}:${trendNode.delay ?? 'none'}:${trendNode.alive ?? 'unknown'}:${data.config.delayTestProgress.finishedAt ?? ''}:${data.nodeTestRevision ?? 0}`
    : ''
  const hasTestResult = data.nodes.some((node) => node.alive !== null)
  const aliveCount = data.nodes.filter((node) => node.alive === true).length
  const coreActionDisabled =
    coreBusy !== null ||
    data.status.core.busy ||
    (data.status.core.running
      ? data.status.core.state !== 'running'
      : data.status.core.state !== 'stopped')

  useEffect(() => {
    setActiveIndex(null)
  }, [search, protocol, statusFilter, sort])

  useEffect(() => {
    setActiveIndex((current) => {
      if (filtered.length === 0) return null
      if (current === null) return null
      return Math.min(current, filtered.length - 1)
    })
  }, [filtered.length])

  useEffect(() => {
    if (activeIndex !== null) {
      activeRowRef.current?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
    }
  }, [activeIndex])

  const testingAll = busy === 'test-all'
  const progress = data.config.delayTestProgress
  const backgroundTesting = progress?.testing === true

  useEffect(() => {
    if (!connected || !trendNode?.name) return
    const name = trendNode.name
    const sendPresence = () => {
      void api.nodePagePresence(name).catch(() => {})
    }
    sendPresence()
    const timer = window.setInterval(sendPresence, 5_000)
    return () => {
      window.clearInterval(timer)
      void api.clearNodePagePresence().catch(() => {})
    }
  }, [connected, trendNode?.name])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.repeat || event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      const editable = target?.closest(
        'input, textarea, select, [contenteditable="true"], [role="listbox"], [role="option"]',
      )
      if (editable) {
        if (
          (event.key === 'Enter' || event.key === 'Escape') &&
          editable === searchRef.current
        ) {
          event.preventDefault()
          searchRef.current?.blur()
        }
        return
      }
      if (event.key === '/') {
        event.preventDefault()
        searchRef.current?.focus()
        return
      }
      if (target?.closest('button, a, [role="button"]')) return

      const key = event.key.toLowerCase()
      if ((key === 'arrowdown' || key === 'j') && filtered.length > 0) {
        event.preventDefault()
        setActiveIndex((current) => {
          if (current === null) return 0
          return current < filtered.length - 1 ? current + 1 : null
        })
        return
      }
      if ((key === 'arrowup' || key === 'k') && filtered.length > 0) {
        event.preventDefault()
        setActiveIndex((current) => {
          if (current === null) return filtered.length - 1
          return current > 0 ? current - 1 : null
        })
        return
      }
      if (key === 'home') {
        event.preventDefault()
        setActiveIndex(filtered.length > 0 ? 0 : null)
        return
      }
      if (key === 'end') {
        event.preventDefault()
        setActiveIndex(filtered.length > 0 ? filtered.length - 1 : null)
        return
      }
      if (key === 'enter') {
        event.preventDefault()
        if (activeNode && !activeNode.selected && busy === null) {
          void run(`select:${activeNode.name}`, () => api.selectNode(activeNode.name))
        }
        return
      }
      if (key === 't') {
        if (activeNode && busy === null && !backgroundTesting) {
          void run(`test:${activeNode.name}`, () => api.testNode(activeNode.name))
        }
        return
      }
      if (key === 'b') {
        event.preventDefault()
        if (activeNode && busy === null && !activeNode.default && !activeNode.backup) {
          void run(`backup:${activeNode.name}`, () => api.setBackupNode(activeNode.name))
        }
        return
      }
      if (key === 'a') {
        if (data.nodes.length > 0 && busy === null && !backgroundTesting) {
          void run('test-all', () => api.testAllNodes())
        }
        return
      }
      if (key === 'p') {
        event.preventDefault()
        const options = ['all', ...protocols]
        const current = options.indexOf(protocol ?? 'all')
        setProtocol(options[(current + 1) % options.length] ?? 'all')
        return
      }
      if (key === 'o') {
        event.preventDefault()
        const current = SORT_OPTIONS.indexOf(sort ?? 'default')
        setSort(SORT_OPTIONS[(current + 1) % SORT_OPTIONS.length])
        return
      }
      if (key === 'f') {
        event.preventDefault()
        const current = STATUS_FILTER_OPTIONS.indexOf(statusFilter ?? 'all')
        setStatusFilter(STATUS_FILTER_OPTIONS[(current + 1) % STATUS_FILTER_OPTIONS.length])
        return
      }
      if (key === 'c') {
        event.preventDefault()
        setSearch('')
        setProtocol(null)
        setStatusFilter(null)
        return
      }
      if (key === 'r') {
        event.preventDefault()
        void refresh()
        return
      }
      if (key === 's') {
        event.preventDefault()
        if (!coreActionDisabled) {
          if (data.status.core.running) onStopCore()
          else onStartCore()
        }
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [
    activeNode,
    backgroundTesting,
    busy,
    coreActionDisabled,
    data.nodes.length,
    data.status.core.running,
    filtered.length,
    onStartCore,
    onStopCore,
    protocol,
    protocols,
    refresh,
    run,
    sort,
    statusFilter,
  ])

  return (
    <div className="flex h-full min-h-0 flex-col gap-4">
      {(data.config.failover?.bothUnavailable ||
        data.config.failover?.switchFailed ||
        data.config.failover?.migrationFailed ||
        data.config.failover?.notice) && (
        <div className="flex shrink-0 items-center gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-sm text-destructive">
          <CircleX className="size-4 shrink-0" />
          {data.config.failover.message ??
            data.config.failover.switchError ??
            data.config.failover.migrationError ??
            data.config.failover.notice ??
            '节点故障切换异常'}
        </div>
      )}
      <Card className="min-h-0 flex-1 flex-col">
        <CardHeader className="shrink-0">
          <CardTitle className="flex items-center gap-2 text-base">
            <Globe2 className="h-4 w-4 text-muted-foreground" /> 代理节点
          </CardTitle>
        </CardHeader>
        <CardContent className="flex min-h-0 flex-1 flex-col">
          <div className="mb-3 flex shrink-0 flex-col gap-3 min-[1360px]:flex-row min-[1360px]:items-center min-[1360px]:justify-between">
            <div className="flex flex-wrap items-center gap-2 min-[1360px]:flex-nowrap">
              <div className="relative w-full max-w-[320px] shrink-0">
                <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
                <Input
                  ref={searchRef}
                  value={search}
                  onChange={(event) => setSearch(event.target.value)}
                  placeholder="搜索节点 / 服务器 / 协议"
                  className="pl-8"
                />
              </div>
              <Select
                items={protocolItems}
                value={protocol}
                onValueChange={(value) => {
                  if (value !== null) setProtocol(value)
                }}
              >
                <SelectTrigger className="w-[160px] shrink-0">
                  <SelectValue placeholder="协议" />
                </SelectTrigger>
                <SelectContent side="bottom" align="start" alignItemWithTrigger={false}>
                  {['all', ...protocols].map((item) => (
                    <SelectItem key={item} value={item}>
                      {protocolItems[item] ?? item}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select
                items={STATUS_FILTER_ITEMS}
                value={statusFilter}
                onValueChange={(value) => {
                  if (value !== null) setStatusFilter(value as StatusFilter)
                }}
              >
                <SelectTrigger className="w-[160px] shrink-0">
                  <SelectValue placeholder="状态" />
                </SelectTrigger>
                <SelectContent side="bottom" align="start" alignItemWithTrigger={false}>
                  {STATUS_FILTER_OPTIONS.map((item) => (
                    <SelectItem key={item} value={item}>
                      {STATUS_FILTER_ITEMS[item]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
              <Select
                items={SORT_ITEMS}
                value={sort}
                onValueChange={(value) => {
                  if (value !== null) setSort(value as SortMode)
                }}
              >
                <SelectTrigger className="w-[160px] shrink-0">
                  <SelectValue placeholder="排序" />
                </SelectTrigger>
                <SelectContent side="bottom" align="start" alignItemWithTrigger={false}>
                  {SORT_OPTIONS.map((item) => (
                    <SelectItem key={item} value={item}>
                      {SORT_ITEMS[item]}
                    </SelectItem>
                  ))}
                </SelectContent>
              </Select>
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <Button
                variant="outline"
                disabled={busy !== null}
                onClick={() => {
                  setSearch('')
                  setProtocol(null)
                  setStatusFilter(null)
                  setSort(null)
                }}
              >
                <RotateCcw className="h-3.5 w-3.5" /> 重置
              </Button>
              <Button
                disabled={busy !== null || data.nodes.length === 0 || backgroundTesting}
                onClick={() => void run('test-all', () => api.testAllNodes())}
              >
                {testingAll || backgroundTesting ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <Zap className="h-3.5 w-3.5" />
                )}
                {testingAll
                  ? '并发测速中…'
                  : backgroundTesting
                    ? `测速中 ${progress?.completed ?? 0}/${progress?.total ?? 0}…`
                    : '全部测速'}
              </Button>
            </div>
          </div>
          <div className="min-h-0 flex-1 overflow-auto rounded-xl border border-border/60 bg-background/25 [&_[data-slot=table-container]]:overflow-visible">
            <Table className="min-w-[1162px] table-fixed">
              <colgroup>
                <col />
                <col style={{ width: 112 }} />
                <col style={{ width: 260 }} />
                <col style={{ width: 116 }} />
                <col style={{ width: 84 }} />
                <col style={{ width: 80 }} />
                <col style={{ width: 72 }} />
                <col style={{ width: 88 }} />
                <col style={{ width: 112 }} />
              </colgroup>
              <TableHeader className="sticky top-0 z-10 bg-muted">
                <TableRow>
                  <TableHead>节点</TableHead>
                  <TableHead className="text-center">协议</TableHead>
                  <TableHead className="text-center">服务器</TableHead>
                  <TableHead className="text-center">传输</TableHead>
                  <TableHead className="text-center">延迟</TableHead>
                  <TableHead className="text-center">抖动</TableHead>
                  <TableHead className="text-center">丢包</TableHead>
                  <TableHead className="text-center">状态</TableHead>
                  <TableHead className="text-center">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody className={filtered.length > 0 ? '[&_tr:last-child]:border-b' : undefined}>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={9} className="h-[320px] p-0">
                      <TableEmptyState
                        title={data.nodes.length === 0 ? '尚未导入节点' : '没有符合筛选条件的节点'}
                        description={
                          data.nodes.length === 0
                            ? '请先在「订阅管理」导入订阅'
                            : '请调整搜索关键词或筛选条件'
                        }
                      />
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((node, index) => {
                    const testing = busy === `test:${node.name}`
                    const selecting = busy === `select:${node.name}`
                    const backingUp = busy === `backup:${node.name}`
                    return (
                      <TableRow
                        key={node.name}
                        ref={index === activeIndex ? activeRowRef : undefined}
                        className={cn(
                          node.selected && 'bg-primary/5',
                          index === activeIndex && 'bg-muted/60',
                        )}
                      >
                        <TableCell>
                          <div className="flex min-w-0 items-center gap-2">
                            <span
                              className={cn(
                                'inline-flex shrink-0 items-center',
                                node.selected
                                  ? 'text-emerald-600 dark:text-emerald-400'
                                  : 'text-muted-foreground/60',
                              )}
                              title={node.selected ? '当前节点' : '未选中'}
                            >
                              {node.selected ? (
                                <CircleCheck className="h-3.5 w-3.5" />
                              ) : (
                                <Circle className="h-3.5 w-3.5" />
                              )}
                            </span>
                            <span className="min-w-0 flex-1 truncate font-medium" title={node.name}>
                              {node.name}
                            </span>
                            {(node.default || node.backup) && (
                              <span className="flex shrink-0 items-center gap-2 text-xs">
                                {node.default && (
                                  <span className="font-medium text-primary" title="默认节点">
                                    默认
                                  </span>
                                )}
                                {node.backup && (
                                  <span
                                    className="font-medium text-amber-600 dark:text-amber-400"
                                    title="备用节点"
                                  >
                                    备用
                                  </span>
                                )}
                              </span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell className="text-center">
                          <Badge variant="secondary">{node.type}</Badge>
                        </TableCell>
                        <TableCell className="truncate text-center font-mono">
                          {node.server}:{node.port}
                        </TableCell>
                        <TableCell className="text-center">
                          <div className="flex flex-wrap items-center justify-center gap-1">
                            <Badge variant="outline">{node.network}</Badge>
                            {node.tls && <Badge variant="outline">TLS</Badge>}
                          </div>
                        </TableCell>
                        <TableCell className={`text-center font-mono ${delayClass(node.delay, node.alive)}`}>
                          {formatDelay(node.delay, node.alive)}
                        </TableCell>
                        <TableCell className="text-center font-mono">
                          {formatJitter(node.jitter)}
                        </TableCell>
                        <TableCell className="text-center font-mono">
                          {formatLossRate(node.lossRate)}
                        </TableCell>
                        <TableCell className="text-center">
                          {node.alive === true ? (
                            <Badge
                              variant="outline"
                              className="border-emerald-500/20 bg-emerald-500/10 text-emerald-700 dark:border-emerald-400/20 dark:bg-emerald-400/10 dark:text-emerald-400"
                            >
                              <CircleCheck className="size-3" />
                              可用
                            </Badge>
                          ) : node.alive === false ? (
                            <Badge
                              variant="outline"
                              className="border-destructive/20 bg-destructive/10 text-destructive"
                            >
                              <CircleX className="size-3" />
                              不可用
                            </Badge>
                          ) : (
                            <Badge variant="outline" className="bg-muted text-muted-foreground">
                              <CircleHelp className="size-3" />
                              未测速
                            </Badge>
                          )}
                        </TableCell>
                        <TableCell className="text-center">
                          <div className="flex justify-center gap-1">
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              className="hover:bg-primary hover:text-primary-foreground"
                              disabled={busy !== null || backgroundTesting}
                              onClick={() => void run(`test:${node.name}`, () => api.testNode(node.name))}
                              aria-label={testing ? `测速中 ${node.name}` : `测速 ${node.name}`}
                              title={testing ? '测速中' : `测速 ${node.name}`}
                            >
                              {testing ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              ) : (
                                <Zap className="h-3.5 w-3.5" />
                              )}
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              className={cn(
                                node.backup
                                  ? 'bg-amber-500/15 text-amber-600 hover:bg-amber-500/15 hover:text-amber-600 dark:text-amber-400'
                                  : 'hover:bg-primary/10',
                              )}
                              disabled={busy !== null || node.default || node.backup}
                              onClick={() =>
                                void run(`backup:${node.name}`, () =>
                                  api.setBackupNode(node.name),
                                )
                              }
                              aria-label={
                                node.backup
                                  ? `已是备用节点 ${node.name}`
                                  : `设为备用节点 ${node.name}`
                              }
                              title={node.backup ? '已是备用节点' : '设为备用节点'}
                            >
                              {backingUp ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              ) : node.backup ? (
                                <ShieldCheck className="h-3.5 w-3.5" />
                              ) : (
                                <Shield className="h-3.5 w-3.5" />
                              )}
                            </Button>
                            <Button
                              variant="ghost"
                              size="icon-sm"
                              className="bg-primary/10 text-primary hover:bg-primary/20 hover:text-primary active:bg-primary/25 dark:bg-primary/35 dark:text-primary-foreground dark:hover:bg-primary dark:hover:text-primary-foreground dark:active:bg-primary/80"
                              disabled={busy !== null || node.selected}
                              onClick={() =>
                                void run(`select:${node.name}`, () => api.selectNode(node.name))
                              }
                              aria-label={node.selected ? '当前节点' : `设为默认节点 ${node.name}`}
                              title={
                                node.selected
                                  ? '当前节点'
                                  : node.default
                                    ? '当前默认节点'
                                    : '设为默认节点'
                              }
                            >
                              {selecting ? (
                                <Loader2 className="h-3.5 w-3.5 animate-spin" />
                              ) : node.selected ? (
                                <Check className="h-3.5 w-3.5" />
                              ) : (
                                <ArrowRightLeft className="h-3.5 w-3.5" />
                              )}
                            </Button>
                          </div>
                        </TableCell>
                      </TableRow>
                    )
                  })
                )}
              </TableBody>
            </Table>
          </div>
          <div className="mt-3 flex shrink-0 items-center justify-between gap-3 text-xs text-muted-foreground">
            <span>
              显示 {filtered.length} / {data.nodes.length} 个节点
            </span>
            {backgroundTesting ? (
              <span>
                延迟检测中 {progress?.completed ?? 0}/{progress?.total ?? 0} · 可用{' '}
                {progress?.alive ?? 0} · 失败 {progress?.failed ?? 0}
              </span>
            ) : (
              hasTestResult && <span>可用 {aliveCount} 个</span>
            )}
          </div>
        </CardContent>
      </Card>
      <div className="mt-4 shrink-0">
        <NodeLatencyTrend
          nodeName={trendNode?.name ?? null}
          refreshKey={trendRefreshKey}
        />
      </div>
    </div>
  )
}
