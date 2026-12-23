import { useMemo, useState } from 'react'
import { Gauge, Globe2, RefreshCw, Search, Zap } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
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
import { api } from '@/lib/api'
import { delayClass, formatDelay } from '@/lib/format'
import type { ViewProps } from './types'

type SortMode = 'default' | 'name' | 'delay' | 'type'
type StatusFilter = 'all' | 'alive' | 'dead' | 'unknown'

export function NodesView({ data, connected, refresh }: ViewProps) {
  const { busy, run } = useAction(connected, refresh)
  const [search, setSearch] = useState('')
  const [protocol, setProtocol] = useState('all')
  const [statusFilter, setStatusFilter] = useState<StatusFilter>('all')
  const [sort, setSort] = useState<SortMode>('default')

  const protocols = useMemo(() => {
    const set = new Set(data.nodes.map((node) => node.type))
    return Array.from(set).sort()
  }, [data.nodes])

  const filtered = useMemo(() => {
    const keyword = search.trim().toLowerCase()
    let nodes = data.nodes.filter((node) => {
      if (protocol !== 'all' && node.type !== protocol) return false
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
    } else if (sort === 'type') {
      nodes.sort((a, b) => a.type.localeCompare(b.type) || a.name.localeCompare(b.name))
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
    }
    return nodes
  }, [data.nodes, search, protocol, statusFilter, sort])

  const selectedCount = data.nodes.filter((node) => node.selected).length
  const aliveCount = data.nodes.filter((node) => node.alive === true).length
  const testingAll = busy === 'test-all'

  return (
    <div className="space-y-6">
      <div className="grid gap-5 sm:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-2">
              <Globe2 className="h-4 w-4" /> 节点总数
            </CardDescription>
            <CardTitle className="text-2xl">{data.nodes.length}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            已选出口 {selectedCount} 个 · 来源 {data.status.subscription.origin ?? '未配置'}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-2">
              <Zap className="h-4 w-4" /> 可用节点
            </CardDescription>
            <CardTitle className="text-2xl">{aliveCount}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            已测速并从核心读取最新延迟
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-2">
              <Gauge className="h-4 w-4" /> 当前出口
            </CardDescription>
            <CardTitle className="truncate text-base">
              {data.nodes.find((node) => node.selected)?.name ??
                data.status.subscription.selected ??
                '未选择'}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {data.status.core.running ? '核心运行中，可热切换' : '核心未运行，切换后将在启动时生效'}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="gap-4">
          <div className="flex flex-col gap-3 xl:flex-row xl:items-center xl:justify-between">
            <div>
              <CardTitle className="text-base">代理节点</CardTitle>
              <CardDescription>搜索、筛选、测速与切换出口</CardDescription>
            </div>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                size="sm"
                disabled={busy !== null}
                onClick={() => void refresh()}
              >
                <RefreshCw className="h-3.5 w-3.5" /> 刷新
              </Button>
              <Button
                size="sm"
                disabled={busy !== null || data.nodes.length === 0}
                onClick={() => void run('test-all', () => api.testAllNodes())}
              >
                <Zap className="h-3.5 w-3.5" />
                {testingAll ? '并发测速中…' : '全部测速'}
              </Button>
            </div>
          </div>
          <div className="grid gap-2 md:grid-cols-2 xl:grid-cols-4">
            <div className="relative">
              <Search className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                value={search}
                onChange={(event) => setSearch(event.target.value)}
                placeholder="搜索节点 / 服务器 / 协议"
                className="pl-8"
              />
            </div>
            <Select value={protocol} onValueChange={setProtocol}>
              <SelectTrigger>
                <SelectValue placeholder="协议" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部协议</SelectItem>
                {protocols.map((item) => (
                  <SelectItem key={item} value={item}>
                    {item}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Select
              value={statusFilter}
              onValueChange={(value) => setStatusFilter(value as StatusFilter)}
            >
              <SelectTrigger>
                <SelectValue placeholder="状态" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="all">全部状态</SelectItem>
                <SelectItem value="alive">可用</SelectItem>
                <SelectItem value="dead">超时</SelectItem>
                <SelectItem value="unknown">未测速</SelectItem>
              </SelectContent>
            </Select>
            <Select value={sort} onValueChange={(value) => setSort(value as SortMode)}>
              <SelectTrigger>
                <SelectValue placeholder="排序" />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="default">默认排序</SelectItem>
                <SelectItem value="name">按名称</SelectItem>
                <SelectItem value="delay">按延迟</SelectItem>
                <SelectItem value="type">按协议</SelectItem>
              </SelectContent>
            </Select>
          </div>
        </CardHeader>
        <CardContent>
          <div className="overflow-hidden rounded-xl border border-border/60 bg-background/25">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="min-w-[220px]">节点</TableHead>
                  <TableHead>协议</TableHead>
                  <TableHead className="min-w-[180px]">服务器</TableHead>
                  <TableHead>传输</TableHead>
                  <TableHead>延迟</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead className="text-right">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {filtered.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="h-32 text-center text-muted-foreground">
                      {data.nodes.length === 0
                        ? '尚未导入节点，请先在「订阅管理」导入订阅'
                        : '没有符合筛选条件的节点'}
                    </TableCell>
                  </TableRow>
                ) : (
                  filtered.map((node) => {
                    const testing = busy === `test:${node.name}`
                    const selecting = busy === `select:${node.name}`
                    return (
                      <TableRow
                        key={node.name}
                        className={node.selected ? 'bg-primary/5' : undefined}
                      >
                        <TableCell>
                          <div className="flex items-center gap-2">
                            <span className="max-w-[260px] truncate font-medium" title={node.name}>
                              {node.name}
                            </span>
                            {node.selected && <Badge variant="success">当前</Badge>}
                          </div>
                        </TableCell>
                        <TableCell>
                          <Badge variant="secondary">{node.type}</Badge>
                        </TableCell>
                        <TableCell className="font-mono text-xs">
                          {node.server}:{node.port}
                        </TableCell>
                        <TableCell>
                          <div className="flex flex-wrap gap-1">
                            <Badge variant="outline">{node.network}</Badge>
                            {node.tls && <Badge variant="info">TLS</Badge>}
                          </div>
                        </TableCell>
                        <TableCell className={`font-mono text-xs ${delayClass(node.delay, node.alive)}`}>
                          {formatDelay(node.delay, node.alive)}
                        </TableCell>
                        <TableCell>
                          {node.alive === true ? (
                            <Badge variant="success">可用</Badge>
                          ) : node.alive === false ? (
                            <Badge variant="danger">超时</Badge>
                          ) : (
                            <Badge variant="muted">未测速</Badge>
                          )}
                        </TableCell>
                        <TableCell>
                          <div className="flex justify-end gap-1.5">
                            <Button
                              variant="outline"
                              size="sm"
                              disabled={busy !== null}
                              onClick={() => void run(`test:${node.name}`, () => api.testNode(node.name))}
                            >
                              {testing ? '测速中…' : '测速'}
                            </Button>
                            <Button
                              size="sm"
                              variant={node.selected ? 'secondary' : 'default'}
                              disabled={busy !== null || node.selected}
                              onClick={() =>
                                void run(`select:${node.name}`, () => api.selectNode(node.name))
                              }
                            >
                              {selecting ? '切换中…' : node.selected ? '已选' : '切换'}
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
          <div className="mt-3 text-xs text-muted-foreground">
            显示 {filtered.length} / {data.nodes.length} 个节点
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
