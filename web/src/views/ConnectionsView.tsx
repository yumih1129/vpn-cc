import { ArrowDownToLine, ArrowUpFromLine, Cable, RefreshCw } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { formatBytes, formatClock } from '@/lib/format'
import type { ViewProps } from './types'

export function ConnectionsView({ data, refresh }: ViewProps) {
  const { connections, status } = data
  const rows = connections.connections
  const history =
    connections.connectionHistory === true ||
    (status.core.running && status.kind === 'xray' && !connections.bytesKnown)
  const connectionLabel = history ? '访问日志记录' : '活动连接'
  return (
    <div className="space-y-6">
      <div className="grid gap-5 sm:grid-cols-3">
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-2">
              <Cable className="h-4 w-4" /> {connectionLabel}
            </CardDescription>
            <CardTitle className="text-2xl">{rows.length}</CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {history
              ? 'Xray 访问日志历史，不代表当前仍活跃的连接'
              : status.core.running
                ? '每秒自动刷新'
                : '核心未运行，当前无活动连接'}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-2">
              <ArrowDownToLine className="h-4 w-4" /> 累计下载
            </CardDescription>
            <CardTitle className="text-2xl">
              {formatBytes(connections.downloadTotal)}
            </CardTitle>
          </CardHeader>
          <CardContent className="text-xs text-muted-foreground">
            {history
              ? '访问日志中的历史流量，不是单连接实时统计'
              : connections.bytesKnown
                ? '来自核心统计数据'
                : '当前核心不提供单连接流量'}
          </CardContent>
        </Card>
        <Card>
          <CardHeader className="pb-2">
            <CardDescription className="flex items-center gap-2">
              <ArrowUpFromLine className="h-4 w-4" /> 累计上传
            </CardDescription>
            <CardTitle className="text-2xl">{formatBytes(connections.uploadTotal)}</CardTitle>
          </CardHeader>
          <CardContent className="flex items-center justify-between text-xs text-muted-foreground">
            <span>{history ? '来自 Xray 访问日志历史' : '实时推送自核心事件流'}</span>
            <Button variant="ghost" size="sm" onClick={() => void refresh()}>
              <RefreshCw className="h-3.5 w-3.5" /> 刷新
            </Button>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="text-base">{history ? '访问日志历史' : '连接监控'}</CardTitle>
          <CardDescription>
            {history ? 'Xray 日志中的历史访问记录，不代表连接仍活跃' : '目标、进程、代理链路与流量'}
          </CardDescription>
        </CardHeader>
        <CardContent>
          <div className="overflow-hidden rounded-xl border border-border/60 bg-background/25">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="min-w-[220px]">目标</TableHead>
                  <TableHead>进程</TableHead>
                  <TableHead>网络</TableHead>
                  <TableHead className="min-w-[180px]">代理链路</TableHead>
                  <TableHead className="text-right">下载</TableHead>
                  <TableHead className="text-right">上传</TableHead>
                  <TableHead>开始时间</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={7} className="h-32 text-center text-muted-foreground">
                      {history
                        ? '当前没有 Xray 访问日志记录'
                        : status.core.running
                          ? '当前无活动连接'
                          : '核心未运行，启动核心后显示活动连接'}
                    </TableCell>
                  </TableRow>
                ) : (
                  rows.map((row) => (
                    <TableRow key={row.id}>
                      <TableCell>
                        <div className="font-mono text-xs">
                          {row.host}:{row.port}
                        </div>
                      </TableCell>
                      <TableCell className="max-w-[180px] truncate text-xs" title={row.process}>
                        {row.process}
                      </TableCell>
                      <TableCell>
                        <Badge variant="secondary">{row.network}</Badge>
                      </TableCell>
                      <TableCell>
                        <div className="flex flex-wrap items-center gap-1">
                          {row.chains.length === 0 ? (
                            <span className="text-xs text-muted-foreground">—</span>
                          ) : (
                            row.chains.map((chain, index) => (
                              <span key={`${row.id}-${index}`} className="flex items-center gap-1">
                                {index > 0 && <span className="text-muted-foreground">→</span>}
                                <Badge variant="outline">{chain}</Badge>
                              </span>
                            ))
                          )}
                        </div>
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs">
                        {connections.bytesKnown ? formatBytes(row.download) : '—'}
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs">
                        {connections.bytesKnown ? formatBytes(row.upload) : '—'}
                      </TableCell>
                      <TableCell className="whitespace-nowrap text-xs text-muted-foreground">
                        {formatClock(row.start)}
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
    </div>
  )
}
