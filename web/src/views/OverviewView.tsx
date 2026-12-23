import {
  Activity,
  ArrowDownToLine,
  ArrowUpFromLine,
  Cpu,
  Database,
  Globe2,
  HardDriveDownload,
  Info,
  Network,
  Play,
  RefreshCw,
  Server,
  Square,
  TriangleAlert,
} from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Separator } from '@/components/ui/separator'
import { TrafficChart } from '@/components/traffic-chart'
import { formatBytes, formatRate, formatTime } from '@/lib/format'
import { stateBadge, type ViewProps } from './types'

interface OverviewViewProps extends ViewProps {
  coreBusy: string | null
  onStartCore: () => void
  onStopCore: () => void
}

function logLevelClass(level: string) {
  switch (level.toLowerCase()) {
    case 'error':
      return 'text-rose-500 dark:text-rose-400'
    case 'warn':
    case 'warning':
      return 'text-amber-500 dark:text-amber-400'
    case 'debug':
      return 'text-muted-foreground'
    default:
      return 'text-sky-500 dark:text-sky-400'
  }
}

export function OverviewView({
  data,
  refresh,
  onNavigate,
  coreBusy,
  onStartCore,
  onStopCore,
}: OverviewViewProps) {
  const { status, connections, logs, traffic, config } = data
  const core = status.core
  const badge = stateBadge(core.state)
  const selectedNode =
    data.nodes.find((node) => node.selected)?.name ??
    status.subscription.selected ??
    '未选择'

  return (
    <div className="space-y-6">
      {!status.geo.ready && (
        <Alert variant="warning">
          <TriangleAlert className="h-4 w-4" />
          <AlertTitle>Geo 数据未就绪</AlertTitle>
          <AlertDescription className="flex flex-wrap items-center justify-between gap-2">
            <span>{status.geo.hint ?? 'GEOSITE / GEOIP 规则将暂时不生效'}</span>
            <Button size="sm" variant="outline" onClick={() => onNavigate('core')}>
              前往核心管理
            </Button>
          </AlertDescription>
        </Alert>
      )}

      <div className="grid gap-5 sm:grid-cols-2 xl:grid-cols-4">
        <Card>
          <CardHeader className="pb-3">
            <CardDescription className="flex items-center justify-between">
              <span className="flex items-center gap-2">
                <Server className="h-4 w-4" /> 核心状态
              </span>
              <Badge variant={badge.variant}>{badge.label}</Badge>
            </CardDescription>
            <CardTitle className="flex items-baseline gap-2 pt-1 text-2xl">
              {status.kindLabel}
              <span className="text-xs font-normal text-muted-foreground">
                {core.version || '版本未知'}
              </span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-2 gap-2 text-xs text-muted-foreground">
              <span>PID</span>
              <span className="text-right font-mono text-foreground">
                {core.pid ?? '—'}
              </span>
              <span>核心文件</span>
              <span className="truncate text-right text-foreground" title={status.corePath}>
                {status.coreFound ? '已找到' : '未找到'}
              </span>
              <span>运行方式</span>
              <span className="text-right text-foreground">
                {status.runMode === 'daemon'
                  ? '后台守护'
                  : status.runMode === 'foreground'
                    ? '当前进程托管'
                    : '未运行'}
              </span>
            </div>
            {core.lastError && (
              <p className="rounded-md bg-destructive/10 px-2 py-1.5 text-xs text-destructive">
                {core.lastError}
              </p>
            )}
            <div className="flex gap-2">
              {core.running ? (
                <Button
                  variant="destructive"
                  size="sm"
                  className="flex-1"
                  disabled={coreBusy !== null || core.busy || core.state !== 'running'}
                  onClick={onStopCore}
                >
                  <Square className="h-3.5 w-3.5" />
                  {coreBusy === 'stop' ? '停止中…' : '停止核心'}
                </Button>
              ) : (
                <Button
                  size="sm"
                  className="flex-1"
                  disabled={coreBusy !== null || core.busy || core.state !== 'stopped'}
                  onClick={onStartCore}
                >
                  <Play className="h-3.5 w-3.5" />
                  {coreBusy === 'start' ? '启动中…' : '启动核心'}
                </Button>
              )}
              <Button
                variant="outline"
                size="icon-sm"
                onClick={() => void refresh()}
                title="刷新快照"
              >
                <RefreshCw className="h-3.5 w-3.5" />
              </Button>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardDescription className="flex items-center gap-2">
              <Globe2 className="h-4 w-4" /> 本地入口
            </CardDescription>
            <CardTitle className="pt-1 font-mono text-2xl">{core.proxyAddress}</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap gap-2">
              <Badge variant={core.proxyMode === 'rule' ? 'info' : 'secondary'}>
                {core.proxyMode === 'rule' ? '规则代理' : '全局代理'}
              </Badge>
              <Badge variant={core.systemProxy.enabled ? 'success' : 'muted'}>
                {core.systemProxy.enabled ? '系统代理已接管' : '系统代理未接管'}
              </Badge>
              {core.restartPending && <Badge variant="warning">等待重启生效</Badge>}
            </div>
            <Separator />
            <div className="grid grid-cols-2 gap-2 text-xs text-muted-foreground">
              <span>监听端口</span>
              <span className="text-right font-mono text-foreground">{config.mixedPort}</span>
              <span>核心目录</span>
              <span className="truncate text-right text-foreground" title={status.coreDir}>
                {status.coreDir}
              </span>
              <span>Xray 连接保留</span>
              <span className="text-right text-foreground">{config.xrayConnMinutes} 分钟</span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardDescription className="flex items-center gap-2">
              <Network className="h-4 w-4" /> 订阅与节点
            </CardDescription>
            <CardTitle className="pt-1 text-2xl">
              {status.subscription.nodes}
              <span className="ml-1 text-sm font-normal text-muted-foreground">个节点</span>
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="rounded-xl border border-border/60 bg-background/30 px-3 py-2">
              <div className="text-xs text-muted-foreground">当前节点</div>
              <div className="mt-0.5 truncate text-sm font-medium" title={selectedNode}>
                {selectedNode}
              </div>
            </div>
            <div className="grid grid-cols-2 gap-2 text-xs text-muted-foreground">
              <span>订阅来源</span>
              <span
                className="truncate text-right text-foreground"
                title={status.subscription.origin ?? ''}
              >
                {status.subscription.origin ?? '尚未配置'}
              </span>
              <span>更新时间</span>
              <span className="text-right text-foreground">
                {formatTime(status.subscription.updatedAt)}
              </span>
              <span>跳过节点</span>
              <span className="text-right text-foreground">{status.subscription.skipped.length}</span>
            </div>
            <Button
              variant="outline"
              size="sm"
              className="w-full"
              onClick={() => onNavigate('subscription')}
            >
              管理订阅
            </Button>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardDescription className="flex items-center gap-2">
              <Cpu className="h-4 w-4" /> 平台信息
            </CardDescription>
            <CardTitle className="truncate pt-1 text-base" title={status.platform.platform}>
              {status.platform.platform}
            </CardTitle>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="grid grid-cols-[64px_1fr] gap-2 text-xs text-muted-foreground">
              <span>处理器</span>
              <span className="truncate text-foreground" title={status.platform.cpu}>
                {status.platform.cpu}
              </span>
              <span>内存</span>
              <span className="text-foreground">{status.platform.memory}</span>
              <span>LAN 地址</span>
              <span className="truncate text-foreground" title={status.lan.addresses.join(', ')}>
                {status.lan.addresses.join(', ') || '—'}
              </span>
              <span>防火墙</span>
              <span className="text-foreground">{status.lan.firewallLabel}</span>
            </div>
            <div className="flex items-center justify-between rounded-md bg-muted/50 px-2 py-1.5 text-xs">
              <span className="text-muted-foreground">局域网共享</span>
              <Badge variant={config.lanShare ? 'success' : 'muted'}>
                {config.lanShare ? '已开启' : '已关闭'}
              </Badge>
            </div>
          </CardContent>
        </Card>
      </div>

      <div className="grid gap-5 lg:grid-cols-3">
        <Card className="lg:col-span-2">
          <CardHeader className="pb-3">
            <CardDescription className="flex items-center gap-2">
              <Activity className="h-4 w-4" /> 实时流量
            </CardDescription>
            <CardTitle className="sr-only">实时流量</CardTitle>
          </CardHeader>
          <CardContent className="space-y-4">
            <TrafficChart traffic={traffic} />
            <div className="grid gap-3 sm:grid-cols-2">
              <div className="flex items-center gap-3 rounded-xl border border-border/60 bg-background/30 px-3 py-2.5">
                <ArrowDownToLine className="h-5 w-5 text-sky-500" />
                <div>
                  <div className="text-xs text-muted-foreground">累计下载</div>
                  <div className="font-mono text-sm font-medium">
                    {formatBytes(connections.downloadTotal)}
                  </div>
                </div>
                <div className="ml-auto text-right text-xs text-muted-foreground">
                  当前 {formatRate(traffic.down)}
                </div>
              </div>
              <div className="flex items-center gap-3 rounded-xl border border-border/60 bg-background/30 px-3 py-2.5">
                <ArrowUpFromLine className="h-5 w-5 text-violet-500" />
                <div>
                  <div className="text-xs text-muted-foreground">累计上传</div>
                  <div className="font-mono text-sm font-medium">
                    {formatBytes(connections.uploadTotal)}
                  </div>
                </div>
                <div className="ml-auto text-right text-xs text-muted-foreground">
                  当前 {formatRate(traffic.up)}
                </div>
              </div>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <CardDescription className="flex items-center gap-2">
              <Database className="h-4 w-4" /> 环境与数据
            </CardDescription>
            <CardTitle className="sr-only">环境与数据</CardTitle>
          </CardHeader>
          <CardContent className="space-y-3 text-xs">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">Geo 数据</span>
              <Badge variant={status.geo.ready ? 'success' : 'warning'}>
                {status.geo.ready ? '已就绪' : '缺失'}
              </Badge>
            </div>
            <div className="flex flex-wrap gap-1.5">
              <Badge variant={status.geo.geosite ? 'success' : 'warning'}>GeoSite</Badge>
              <Badge variant={status.geo.mmdb ? 'success' : 'warning'}>MMDB</Badge>
              <Badge variant={(status.geo.geoip ?? false) ? 'success' : 'warning'}>geoip.dat</Badge>
            </div>
            <Separator />
            <div className="space-y-1.5">
              <div className="flex items-center gap-1.5 text-muted-foreground">
                <HardDriveDownload className="h-3.5 w-3.5" /> 数据目录
              </div>
              <div className="break-all font-mono text-foreground">{status.dataDir}</div>
            </div>
            {status.web && (
              <div className="space-y-1.5">
                <div className="flex items-center gap-1.5 text-muted-foreground">
                  <Info className="h-3.5 w-3.5" /> Web 服务
                </div>
                <div className="font-mono text-foreground">
                  PID {status.web.pid} · {status.web.url}
                </div>
              </div>
            )}
            <div className="space-y-1.5">
              <div className="text-muted-foreground">日志文件</div>
              <div className="break-all font-mono text-foreground">
                {status.web?.logPath ?? status.daemon?.logPath ?? 'data/logs/web.log'}
              </div>
            </div>
            {status.core.systemProxy.stale && (
              <Alert variant="warning" className="px-3 py-2">
                <AlertDescription>系统代理备份可能已过期，请重新启停核心。</AlertDescription>
              </Alert>
            )}
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="flex-row items-center justify-between space-y-0 pb-3">
          <div>
            <CardDescription className="flex items-center gap-2">
              <Activity className="h-4 w-4" /> 运行日志
            </CardDescription>
            <CardTitle className="mt-1 text-base">最新 {logs.length} 条</CardTitle>
          </div>
          <Button variant="outline" size="sm" onClick={() => onNavigate('core')}>
            核心与 Geo
          </Button>
        </CardHeader>
        <CardContent>
          <div className="scrollbar-thin h-[300px] overflow-auto rounded-xl border border-border/60 bg-background/35 p-4 font-mono text-[12px] leading-relaxed">
            {logs.length === 0 ? (
              <div className="flex h-full items-center justify-center text-muted-foreground">
                暂无日志（启动核心后将在运行目录生成 core.log）
              </div>
            ) : (
              <div className="space-y-1">
                {logs.map((entry, index) => (
                  <div
                    key={`${entry.timestamp}-${index}`}
                    className="flex gap-2 break-all border-b border-border/40 pb-1 last:border-0"
                  >
                    <span className="shrink-0 text-muted-foreground">
                      {entry.timestamp.slice(11, 19) || entry.timestamp}
                    </span>
                    <span className={`shrink-0 ${logLevelClass(entry.level)}`}>
                      [{entry.level}]
                    </span>
                    <span className="text-foreground/90">{entry.message}</span>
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
