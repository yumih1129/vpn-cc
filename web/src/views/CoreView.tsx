import { useEffect, useRef, useState } from 'react'
import { toast } from 'sonner'
import {
  CheckCircle2,
  CircleAlert,
  CloudDownload,
  FolderCog,
  Gauge,
  HardDriveDownload,
  History,
  Link2,
  RefreshCw,
  Server,
  X,
} from 'lucide-react'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Progress } from '@/components/ui/progress'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Separator } from '@/components/ui/separator'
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
import { formatBytes, formatTime } from '@/lib/format'
import type { Job, MirrorProbe } from '@/lib/types'
import type { ViewProps } from './types'
type CoreViewProps = ViewProps & {
  onDirtyChange?: (dirty: boolean) => void
}

const MIRROR_MODES = [
  { value: 'mixed', label: '混合探索', desc: '自动选择最快可用线路' },
  { value: 'direct', label: '直链优先', desc: '优先使用官方直连地址' },
  { value: 'mirror', label: '镜像优先', desc: '优先使用自定义 CDN 镜像' },
]

function jobBadge(status: Job['status']) {
  switch (status) {
    case 'running':
      return <Badge variant="info">进行中</Badge>
    case 'done':
      return <Badge variant="success">已完成</Badge>
    case 'cancelled':
      return <Badge variant="muted">已取消</Badge>
    default:
      return <Badge variant="danger">失败</Badge>
  }
}

export function CoreView({ data, connected, refresh, onDirtyChange }: CoreViewProps) {
  const { status, config } = data
  const { busy, run } = useAction(connected, refresh)
  const [coreDir, setCoreDir] = useState(config.coreDirRaw)
  const [port, setPort] = useState(String(config.mixedPort))
  const [mirrorInput, setMirrorInput] = useState('')
  const [probes, setProbes] = useState<MirrorProbe[] | null>(null)
  const editing = useRef({ coreDir: false, port: false })

  useEffect(() => {
    if (!editing.current.coreDir) setCoreDir(config.coreDirRaw)
  }, [config.coreDirRaw])
  useEffect(() => {
    if (!editing.current.port) setPort(String(config.mixedPort))
  }, [config.mixedPort])

  const coreRunning = status.core.running
  const coreLocked = status.core.state !== 'stopped' || status.core.busy
  const runningJob = data.jobs.find((job) => job.status === 'running')
  const latestJobs = [...data.jobs].reverse().slice(0, 6)
  const dirty =
    coreDir.trim() !== config.coreDirRaw.trim() ||
    port !== String(config.mixedPort) ||
    mirrorInput.length > 0

  useEffect(() => {
    if (coreDir.trim() === config.coreDirRaw.trim()) editing.current.coreDir = false
  }, [coreDir, config.coreDirRaw])
  useEffect(() => {
    if (port === String(config.mixedPort)) editing.current.port = false
  }, [port, config.mixedPort])
  useEffect(() => {
    onDirtyChange?.(dirty)
  }, [dirty, onDirtyChange])

  useEffect(() => () => onDirtyChange?.(false), [onDirtyChange])

  const startCoreInstall = (kind: string, force: boolean) =>
    void run(`install-${kind}`, () => api.installCore(kind, force))
  const startGeoInstall = (force: boolean) =>
    void run('install-geo', () => api.installGeo(force))

  const saveCoreDir = async () => {
    const result = await run('core-dir', () => api.patchConfig({ coreDir: coreDir.trim() }))
    if (result) {
      if (result.config?.coreDirRaw !== undefined) setCoreDir(result.config.coreDirRaw)
      editing.current.coreDir = false
    }
  }
  const savePort = async () => {
    const value = Number(port)
    if (!Number.isInteger(value) || value < 1 || value > 65535) {
      void run('port', () => Promise.reject(new Error('监听端口必须是 1–65535 之间的整数')))
      return
    }
    if (value === 9090) {
      void run('port', () => Promise.reject(new Error('监听端口不能与核心控制端口 9090 相同')))
      return
    }
    if (status.web && value === status.web.port) {
      void run('port', () =>
        Promise.reject(new Error(`监听端口不能与 Web 端口 ${status.web?.port} 相同`)),
      )
      return
    }
    const result = await run('port', () => api.patchConfig({ mixedPort: value }))
    if (result) {
      if (result.config?.mixedPort !== undefined) setPort(String(result.config.mixedPort))
      editing.current.port = false
    }
  }
  const probeMirrors = async () => {
    const result = await run('probe', () => api.probeMirrors())
    if (result?.probes) setProbes(result.probes)
  }
  const checkUpdates = async () => {
    const result = await run('check-updates', () => api.checkUpdates(), { silentSuccess: true })
    if (!result || connected) return
    if (result.ok) {
      toast.success(result.message ?? '本地核心版本检查完成')
    } else {
      toast.warning(result.message ?? result.errors?.join('；') ?? '本地核心版本检查部分失败')
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-center sm:justify-between">
        <div>
          <h2 className="text-[17px] font-semibold tracking-[-0.02em]">核心管理</h2>
          <p className="mt-1 text-[13px] text-muted-foreground">
            支持 mihomo / xray / sing-box 三种核心切换、安装、更新与配置
          </p>
        </div>
        <div className="flex items-center gap-2">
          <Button
            variant="outline"
            size="sm"
            disabled={busy !== null}
            onClick={() => void checkUpdates()}
          >
            <RefreshCw className="h-3.5 w-3.5" />
            {busy === 'check-updates' ? '检查中…' : '检查核心版本'}
          </Button>
        </div>
      </div>

      <div className="grid gap-5 lg:grid-cols-3">
        {data.cores.map((core) => {
          const installing = booleanJobRunning(data.jobs, core.kind)
          return (
            <Card
              key={core.kind}
              className={core.active ? 'border-primary/60 ring-1 ring-primary/20' : undefined}
            >
              <CardHeader className="pb-3">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <CardTitle className="flex items-center gap-2 text-base">
                      <Server className="h-4 w-4 text-primary" />
                      {core.displayName}
                    </CardTitle>
                    <CardDescription className="mt-1">
                      {core.installed ? '已安装' : '未安装'}
                    </CardDescription>
                  </div>
                  <div className="flex flex-wrap justify-end gap-1">
                    {core.active && <Badge variant="success">当前核心</Badge>}
                    {core.updateAvailable && <Badge variant="warning">可更新</Badge>}
                  </div>
                </div>
              </CardHeader>
              <CardContent className="space-y-3">
                <div className="grid grid-cols-[72px_1fr] gap-1.5 text-xs">
                  <span className="text-muted-foreground">版本</span>
                  <span className="font-mono text-foreground">
                    {core.version ?? '未知'}
                  </span>
                  <span className="text-muted-foreground">最新版本</span>
                  <span className="font-mono text-foreground">{core.latestVersion}</span>
                  <span className="text-muted-foreground">路径</span>
                  <span className="truncate font-mono text-foreground" title={core.path}>
                    {core.path}
                  </span>
                </div>
                <div className="flex flex-wrap gap-2">
                  <Button
                    size="sm"
                    variant={core.active ? 'secondary' : 'default'}
                    disabled={busy !== null || coreLocked || core.active}
                    title={coreLocked ? '请先停止核心，再切换核心类型' : undefined}
                    onClick={() =>
                      void run(`use-${core.kind}`, () => api.useCore(core.kind))
                    }
                  >
                    {core.active ? '使用中' : '切换核心'}
                  </Button>
                  {!core.installed ? (
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={busy !== null || installing || (core.active && coreLocked)}
                      title={
                        core.active && coreLocked
                          ? '请先停止当前核心，再安装该核心'
                          : undefined
                      }
                      onClick={() => startCoreInstall(core.kind, false)}
                    >
                      <CloudDownload className="h-3.5 w-3.5" />
                      {installing ? '下载中…' : '安装'}
                    </Button>
                  ) : (
                    <Button
                      size="sm"
                      variant={core.updateAvailable ? 'default' : 'outline'}
                      disabled={busy !== null || installing || (core.active && coreLocked)}
                      title={
                        core.active && coreLocked
                          ? '请先停止当前核心，再更新或重装该核心'
                          : undefined
                      }
                      onClick={() => startCoreInstall(core.kind, true)}
                    >
                      <CloudDownload className="h-3.5 w-3.5" />
                      {installing ? '下载中…' : core.updateAvailable ? '更新' : '重装'}
                    </Button>
                  )}
                </div>
                {core.active && coreLocked && (
                  <p className="text-xs text-muted-foreground">
                    当前核心运行或切换中，停止核心后才能安装、更新或重装。
                  </p>
                )}
                {core.updateAvailable && core.version && (
                  <p className="text-xs text-amber-600 dark:text-amber-400">
                    当前 {core.version} → 最新 {core.latestVersion}
                  </p>
                )}
              </CardContent>
            </Card>
          )
        })}
      </div>

      {coreRunning && (
        <Alert variant="info">
          <CircleAlert className="h-4 w-4" />
          <AlertTitle>核心运行中</AlertTitle>
          <AlertDescription>
            切换核心类型、修改核心目录与监听端口前，请先停止核心。修改完成后重启核心生效。
          </AlertDescription>
        </Alert>
      )}

      <div className="grid gap-5 lg:grid-cols-2">
        <Card>
          <CardHeader className="pb-3">
            <CardTitle className="flex items-center gap-2 text-base">
              <FolderCog className="h-4 w-4 text-primary" /> 核心与端口配置
            </CardTitle>
            <CardDescription>修改核心目录与监听端口前需先停止核心</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4">
            <div className="space-y-1.5">
              <Label>核心目录</Label>
              <div className="flex gap-2">
                <Input
                  value={coreDir}
                  onChange={(event) => {
                    setCoreDir(event.target.value)
                    editing.current.coreDir = true
                  }}
                  placeholder="core"
                  className="font-mono text-xs"
                  disabled={busy === 'core-dir'}
                />
                <Button
                  size="sm"
                  disabled={busy !== null || coreLocked}
                  onClick={() => void saveCoreDir()}
                >
                  {busy === 'core-dir' ? '保存中…' : '保存'}
                </Button>
              </div>
              <p className="text-xs text-muted-foreground">
                解析路径：<span className="font-mono">{config.coreDir}</span>
              </p>
            </div>
            <div className="space-y-1.5">
              <Label>监听端口</Label>
              <div className="flex gap-2">
                <Input
                  type="number"
                  min={1}
                  max={65535}
                  value={port}
                  onChange={(event) => {
                    setPort(event.target.value)
                    editing.current.port = true
                  }}
                  className="font-mono text-xs"
                  disabled={coreLocked || busy === 'port'}
                />
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy !== null || coreLocked}
                  onClick={() => void savePort()}
                >
                  {busy === 'port' ? '保存中…' : '保存'}
                </Button>
              </div>
              <p className="text-xs text-muted-foreground">
                当前本地入口：<span className="font-mono">{status.core.proxyAddress}</span>
                （重启核心后生效）
              </p>
            </div>
            <Separator />
            <div className="grid grid-cols-[88px_1fr] gap-2 text-xs">
              <span className="text-muted-foreground">当前核心文件</span>
              <span className="break-all font-mono">{status.corePath}</span>
              <span className="text-muted-foreground">数据类型</span>
              <span className="flex items-center gap-2">
                <HardDriveDownload className="h-3.5 w-3.5 text-muted-foreground" />
                <span className="break-all font-mono">{status.dataDir}</span>
              </span>
              <span className="text-muted-foreground">平台</span>
              <span>{status.platform.platform}</span>
              <span className="text-muted-foreground">处理器</span>
              <span>{status.platform.cpu}</span>
              <span className="text-muted-foreground">内存</span>
              <span>{status.platform.memory}</span>
            </div>
          </CardContent>
        </Card>

        <Card>
          <CardHeader className="pb-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <CardTitle className="flex items-center gap-2 text-base">
                  <Gauge className="h-4 w-4 text-primary" /> Geo 数据
                </CardTitle>
                <CardDescription>规则代理依赖 GeoSite.dat、Country.mmdb 与 geoip.dat</CardDescription>
              </div>
              <Badge variant={status.geo.ready ? 'success' : 'warning'}>
                {status.geo.ready ? '已就绪' : '未就绪'}
              </Badge>
            </div>
          </CardHeader>
          <CardContent className="space-y-3">
            <div className="flex flex-wrap gap-1.5">
              <Badge variant={status.geo.geosite ? 'success' : 'warning'}>
                GeoSite.dat {status.geo.geosite ? '就绪' : '缺失'}
              </Badge>
              <Badge variant={status.geo.mmdb ? 'success' : 'warning'}>
                Country.mmdb {status.geo.mmdb ? '就绪' : '缺失'}
              </Badge>
              <Badge variant={(status.geo.geoip ?? false) ? 'success' : 'warning'}>
                geoip.dat {status.geo.geoip ? '就绪' : '缺失'}
              </Badge>
            </div>
            <div className="overflow-hidden rounded-xl border border-border/60 bg-background/25">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>文件</TableHead>
                    <TableHead>状态</TableHead>
                    <TableHead className="text-right">大小</TableHead>
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {status.geo.files.map((file) => (
                    <TableRow key={file.name}>
                      <TableCell className="font-mono text-xs">{file.name}</TableCell>
                      <TableCell>
                        <Badge variant={file.ready ? 'success' : 'danger'}>
                          {file.ready ? '就绪' : '缺失'}
                        </Badge>
                      </TableCell>
                      <TableCell className="text-right font-mono text-xs">
                        {file.bytes > 0 ? formatBytes(file.bytes) : '—'}
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
            {status.geo.hint && (
              <Alert variant="warning" className="px-3 py-2">
                <AlertDescription>{status.geo.hint}</AlertDescription>
              </Alert>
            )}
            <div className="flex flex-wrap gap-2">
              <Button
                size="sm"
                disabled={busy !== null || booleanJobRunning(data.jobs, 'geo')}
                onClick={() => startGeoInstall(false)}
              >
                <CloudDownload className="h-3.5 w-3.5" />
                {booleanJobRunning(data.jobs, 'geo') ? '下载中…' : '下载缺失数据'}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={busy !== null || booleanJobRunning(data.jobs, 'geo')}
                onClick={() => startGeoInstall(true)}
              >
                强制重新下载
              </Button>
            </div>
            <p className="break-all text-xs text-muted-foreground">
              目录：<span className="font-mono">{status.geo.dir}</span>
            </p>
          </CardContent>
        </Card>
      </div>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <Link2 className="h-4 w-4 text-primary" /> CDN 加速与镜像
          </CardTitle>
          <CardDescription>核心与 Geo 数据下载线路，支持自定义镜像与延迟探测</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="space-y-2">
            <Label>CDN 模式</Label>
            <div className="segmented-track grid-cols-3">
              {MIRROR_MODES.map((mode) => (
                <button
                  key={mode.value}
                  type="button"
                  disabled={busy !== null}
                  onClick={() =>
                    void run(`mirror-mode-${mode.value}`, () =>
                      api.setMirrorMode(mode.value),
                    )
                  }
                  className={`segmented-item ${
                    config.mirrorMode === mode.value ? 'segmented-item-active' : ''
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span>{mode.label}</span>
                    {config.mirrorMode === mode.value && (
                      <CheckCircle2 className="h-3.5 w-3.5 text-primary" />
                    )}
                  </div>
                  <div className="mt-1 text-[11px] font-normal leading-snug text-muted-foreground">
                    {mode.desc}
                  </div>
                </button>
              ))}
            </div>
          </div>
          <Separator />
          <div className="space-y-2">
            <div className="flex flex-col gap-2 sm:flex-row">
              <Input
                value={mirrorInput}
                onChange={(event) => setMirrorInput(event.target.value)}
                placeholder="https://mirror.example.com/ 或 https://mirror.example.com/{url}"
                className="font-mono text-xs"
              />
              <div className="flex gap-2">
                <Button
                  size="sm"
                  disabled={busy !== null || mirrorInput.trim().length === 0}
                  onClick={async () => {
                    const result = await run('mirror-add', () =>
                      api.addMirror(mirrorInput.trim()),
                    )
                    if (result) {
                      setMirrorInput('')
                      setProbes(null)
                    }
                  }}
                >
                  添加镜像
                </Button>
                <Button
                  size="sm"
                  variant="outline"
                  disabled={busy !== null}
                  onClick={() => void probeMirrors()}
                >
                  <Gauge className="h-3.5 w-3.5" />
                  {busy === 'probe' ? '探测中…' : '探测延迟'}
                </Button>
              </div>
            </div>
            <div className="space-y-1.5">
              {config.mirrors.length === 0 ? (
                <div className="rounded-xl border border-dashed border-border/70 p-4 text-center text-xs text-muted-foreground">
                  暂无自定义镜像，将按内置线路策略下载
                </div>
              ) : (
                config.mirrors.map((mirror, index) => {
                  const probe = probes?.find((item) => item.prefix === mirror)
                  return (
                    <div
                      key={`${mirror}-${index}`}
                      className="flex items-center gap-2 rounded-xl border border-border/60 bg-background/30 px-3 py-2.5"
                    >
                      <span className="w-5 shrink-0 text-xs text-muted-foreground">
                        {index + 1}.
                      </span>
                      <span className="min-w-0 flex-1 truncate font-mono text-xs">{mirror}</span>
                      {probe && (
                        <Badge variant={probe.ok ? 'success' : 'danger'}>
                          {probe.ok
                            ? `${probe.millis ?? 0} ms`
                            : probe.error || '不可用'}
                        </Badge>
                      )}
                      <Button
                        size="icon-sm"
                        variant="ghost"
                        disabled={busy !== null}
                        title="删除镜像"
                        onClick={async () => {
                          const result = await run(`mirror-remove-${index}`, () =>
                            api.removeMirror(mirror),
                          )
                          if (result) setProbes(null)
                        }}
                      >
                        <X className="h-3.5 w-3.5" />
                      </Button>
                    </div>
                  )
                })
              )}
              {probes &&
                probes
                  .filter((probe) => probe.prefix === '')
                  .map((probe) => (
                    <div
                      key="probe-direct"
                      className="flex items-center gap-2 rounded-xl border border-border/60 bg-background/30 px-3 py-2.5"
                    >
                      <span className="w-5 shrink-0 text-xs text-muted-foreground">·</span>
                      <span className="min-w-0 flex-1 text-xs">官方直连</span>
                      <Badge variant={probe.ok ? 'success' : 'danger'}>
                        {probe.ok ? `${probe.millis ?? 0} ms` : probe.error || '不可用'}
                      </Badge>
                    </div>
                  ))}
            </div>
          </div>
        </CardContent>
      </Card>

      <Card>
        <CardHeader className="pb-3">
          <CardTitle className="flex items-center gap-2 text-base">
            <History className="h-4 w-4 text-primary" /> 下载任务
          </CardTitle>
          <CardDescription>核心安装、更新与 Geo 数据下载进度</CardDescription>
        </CardHeader>
        <CardContent className="space-y-3">
          {latestJobs.length === 0 ? (
            <div className="rounded-xl border border-dashed border-border/70 p-6 text-center text-sm text-muted-foreground">
              暂无下载任务
            </div>
          ) : (
            latestJobs.map((job) => (
              <div key={job.id} className="space-y-3 rounded-xl border border-border/60 bg-background/30 p-4">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-sm font-medium">
                    {jobBadge(job.status)}
                    <span>{job.label}</span>
                    {job.speed && (
                      <span className="text-xs text-muted-foreground">{job.speed}</span>
                    )}
                  </div>
                  <div className="flex items-center gap-2">
                    <span className="text-xs text-muted-foreground">
                      {formatTime(job.startedAt)}
                    </span>
                    {job.status === 'running' && (
                      <Button
                        size="sm"
                        variant="outline"
                        disabled={busy !== null}
                        onClick={() =>
                          void run(`cancel-${job.id}`, () => api.cancelJob(job.id))
                        }
                      >
                        {busy === `cancel-${job.id}` ? '取消中…' : '取消'}
                      </Button>
                    )}
                  </div>
                </div>
                <Progress value={job.percent} />
                <div className="flex flex-wrap justify-between gap-2 text-xs">
                  <span className="text-muted-foreground">
                    {job.message}
                    {job.percent !== null && job.percent !== undefined
                      ? `（${job.percent}%）`
                      : ''}
                  </span>
                  {job.error && <span className="text-destructive">{job.error}</span>}
                </div>
              </div>
            ))
          )}
          {runningJob && (
            <p className="text-xs text-muted-foreground">
              同一时间只允许一个下载任务，请等待当前任务结束或取消后再开始新的下载。
            </p>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

function booleanJobRunning(jobs: Job[], target: string) {
  return jobs.some(
    (job) =>
      job.status === 'running' &&
      (target === 'geo'
        ? job.target === 'geo' || job.kind === 'geo'
        : job.target === target),
  )
}
