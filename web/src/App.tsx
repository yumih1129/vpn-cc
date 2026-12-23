import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { Dispatch, SetStateAction } from 'react'
import {
  Activity,
  Cpu,
  Globe2,
  LayoutDashboard,
  Moon,
  Play,
  RadioTower,
  RefreshCw,
  ShieldCheck,
  Square,
  Sun,
} from 'lucide-react'
import { Toaster, toast } from 'sonner'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { Skeleton } from '@/components/ui/skeleton'
import { ApiError, api, getToken, subscribeEvents } from '@/lib/api'
import { errorMessage } from '@/lib/format'
import type { DashboardSnapshot, ViewKey } from '@/lib/types'
import { ConnectionsView } from '@/views/ConnectionsView'
import { CoreView } from '@/views/CoreView'
import { NodesView } from '@/views/NodesView'
import { OverviewView } from '@/views/OverviewView'
import { SubscriptionView } from '@/views/SubscriptionView'
import { stateBadge } from '@/views/types'

const VIEWS: Array<{
  key: ViewKey
  label: string
  description: string
  icon: typeof LayoutDashboard
}> = [
  { key: 'overview', label: '运行总览', description: '核心状态、实时流量与日志', icon: LayoutDashboard },
  { key: 'nodes', label: '代理节点', description: '搜索、筛选、测速与切换出口', icon: Globe2 },
  { key: 'connections', label: '连接监控', description: '活动连接与流量统计', icon: Activity },
  { key: 'subscription', label: '订阅管理', description: '订阅、代理模式、分流规则', icon: RadioTower },
  { key: 'core', label: '核心管理', description: '核心、Geo 数据与 CDN 镜像', icon: Cpu },
]

const VIEW_KEYS = VIEWS.map((item) => item.key)

function readView(): ViewKey {
  const raw = window.location.hash.replace(/^#\/?/, '')
  return VIEW_KEYS.includes(raw as ViewKey) ? (raw as ViewKey) : 'overview'
}

type Theme = 'dark' | 'light'

function readTheme(): Theme {
  const saved = localStorage.getItem('vpn-cc-theme')
  return saved === 'light' ? 'light' : 'dark'
}

function notify(level: string, message: string) {
  if (level === 'error') toast.error(message)
  else if (level === 'warning') toast.warning(message)
  else if (level === 'success') toast.success(message)
  else if (level === 'info') toast.info(message)
  else toast(message)
}

export default function App() {
  const [data, setData] = useState<DashboardSnapshot | null>(null)
  const [loading, setLoading] = useState(true)
  const [fatal, setFatal] = useState<string | null>(null)
  const [connected, setConnected] = useState(false)
  const [view, setView] = useState<ViewKey>(() => readView())
  const [theme, setTheme] = useState<Theme>(() => readTheme())
  const [coreBusy, setCoreBusy] = useState<string | null>(null)
  const [confirmStop, setConfirmStop] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const refreshTimer = useRef<number | null>(null)

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark')
    localStorage.setItem('vpn-cc-theme', theme)
  }, [theme])

  useEffect(() => {
    const onHashChange = () => setView(readView())
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [])

  const changeView = useCallback((next: ViewKey) => {
    setView(next)
    if (readView() !== next) {
      window.location.hash = `/${next}`
    }
  }, [])

  const refresh = useCallback(async () => {
    setRefreshing(true)
    try {
      const snapshot = await api.snapshot()
      setData(snapshot)
      setFatal(null)
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        setFatal(error.message)
      } else {
        toast.error(errorMessage(error))
      }
    } finally {
      setRefreshing(false)
    }
  }, [])

  useEffect(() => {
    let disposed = false
    let unsubscribe: (() => void) | null = null

    async function bootstrap() {
      if (!getToken()) {
        setLoading(false)
        setFatal('缺少访问令牌，请通过 vpn-cc web 或 vpn-cc web status 获取带令牌的访问地址。')
        return
      }
      try {
        const snapshot = await api.snapshot()
        if (disposed) return
        setData(snapshot)
        setFatal(null)
        unsubscribe = subscribeEvents(
          (name, payload) => handleEvent(name, payload, setData),
          (value) => setConnected(value),
        )
      } catch (error) {
        if (disposed) return
        if (error instanceof ApiError && error.status === 401) {
          setFatal(error.message)
        } else {
          setFatal(errorMessage(error))
        }
      } finally {
        if (!disposed) setLoading(false)
      }
    }

    void bootstrap()
    return () => {
      disposed = true
      if (unsubscribe) unsubscribe()
      if (refreshTimer.current) window.clearTimeout(refreshTimer.current)
    }
  }, [])

  useEffect(() => {
    // 断线重连后延迟拉取一次完整快照，防止事件丢失导致状态不一致
    if (connected) {
      if (refreshTimer.current) window.clearTimeout(refreshTimer.current)
      refreshTimer.current = window.setTimeout(() => void refresh(), 300)
    }
  }, [connected, refresh])

  const startCore = useCallback(async () => {
    setCoreBusy('start')
    try {
      const result = await api.startCore()
      if (!connected && result?.message) toast.success(result.message)
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setCoreBusy(null)
    }
  }, [connected])

  const stopCore = useCallback(async () => {
    setCoreBusy('stop')
    try {
      const result = await api.stopCore()
      if (!connected && result?.message) toast.success(result.message)
      setConfirmStop(false)
    } catch (error) {
      toast.error(errorMessage(error))
    } finally {
      setCoreBusy(null)
    }
  }, [connected])

  const currentView = useMemo(
    () => VIEWS.find((item) => item.key === view) ?? VIEWS[0],
    [view],
  )

  if (loading) {
    return (
      <div className="min-h-screen bg-background p-6 lg:p-8">
        <div className="mx-auto max-w-[1280px] space-y-6">
          <div className="flex items-center justify-between">
            <Skeleton className="h-10 w-56" />
            <Skeleton className="h-9 w-40 rounded-[10px]" />
          </div>
          <div className="grid gap-5 sm:grid-cols-2 xl:grid-cols-4">
            {Array.from({ length: 4 }).map((_, index) => (
              <Skeleton key={index} className="h-44" />
            ))}
          </div>
          <Skeleton className="h-80" />
          <Skeleton className="h-52" />
        </div>
        <Toaster theme={theme} richColors closeButton position="top-right" />
      </div>
    )
  }

  if (!data) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <Card className="w-full max-w-lg">
          <CardHeader className="p-6 pb-4">
            <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-[13px] bg-gradient-to-br from-sky-400 to-blue-600 text-white shadow-[0_8px_20px_-6px_rgba(0,122,255,0.55)]">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <CardTitle className="text-[19px]">VPN-CC Web 控制台</CardTitle>
            <CardDescription>无法加载控制台状态</CardDescription>
          </CardHeader>
          <CardContent className="space-y-4 p-6 pt-0">
            <Alert variant="destructive">
              <AlertTitle>访问失败</AlertTitle>
              <AlertDescription>{fatal ?? '未知错误'}</AlertDescription>
            </Alert>
            <div className="space-y-2 text-xs leading-relaxed text-muted-foreground">
              <p>请在终端执行：</p>
              <pre className="rounded-lg border border-border/70 bg-secondary/50 px-3 py-2 font-mono text-foreground">
                vpn-cc web status
              </pre>
              <p>使用输出的完整访问地址（包含 token）重新打开本页面。</p>
            </div>
            <Button onClick={() => window.location.reload()}>重试</Button>
          </CardContent>
        </Card>
        <Toaster theme={theme} richColors closeButton position="top-right" />
      </div>
    )
  }

  const core = data.status.core
  const badge = stateBadge(core.state)

  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[248px_minmax(0,1fr)]">
      <aside className="sticky top-0 hidden h-screen flex-col border-r border-border/50 bg-card/40 px-3 py-4 backdrop-blur-2xl backdrop-saturate-150 lg:flex dark:border-white/[0.06] dark:bg-card/30">
        <div className="flex items-center gap-3 px-2 pb-6 pt-1">
          <div className="flex h-10 w-10 items-center justify-center rounded-[13px] bg-gradient-to-br from-sky-400 to-blue-600 text-white shadow-[0_8px_20px_-6px_rgba(0,122,255,0.55)]">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="text-[15px] font-semibold leading-tight tracking-[-0.02em]">
              VPN-CC
            </div>
            <div className="mt-0.5 text-[11px] font-medium text-muted-foreground">
              本地代理控制台
            </div>
          </div>
        </div>
        <div className="px-3 pb-2 text-[10px] font-semibold uppercase tracking-[0.1em] text-muted-foreground/65">
          控制台
        </div>
        <nav className="space-y-0.5">
          {VIEWS.map((item) => {
            const Icon = item.icon
            const active = item.key === view
            return (
              <button
                key={item.key}
                type="button"
                onClick={() => changeView(item.key)}
                className={`group flex w-full items-center gap-3 rounded-[10px] px-3 py-2 text-left text-[13px] transition-all duration-150 ${
                  active
                    ? 'bg-primary/[0.12] font-semibold text-primary shadow-[inset_0_0_0_1px_hsl(var(--primary)/0.12)] dark:bg-primary/[0.16]'
                    : 'font-medium text-muted-foreground hover:bg-secondary/60 hover:text-foreground'
                }`}
              >
                <Icon
                  className={`h-[17px] w-[17px] shrink-0 transition-transform duration-150 ${
                    active ? 'scale-[1.03]' : 'group-hover:scale-[1.03]'
                  }`}
                />
                <span className="flex-1">{item.label}</span>
                {item.key === 'overview' && core.running && (
                  <span className="relative flex h-2 w-2">
                    <span className="absolute inline-flex h-full w-full animate-ping rounded-full bg-emerald-400 opacity-40" />
                    <span className="relative inline-flex h-2 w-2 rounded-full bg-emerald-500" />
                  </span>
                )}
              </button>
            )
          })}
        </nav>
        <div className="mt-auto space-y-3">
          <div className="rounded-xl border border-border/60 bg-background/45 p-3 text-[11px] backdrop-blur-xl dark:bg-background/30">
            <div className="flex items-center justify-between">
              <span className="text-muted-foreground">实时连接</span>
              <span className="flex items-center gap-1.5 font-medium">
                <span
                  className={`h-1.5 w-1.5 rounded-full ${
                    connected ? 'bg-emerald-500' : 'bg-amber-500'
                  }`}
                />
                {connected ? '已连接' : '重连中'}
              </span>
            </div>
            <div className="mt-2 flex items-center justify-between">
              <span className="text-muted-foreground">Web 服务</span>
              <span className="font-mono text-foreground/90">
                {data.status.web ? `:${data.status.web.port}` : '—'}
              </span>
            </div>
            <div className="mt-1.5 flex items-center justify-between">
              <span className="text-muted-foreground">状态推送</span>
              <span className="font-medium text-foreground/90">SSE</span>
            </div>
          </div>
          <Button
            variant="outline"
            size="sm"
            className="w-full justify-start text-muted-foreground"
            onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
          >
            {theme === 'dark' ? (
              <Sun className="h-4 w-4" />
            ) : (
              <Moon className="h-4 w-4" />
            )}
            {theme === 'dark' ? '切换浅色主题' : '切换深色主题'}
          </Button>
        </div>
      </aside>

      <div className="min-w-0">
        <header className="sticky top-0 z-30 border-b border-border/50 bg-background/70 backdrop-blur-2xl backdrop-saturate-150 supports-[backdrop-filter]:bg-background/60 dark:border-white/[0.06]">
          <div className="flex flex-wrap items-center gap-3 px-4 py-3 sm:px-6 lg:px-8">
            <div className="flex items-center gap-2.5 lg:hidden">
              <div className="flex h-8 w-8 items-center justify-center rounded-[10px] bg-gradient-to-br from-sky-400 to-blue-600 text-white">
                <ShieldCheck className="h-4 w-4" />
              </div>
              <span className="text-[15px] font-semibold tracking-[-0.02em]">VPN-CC</span>
            </div>
            <div className="hidden min-w-0 flex-col lg:flex">
              <h1 className="text-[16px] font-semibold leading-tight tracking-[-0.02em]">
                {currentView.label}
              </h1>
              <p className="mt-0.5 text-[12px] text-muted-foreground">
                {currentView.description}
              </p>
            </div>
            <div className="ml-auto flex flex-wrap items-center justify-end gap-2">
              <Badge variant={badge.variant}>
                <span className="inline-block h-1.5 w-1.5 rounded-full bg-current" />
                {badge.label}
              </Badge>
              <Badge variant="outline" className="hidden font-mono sm:inline-flex">
                {core.proxyAddress}
              </Badge>
              <Badge variant={core.proxyMode === 'rule' ? 'info' : 'secondary'}>
                {core.proxyMode === 'rule' ? '规则' : '全局'}
              </Badge>
              {core.running ? (
                <Button
                  variant="destructive"
                  size="sm"
                  disabled={coreBusy !== null || core.busy}
                  onClick={() => setConfirmStop(true)}
                >
                  <Square className="h-3.5 w-3.5" />
                  {coreBusy === 'stop' ? '停止中…' : '停止核心'}
                </Button>
              ) : (
                <Button
                  size="sm"
                  disabled={coreBusy !== null || core.busy || core.state !== 'stopped'}
                  onClick={() => void startCore()}
                >
                  <Play className="h-3.5 w-3.5" />
                  {coreBusy === 'start' ? '启动中…' : '启动核心'}
                </Button>
              )}
              <Button
                variant="outline"
                size="icon"
                onClick={() => void refresh()}
                title="刷新快照"
                disabled={refreshing}
              >
                <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
              </Button>
              <Button
                variant="ghost"
                size="icon"
                className="lg:hidden"
                onClick={() => setTheme(theme === 'dark' ? 'light' : 'dark')}
                title="切换主题"
              >
                {theme === 'dark' ? <Sun className="h-4 w-4" /> : <Moon className="h-4 w-4" />}
              </Button>
            </div>
          </div>
          <div className="scrollbar-thin flex gap-1 overflow-x-auto border-t border-border/50 px-3 py-1.5 lg:hidden">
            {VIEWS.map((item) => (
              <button
                key={item.key}
                type="button"
                onClick={() => changeView(item.key)}
                className={`whitespace-nowrap rounded-[9px] px-3 py-1.5 text-xs transition-colors ${
                  item.key === view
                    ? 'bg-primary/[0.12] font-semibold text-primary'
                    : 'font-medium text-muted-foreground hover:text-foreground'
                }`}
              >
                {item.label}
              </button>
            ))}
          </div>
        </header>

        <main className="mx-auto w-full max-w-[1600px] space-y-6 p-4 sm:p-6 lg:p-8">
          {!connected && (
            <Alert variant="warning">
              <AlertTitle>实时连接已断开</AlertTitle>
              <AlertDescription>
                正在自动重连本地 Web 服务；期间按钮操作仍可执行，页面状态可能稍有延迟。
              </AlertDescription>
            </Alert>
          )}
          {view === 'overview' && (
            <OverviewView
              data={data}
              connected={connected}
              refresh={refresh}
              onNavigate={changeView}
              coreBusy={coreBusy}
              onStartCore={() => void startCore()}
              onStopCore={() => setConfirmStop(true)}
            />
          )}
          {view === 'nodes' && (
            <NodesView data={data} connected={connected} refresh={refresh} onNavigate={changeView} />
          )}
          {view === 'connections' && (
            <ConnectionsView
              data={data}
              connected={connected}
              refresh={refresh}
              onNavigate={changeView}
            />
          )}
          {view === 'subscription' && (
            <SubscriptionView
              data={data}
              connected={connected}
              refresh={refresh}
              onNavigate={changeView}
            />
          )}
          {view === 'core' && (
            <CoreView data={data} connected={connected} refresh={refresh} onNavigate={changeView} />
          )}
        </main>
      </div>

      <ConfirmDialog
        open={confirmStop}
        onOpenChange={setConfirmStop}
        title="停止本地代理？"
        description={
          statusText(data)
        }
        confirmLabel="停止核心"
        destructive
        busy={coreBusy === 'stop'}
        onConfirm={stopCore}
      />
      <Toaster theme={theme} richColors closeButton position="top-right" />
    </div>
  )
}

function statusText(data: DashboardSnapshot) {
  const daemonHosted = data.status.runMode === 'daemon'
  return daemonHosted
    ? '将通知后台守护进程停止核心，并还原系统代理设置。'
    : '将停止当前核心进程并还原系统代理设置；Web 后台服务会继续运行。'
}

function handleEvent(
  name: string,
  payload: any,
  setData: Dispatch<SetStateAction<DashboardSnapshot | null>>,
) {
  switch (name) {
    case 'snapshot':
      setData(payload)
      break
    case 'status':
      setData((prev) => (prev ? { ...prev, status: payload } : prev))
      break
    case 'config':
      setData((prev) => (prev ? { ...prev, config: payload } : prev))
      break
    case 'cores':
      setData((prev) => (prev ? { ...prev, cores: payload } : prev))
      break
    case 'nodes':
      setData((prev) => (prev ? { ...prev, nodes: payload } : prev))
      break
    case 'connections':
      setData((prev) => (prev ? { ...prev, connections: payload } : prev))
      break
    case 'logs':
      setData((prev) => (prev ? { ...prev, logs: payload } : prev))
      break
    case 'traffic':
      setData((prev) => (prev ? { ...prev, traffic: payload } : prev))
      break
    case 'job':
      setData((prev) => {
        if (!prev) return prev
        const index = prev.jobs.findIndex((job) => job.id === payload.id)
        const jobs =
          index >= 0
            ? prev.jobs.map((job, jobIndex) => (jobIndex === index ? payload : job))
            : [...prev.jobs, payload]
        return { ...prev, jobs }
      })
      break
    case 'toast':
      notify(payload.level, payload.message)
      break
    default:
      break
  }
}
