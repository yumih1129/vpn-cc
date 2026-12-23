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
import { ApiError, api, getToken } from '@/lib/api'
import { errorMessage } from '@/lib/format'
import type { Connections, DashboardSnapshot, TrafficSnapshot, ViewKey } from '@/lib/types'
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
  { key: 'connections', label: '连接监控', description: '活动连接与访问日志', icon: Activity },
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
  try {
    const saved = localStorage.getItem('vpn-cc-theme')
    return saved === 'light' ? 'light' : 'dark'
  } catch {
    return 'dark'
  }
}

function notify(level: string, message: string) {
  if (level === 'error') toast.error(message)
  else if (level === 'warning') toast.warning(message)
  else if (level === 'success') toast.success(message)
  else if (level === 'info') toast.info(message)
  else toast(message)
}

function emptyConnections(): Connections {
  return {
    connections: [],
    uploadTotal: 0,
    downloadTotal: 0,
    bytesKnown: false,
    connectionHistory: false,
  }
}

function emptyTraffic(): TrafficSnapshot {
  return { down: 0, up: 0, history: [] }
}

function clearRuntime(data: DashboardSnapshot): DashboardSnapshot {
  return { ...data, connections: emptyConnections(), traffic: emptyTraffic() }
}

function normalizeSnapshot(snapshot: DashboardSnapshot): DashboardSnapshot {
  return snapshot.status.core.state === 'running' ? snapshot : clearRuntime(snapshot)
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
  const [dirtyViews, setDirtyViews] = useState<Set<ViewKey>>(() => new Set())
  const [pendingView, setPendingView] = useState<ViewKey | null>(null)
  const refreshTimer = useRef<number | null>(null)
  const snapshotRequest = useRef(0)
  const snapshotRequestController = useRef<AbortController | null>(null)
  const refreshSequence = useRef(0)
  const stateGeneration = useRef(0)
  const snapshotEvents = useRef<Array<{ name: string; payload: any }> | null>(null)
  const unsubscribeRef = useRef<(() => void) | null>(null)
  const mountedRef = useRef(true)
  const connectedRef = useRef(connected)
  connectedRef.current = connected

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
    }
  }, [])

  useEffect(() => {
    document.documentElement.classList.toggle('dark', theme === 'dark')
    try {
      localStorage.setItem('vpn-cc-theme', theme)
    } catch {
      return
    }
  }, [theme])

  useEffect(() => {
    const onHashChange = () => {
      const next = readView()
      if (next === view) return
      if (dirtyViews.has(view)) {
        window.history.replaceState(
          null,
          '',
          `${window.location.pathname}${window.location.search}#/${view}`,
        )
        setPendingView(next)
        return
      }
      setView(next)
    }
    window.addEventListener('hashchange', onHashChange)
    return () => window.removeEventListener('hashchange', onHashChange)
  }, [dirtyViews, view])

  useEffect(() => {
    if (!dirtyViews.has(view)) return
    const onBeforeUnload = (event: BeforeUnloadEvent) => {
      event.preventDefault()
      event.returnValue = ''
    }
    window.addEventListener('beforeunload', onBeforeUnload)
    return () => window.removeEventListener('beforeunload', onBeforeUnload)
  }, [dirtyViews, view])

  const reportDirty = useCallback((target: ViewKey, dirty: boolean) => {
    setDirtyViews((current) => {
      if (current.has(target) === dirty) return current
      const next = new Set(current)
      if (dirty) next.add(target)
      else next.delete(target)
      return next
    })
  }, [])

  const subscriptionDirtyChange = useCallback(
    (dirty: boolean) => reportDirty('subscription', dirty),
    [reportDirty],
  )
  const coreDirtyChange = useCallback(
    (dirty: boolean) => reportDirty('core', dirty),
    [reportDirty],
  )

  const navigateToView = useCallback((next: ViewKey, replace = false) => {
    setView(next)
    if (readView() === next) return
    const url = `${window.location.pathname}${window.location.search}#/${next}`
    if (replace) window.history.replaceState(null, '', url)
    else window.location.hash = `/${next}`
  }, [])

  const changeView = useCallback(
    (next: ViewKey) => {
      if (next === view) return
      if (dirtyViews.has(view)) {
        setPendingView(next)
        return
      }
      navigateToView(next)
    },
    [dirtyViews, navigateToView, view],
  )

  const confirmViewChange = () => {
    if (!pendingView) return
    const next = pendingView
    setPendingView(null)
    setDirtyViews(new Set<ViewKey>())
    navigateToView(next, true)
  }

  const invalidateSnapshotRequest = useCallback(() => {
    snapshotRequest.current += 1
    refreshSequence.current += 1
    snapshotEvents.current = null
    snapshotRequestController.current?.abort()
    snapshotRequestController.current = null
    setRefreshing(false)
  }, [])

  const refresh = useCallback(async () => {
    const refreshId = ++refreshSequence.current
    const requestId = ++snapshotRequest.current
    const generation = stateGeneration.current
    snapshotRequestController.current?.abort()
    const controller = new AbortController()
    snapshotRequestController.current = controller
    snapshotEvents.current = []
    setRefreshing(true)
    try {
      const snapshot = await api.snapshot(controller.signal)
      if (
        !mountedRef.current ||
        requestId !== snapshotRequest.current ||
        generation !== stateGeneration.current
      ) {
        return
      }
      setData(normalizeSnapshot(snapshot))
      const queuedEvents = snapshotEvents.current
      snapshotEvents.current = null
      if (queuedEvents) {
        for (const event of queuedEvents) handleEvent(event.name, event.payload, setData)
      }
      setFatal(null)
    } catch (error) {
      if (
        !mountedRef.current ||
        requestId !== snapshotRequest.current ||
        generation !== stateGeneration.current
      ) {
        return
      }
      snapshotEvents.current = null
      if (error instanceof ApiError && error.status === 401) {
        unsubscribeRef.current?.()
        setConnected(false)
        setFatal(error.message)
        setData(null)
      } else {
        toast.error(errorMessage(error))
      }
    } finally {
      if (snapshotRequestController.current === controller) {
        snapshotRequestController.current = null
      }
      if (mountedRef.current && refreshId === refreshSequence.current) setRefreshing(false)
    }
  }, [])

  useEffect(() => {
    let disposed = false
    let unsubscribe: (() => void) | null = null

    async function bootstrap() {
      try {
        if (!getToken()) {
          setFatal('缺少访问令牌，请通过 vpn-cc web 或 vpn-cc web status 获取带令牌的访问地址。')
          return
        }
        const snapshot = await api.snapshot()
        if (disposed) return
        setData(normalizeSnapshot(snapshot))
        setFatal(null)
        unsubscribe = subscribeEvents(
          (name, payload) => {
            if (disposed) return
            if (name === 'snapshot') {
              stateGeneration.current += 1
              invalidateSnapshotRequest()
            } else if (name !== 'toast' && snapshotEvents.current) {
              snapshotEvents.current.push({ name, payload })
            }
            handleEvent(name, payload, setData)
          },
          (value) => {
            if (disposed) return
            if (value) {
              stateGeneration.current += 1
              invalidateSnapshotRequest()
            }
            setConnected(value)
          },
          (message) => {
            if (disposed) return
            stateGeneration.current += 1
            invalidateSnapshotRequest()
            unsubscribeRef.current?.()
            setConnected(false)
            setData(null)
            setFatal(message)
          },
        )
        unsubscribeRef.current = unsubscribe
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
      stateGeneration.current += 1
      invalidateSnapshotRequest()
      unsubscribe?.()
      unsubscribeRef.current = null
      if (refreshTimer.current) window.clearTimeout(refreshTimer.current)
    }
  }, [invalidateSnapshotRequest])

  useEffect(() => {
    if (refreshTimer.current) window.clearTimeout(refreshTimer.current)
    refreshTimer.current = null
    if (!connected) return
    refreshTimer.current = window.setTimeout(() => void refresh(), 300)
  }, [connected, refresh])

  const startCore = useCallback(async () => {
    stateGeneration.current += 1
    invalidateSnapshotRequest()
    setCoreBusy('start')
    let unauthorized = false
    try {
      const result = await api.startCore()
      if (!connectedRef.current && result?.message) toast.success(result.message)
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        unauthorized = true
        invalidateSnapshotRequest()
        unsubscribeRef.current?.()
        setConnected(false)
        setFatal(error.message)
        setData(null)
      } else {
        toast.error(errorMessage(error))
      }
    } finally {
      setCoreBusy(null)
      if (!unauthorized) void refresh()
    }
  }, [invalidateSnapshotRequest, refresh])

  const stopCore = useCallback(async () => {
    stateGeneration.current += 1
    invalidateSnapshotRequest()
    setData((prev) => (prev ? clearRuntime(prev) : prev))
    setCoreBusy('stop')
    let unauthorized = false
    try {
      const result = await api.stopCore()
      setConfirmStop(false)
      if (!connectedRef.current) {
        if (result?.ok === false || result?.proxyRestored === false) {
          const fallback =
            result?.state === 'stopped'
              ? '核心已停止，但系统代理未还原，请手动检查系统代理设置'
              : '操作未完全成功，请检查服务状态'
          toast.warning(result.message ?? fallback)
        } else if (result?.message) {
          toast.success(result.message)
        }
      }
    } catch (error) {
      if (error instanceof ApiError && error.status === 401) {
        unauthorized = true
        invalidateSnapshotRequest()
        unsubscribeRef.current?.()
        setConnected(false)
        setFatal(error.message)
        setData(null)
      } else {
        toast.error(errorMessage(error))
      }
    } finally {
      setCoreBusy(null)
      if (!unauthorized) void refresh()
    }
  }, [invalidateSnapshotRequest, refresh])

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
              onDirtyChange={subscriptionDirtyChange}
            />
          )}
          {view === 'core' && (
            <CoreView
              data={data}
              connected={connected}
              refresh={refresh}
              onNavigate={changeView}
              onDirtyChange={coreDirtyChange}
            />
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
      <ConfirmDialog
        open={pendingView !== null}
        onOpenChange={(open) => {
          if (!open) setPendingView(null)
        }}
        title="放弃未保存修改？"
        description="当前视图仍有未保存的修改，切换后将丢失这些修改。"
        confirmLabel="放弃并切换"
        destructive
        onConfirm={confirmViewChange}
      />
      <Toaster theme={theme} richColors closeButton position="top-right" />
    </div>
  )
}

function subscribeEvents(
  onEvent: (event: string, data: any) => void,
  onConnectionChange: (connected: boolean) => void,
  onUnauthorized?: (message: string) => void,
) {
  let stopped = false
  let authFailed = false
  let retryDelay = 1000
  let connectionGeneration = 0
  let controller: AbortController | null = null
  let retryTimer: number | null = null

  const scheduleReconnect = () => {
    if (stopped || authFailed || retryTimer !== null) return
    retryTimer = window.setTimeout(() => {
      retryTimer = null
      void connect()
    }, retryDelay)
    retryDelay = Math.min(retryDelay * 2, 15000)
  }

  const failAuthorization = (message: string, generation: number) => {
    if (authFailed || stopped || generation !== connectionGeneration) return
    authFailed = true
    controller?.abort()
    onConnectionChange(false)
    onUnauthorized?.(message)
  }

  const connect = async () => {
    if (stopped || authFailed) return
    controller?.abort()
    const generation = ++connectionGeneration
    const connectionController = new AbortController()
    controller = connectionController
    try {
      const response = await fetch('/api/v1/events', {
        headers: {
          Accept: 'text/event-stream',
          'X-VPN-CC-Token': getToken(),
        },
        signal: connectionController.signal,
        cache: 'no-store',
      })
      if (generation !== connectionGeneration) return
      if (response.status === 401) {
        let message = '访问令牌无效或已过期，请通过 vpn-cc web 命令重新打开控制台'
        try {
          const data = await response.json()
          if (data?.error?.message) message = data.error.message
        } catch {}
        failAuthorization(message, generation)
        return
      }
      if (!response.ok) {
        let message = `请求失败（HTTP ${response.status}）`
        let code: number | undefined
        try {
          const data = await response.json()
          message = data?.error?.message ?? data?.message ?? message
          code = data?.error?.code
        } catch {}
        throw new ApiError(message, response.status, code)
      }
      if (!response.body) {
        throw new ApiError('当前浏览器不支持流式状态推送', 0)
      }
      onConnectionChange(true)
      let receivedEvent = false
      await consumeEventStream(response.body, (name, payload) => {
        if (generation !== connectionGeneration) return
        receivedEvent = true
        onEvent(name, payload)
      })
      if (generation !== connectionGeneration) return
      if (receivedEvent) retryDelay = 1000
      if (!stopped && !authFailed) {
        onConnectionChange(false)
        scheduleReconnect()
      }
    } catch {
      if (stopped || authFailed || generation !== connectionGeneration) return
      onConnectionChange(false)
      scheduleReconnect()
    } finally {
      if (controller === connectionController) controller = null
    }
  }

  void connect()
  return () => {
    stopped = true
    connectionGeneration += 1
    controller?.abort()
    if (retryTimer !== null) window.clearTimeout(retryTimer)
  }
}

async function consumeEventStream(
  body: ReadableStream<Uint8Array>,
  onEvent: (event: string, data: any) => void,
) {
  const reader = body.getReader()
  const decoder = new TextDecoder()
  let buffer = ''
  let eventName = 'message'
  let data: string[] = []

  const dispatch = () => {
    if (data.length === 0) {
      eventName = 'message'
      return
    }
    const name = eventName || 'message'
    const payload = data.join('\n')
    data = []
    eventName = 'message'
    try {
      onEvent(name, JSON.parse(payload))
    } catch {}
  }

  const processLine = (line: string) => {
    if (line === '') {
      dispatch()
      return
    }
    if (line.startsWith(':')) return
    const colon = line.indexOf(':')
    const field = colon === -1 ? line : line.slice(0, colon)
    let value = colon === -1 ? '' : line.slice(colon + 1)
    if (value.startsWith(' ')) value = value.slice(1)
    if (field === 'data') data.push(value)
    else if (field === 'event') eventName = value || 'message'
  }

  const drainLines = () => {
    while (true) {
      let index = -1
      let width = 0
      for (let position = 0; position < buffer.length; position += 1) {
        if (buffer[position] === '\n') {
          index = position
          width = 1
          break
        }
        if (buffer[position] === '\r') {
          if (position + 1 === buffer.length) return
          index = position
          width = buffer[position + 1] === '\n' ? 2 : 1
          break
        }
      }
      if (index < 0) return
      const line = buffer.slice(0, index)
      buffer = buffer.slice(index + width)
      processLine(line)
    }
  }

  try {
    while (true) {
      const { done, value } = await reader.read()
      if (done) break
      buffer += decoder.decode(value, { stream: true })
      drainLines()
    }
    buffer += decoder.decode()
    if (buffer.endsWith('\r')) {
      processLine(buffer.slice(0, -1))
      buffer = ''
    } else if (buffer) {
      processLine(buffer)
    }
    dispatch()
  } finally {
    reader.releaseLock()
  }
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
      setData(normalizeSnapshot(payload))
      break
    case 'status':
      setData((prev) => (prev ? normalizeSnapshot({ ...prev, status: payload }) : prev))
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
      setData((prev) => {
        if (!prev) return prev
        if (prev.status.core.state !== 'running') return clearRuntime(prev)
        return { ...prev, connections: payload }
      })
      break
    case 'logs':
      setData((prev) => (prev ? { ...prev, logs: payload } : prev))
      break
    case 'traffic':
      setData((prev) => {
        if (!prev) return prev
        if (prev.status.core.state !== 'running') return clearRuntime(prev)
        return { ...prev, traffic: payload }
      })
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
