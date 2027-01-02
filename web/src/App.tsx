import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import type { Dispatch, SetStateAction } from 'react'
import {
  Activity,
  Check,
  CircleAlert,
  Copy,
  Cpu,
  Globe2,
  LayoutDashboard,
  LogOut,
  Play,
  RadioTower,
  RefreshCw,
  ShieldCheck,
  Square,
  Terminal,
  Timer,
} from 'lucide-react'
import { Toaster } from '@/components/ui/toast'
import { AppSidebar } from '@/components/app-sidebar'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { GeoStatusToast } from '@/components/geo-status-toast'
import { Alert, AlertDescription, AlertTitle } from '@/components/ui/alert'
import {
  Breadcrumb,
  BreadcrumbItem,
  BreadcrumbList,
  BreadcrumbPage,
  BreadcrumbSeparator,
} from '@/components/ui/breadcrumb'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from '@/components/ui/card'
import { SidebarInset, SidebarProvider } from '@/components/ui/sidebar'
import { Skeleton } from '@/components/ui/skeleton'
import { ApiError, api, getToken } from '@/lib/api'
import { errorMessage } from '@/lib/format'
import { toast } from '@/lib/toast'
import type { Connections, DashboardSnapshot, TrafficSnapshot, ViewKey } from '@/lib/types'
import { ConnectionsView } from '@/views/ConnectionsView'
import { CoreView } from '@/views/CoreView'
import { NodesView } from '@/views/NodesView'
import { OverviewView } from '@/views/OverviewView'
import { SubscriptionView } from '@/views/SubscriptionView'

type ViewItem = {
  key: ViewKey
  label: string
  description: string
  icon: typeof LayoutDashboard
}

const VIEW_GROUPS: Array<{ label: string; items: ViewItem[] }> = [
  {
    label: '运行',
    items: [
      { key: 'overview', label: '运行总览', description: '核心状态、实时流量与日志', icon: LayoutDashboard },
      { key: 'nodes', label: '代理节点', description: '搜索、筛选、测速与切换出口', icon: Globe2 },
      { key: 'connections', label: '连接监控', description: '活动连接与访问日志', icon: Activity },
    ],
  },
  {
    label: '配置',
    items: [
      { key: 'subscription', label: '订阅管理', description: '订阅、代理模式、分流规则', icon: RadioTower },
      { key: 'core', label: '核心管理', description: '核心、Geo 数据与 CDN 镜像', icon: Cpu },
    ],
  },
]

const VIEWS = VIEW_GROUPS.flatMap((group) => group.items)

const VIEW_KEYS = VIEWS.map((item) => item.key)

function readView(): ViewKey {
  const raw = window.location.hash.replace(/^#\/?/, '')
  return VIEW_KEYS.includes(raw as ViewKey) ? (raw as ViewKey) : 'overview'
}

type Theme = 'dark' | 'light'

function readSystemTheme(): Theme {
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light'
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
  const normalized = snapshot.status.core.state === 'running' ? snapshot : clearRuntime(snapshot)
  return { ...normalized, nodeTestRevision: normalized.nodeTestRevision ?? 0 }
}

export default function App() {
  const [data, setData] = useState<DashboardSnapshot | null>(null)
  const [loading, setLoading] = useState(true)
  const [fatal, setFatal] = useState<string | null>(null)
  const [connected, setConnected] = useState(false)
  const [view, setView] = useState<ViewKey>(() => readView())
  const [theme, setTheme] = useState<Theme>(() => readSystemTheme())
  const [coreBusy, setCoreBusy] = useState<string | null>(null)
  const [confirmStop, setConfirmStop] = useState(false)
  const [confirmExit, setConfirmExit] = useState(false)
  const [refreshing, setRefreshing] = useState(false)
  const [exiting, setExiting] = useState(false)
  const [exitNotice, setExitNotice] = useState<string | null>(null)
  const [exitCountdown, setExitCountdown] = useState(3)
  const [exitCloseBlocked, setExitCloseBlocked] = useState(false)
  const [exitTimedOut, setExitTimedOut] = useState(false)
  const [commandCopied, setCommandCopied] = useState(false)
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
  const hasConnectedRef = useRef(false)
  const wasConnectedRef = useRef(false)
  const exitWaitAbort = useRef<AbortController | null>(null)
  const exitWaitStarted = useRef(false)
  connectedRef.current = connected

  useEffect(() => {
    mountedRef.current = true
    return () => {
      mountedRef.current = false
      exitWaitAbort.current?.abort()
      exitWaitAbort.current = null
    }
  }, [])

  useEffect(() => {
    const media = window.matchMedia('(prefers-color-scheme: dark)')
    const applyTheme = () => {
      const next: Theme = media.matches ? 'dark' : 'light'
      setTheme(next)
      document.documentElement.classList.toggle('dark', next === 'dark')
    }
    applyTheme()
    media.addEventListener('change', applyTheme)
    return () => media.removeEventListener('change', applyTheme)
  }, [])

  useEffect(() => {
    if (connected) {
      if (hasConnectedRef.current && !wasConnectedRef.current) {
        toast.success('实时连接已恢复')
      }
      hasConnectedRef.current = true
    } else if (hasConnectedRef.current) {
      toast.warning('实时连接已断开', {
        description: '正在自动重连本地 Web 服务，页面状态可能稍有延迟。',
      })
    }
    wasConnectedRef.current = connected
  }, [connected])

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

  useEffect(() => {
    const onMenuKeyDown = (event: KeyboardEvent) => {
      if (event.repeat || event.ctrlKey || event.metaKey || event.altKey) return
      if (confirmStop || confirmExit || pendingView !== null) return
      const target = event.target as HTMLElement | null
      if (target?.closest('input, textarea, select, [contenteditable="true"]')) return
      if (/^[1-5]$/.test(event.key)) {
        event.preventDefault()
        const item = VIEWS[Number(event.key) - 1]
        if (item) changeView(item.key)
        return
      }
      if (event.key === 'Tab') {
        if (target?.closest('button, a, [role="button"], [role="menuitem"]')) return
        event.preventDefault()
        const index = VIEWS.findIndex((item) => item.key === view)
        const delta = event.shiftKey ? -1 : 1
        const next = VIEWS[(index + delta + VIEWS.length) % VIEWS.length]
        if (next) changeView(next.key)
      }
    }
    window.addEventListener('keydown', onMenuKeyDown)
    return () => window.removeEventListener('keydown', onMenuKeyDown)
  }, [changeView, confirmExit, confirmStop, pendingView, view])

  const invalidateSnapshotRequest = useCallback(() => {
    snapshotRequest.current += 1
    refreshSequence.current += 1
    snapshotEvents.current = null
    snapshotRequestController.current?.abort()
    snapshotRequestController.current = null
    setRefreshing(false)
  }, [])

  const finishExit = useCallback(
    (message: string) => {
      exitWaitAbort.current = null
      invalidateSnapshotRequest()
      unsubscribeRef.current?.()
      unsubscribeRef.current = null
      if (refreshTimer.current) {
        window.clearTimeout(refreshTimer.current)
        refreshTimer.current = null
      }
      hasConnectedRef.current = false
      wasConnectedRef.current = false
      setConnected(false)
      setExiting(false)
      setConfirmExit(false)
      setExitCloseBlocked(false)
      setExitTimedOut(false)
      setExitCountdown(3)
      setCommandCopied(false)
      setExitNotice(message)
    },
    [invalidateSnapshotRequest],
  )

  const beginExitWait = useCallback(
    (message: string, confirmExit = false) => {
      if (exitWaitStarted.current) return
      exitWaitStarted.current = true
      unsubscribeRef.current?.()
      unsubscribeRef.current = null
      invalidateSnapshotRequest()
      if (refreshTimer.current) {
        window.clearTimeout(refreshTimer.current)
        refreshTimer.current = null
      }
      hasConnectedRef.current = false
      wasConnectedRef.current = false
      setConnected(false)
      const abort = new AbortController()
      exitWaitAbort.current = abort
      let needConfirm = confirmExit
      const startedAt = Date.now()
      const waitForStopped = async () => {
        while (!abort.signal.aborted) {
          if (Date.now() - startedAt >= 30_000) {
            abort.abort()
            if (exitWaitAbort.current === abort) exitWaitAbort.current = null
            setExiting(false)
            setExitCloseBlocked(false)
            setExitTimedOut(true)
            setExitCountdown(0)
            setExitNotice('等待 Web 服务退出超时，请检查终端或日志，必要时执行 vpn-cc web stop')
            return
          }
          if (needConfirm) {
            const confirmed = await Promise.race([
              api.confirmExitWeb().then(
                () => true,
                () => false,
              ),
              new Promise<boolean>((resolve) => {
                window.setTimeout(() => resolve(false), 2000)
              }),
            ])
            if (confirmed) needConfirm = false
          }
          const probe = new AbortController()
          let timedOut = false
          const timer = window.setTimeout(() => {
            timedOut = true
            probe.abort()
          }, 800)
          let stopped = false
          try {
            await fetch('/api/v1/health', {
              headers: { 'X-VPN-CC-Token': getToken() },
              cache: 'no-store',
              signal: probe.signal,
            })
          } catch {
            if (!timedOut && !abort.signal.aborted) stopped = true
          } finally {
            window.clearTimeout(timer)
          }
          if (stopped) {
            if (!abort.signal.aborted) finishExit(message)
            return
          }
          await new Promise((resolve) => window.setTimeout(resolve, 150))
        }
      }
      void waitForStopped()
    },
    [finishExit, invalidateSnapshotRequest],
  )

  useEffect(() => {
    if (!exitNotice || exitTimedOut) return
    let remaining = 3
    let timer = 0
    const tick = () => {
      if (remaining > 1) {
        remaining -= 1
        setExitCountdown(remaining)
        timer = window.setTimeout(tick, 1000)
        return
      }
      setExitCountdown(0)
      window.close()
      window.setTimeout(() => {
        if (mountedRef.current && !window.closed) setExitCloseBlocked(true)
      }, 250)
    }
    setExitCountdown(remaining)
    setExitCloseBlocked(false)
    timer = window.setTimeout(tick, 1000)
    return () => window.clearTimeout(timer)
  }, [exitNotice, exitTimedOut])

  const refresh = useCallback(async (options?: { silent?: boolean }) => {
    const silent = options?.silent === true
    const refreshId = ++refreshSequence.current
    const requestId = ++snapshotRequest.current
    const generation = stateGeneration.current
    snapshotRequestController.current?.abort()
    const controller = new AbortController()
    snapshotRequestController.current = controller
    snapshotEvents.current = []
    if (!silent) setRefreshing(true)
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
        if (!import.meta.env.DEV && !getToken()) {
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
            if (name === 'exit') {
              beginExitWait(
                typeof payload?.message === 'string' && payload.message
                  ? payload.message
                  : 'Web 服务已退出',
              )
              return
            }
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
  }, [beginExitWait, invalidateSnapshotRequest])

  useEffect(() => {
    if (refreshTimer.current) window.clearTimeout(refreshTimer.current)
    refreshTimer.current = null
    if (!connected) return
    refreshTimer.current = window.setTimeout(() => void refresh({ silent: true }), 300)
  }, [connected, refresh])

  const startCore = useCallback(async () => {
    stateGeneration.current += 1
    invalidateSnapshotRequest()
    setCoreBusy('start')
    let unauthorized = false
    try {
      const result = await api.startCore()
      if (result?.alreadyRunning) {
        toast.info(result.message ?? '核心已在运行')
      } else if (!connectedRef.current && result?.message) {
        toast.success(result.message)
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
      if (!unauthorized) void refresh({ silent: true })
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
      if (result?.coreStopped === false) {
        toast.error(result.message ?? '核心停止失败：核心进程仍在运行')
      } else if (result?.ok === false || result?.proxyRestored === false) {
        toast.warning(result.message ?? '核心已停止，但系统代理未还原，请手动检查系统代理设置')
      } else if (!connectedRef.current && result?.message) {
        toast.success(result.message)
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
      if (!unauthorized) void refresh({ silent: true })
    }
  }, [invalidateSnapshotRequest, refresh])

  const confirmStopCore = useCallback(async () => {
    await stopCore()
    setConfirmStop(false)
  }, [stopCore])

  const exitWeb = useCallback(async () => {
    setExiting(true)
    try {
      const result = await api.exitWeb()
      toast.success(result.message ?? '隧道网络配置已还原，核心已停止，Web 服务正在退出')
      beginExitWait('Web 服务已退出', true)
      return true
    } catch (error) {
      setExiting(false)
      if (error instanceof ApiError && error.status === 401) {
        invalidateSnapshotRequest()
        unsubscribeRef.current?.()
        setConnected(false)
        setFatal(error.message)
        setData(null)
      } else {
        toast.error(errorMessage(error))
      }
      return false
    }
  }, [beginExitWait, invalidateSnapshotRequest])

  const confirmExitAction = useCallback(async () => {
    const succeeded = await exitWeb()
    if (succeeded) setConfirmExit(false)
  }, [exitWeb])

  const currentView = useMemo(
    () => VIEWS.find((item) => item.key === view) ?? VIEWS[0],
    [view],
  )
  const currentGroup = useMemo(
    () =>
      VIEW_GROUPS.find((group) => group.items.some((item) => item.key === view)) ??
      VIEW_GROUPS[0],
    [view],
  )
  const CurrentViewIcon = currentView.icon

  const exitProgress =
    exitCloseBlocked || exitTimedOut
      ? 0
      : Math.max(0, Math.min(100, ((3 - exitCountdown) / 3) * 100))

  const copyStartCommand = async () => {
    const command = 'vpn-cc web'
    try {
      if (navigator.clipboard?.writeText && window.isSecureContext) {
        await navigator.clipboard.writeText(command)
      } else {
        const textarea = document.createElement('textarea')
        textarea.value = command
        textarea.setAttribute('readonly', '')
        textarea.style.position = 'fixed'
        textarea.style.opacity = '0'
        document.body.appendChild(textarea)
        textarea.select()
        const copied = document.execCommand('copy')
        textarea.remove()
        if (!copied) throw new Error('copy failed')
      }
      setCommandCopied(true)
      toast.success('已复制启动命令')
    } catch {
      toast.error('复制失败，请手动选择命令')
    }
  }

  if (exitNotice) {
    const isIconLaunch = data?.status.web?.launchSource === 'icon'
    return (
      <div className="flex min-h-dvh min-h-screen items-center justify-center bg-background px-4 py-8">
        <div className="w-full max-w-[430px] rounded-[26px] border border-border/70 bg-card px-6 py-7 shadow-lg shadow-black/[0.04] sm:px-8 dark:shadow-black/25">
          <div className="flex flex-col items-center text-center">
            <div
              className={
                exitCloseBlocked || exitTimedOut
                  ? 'flex h-12 w-12 items-center justify-center rounded-2xl bg-amber-500/10 text-amber-600 ring-1 ring-amber-500/20 dark:text-amber-400'
                  : 'flex h-12 w-12 items-center justify-center rounded-2xl bg-emerald-500/10 text-emerald-600 ring-1 ring-emerald-500/15 dark:text-emerald-400'
              }
            >
              {exitCloseBlocked || exitTimedOut ? (
                <CircleAlert className="h-5 w-5" />
              ) : (
                <LogOut className="h-5 w-5" />
              )}
            </div>
            <h1 className="mt-4 text-base font-semibold tracking-tight">
              {exitTimedOut ? 'Web 服务退出超时' : 'Web 控制台已退出'}
            </h1>
            <p className="mt-1.5 text-sm text-muted-foreground">{exitNotice}</p>
          </div>

          <div className="mt-7">
            {exitTimedOut ? (
              <div className="flex items-start gap-2.5 text-sm">
                <CircleAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <div>
                  <p className="font-medium text-amber-700 dark:text-amber-300">
                    Web 服务未在预期时间内退出
                  </p>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    请检查终端或日志，必要时执行 vpn-cc web stop 后刷新页面
                  </p>
                </div>
              </div>
            ) : exitCloseBlocked ? (
              <div className="flex items-start gap-2.5 text-sm">
                <CircleAlert className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
                <div>
                  <p className="font-medium text-amber-700 dark:text-amber-300">
                    浏览器阻止了自动关闭
                  </p>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    请手动关闭此页签
                  </p>
                </div>
              </div>
            ) : (
              <div>
                <div className="flex items-center justify-between gap-3 text-sm">
                  <span className="flex items-center gap-2 text-muted-foreground">
                    <Timer className="h-4 w-4" />
                    {exitCountdown > 0
                      ? `将在 ${exitCountdown} 秒后自动关闭页签`
                      : '正在关闭此页签…'}
                  </span>
                  {exitCountdown > 0 && (
                    <span className="font-mono text-xs tabular-nums text-muted-foreground">
                      {exitCountdown}s
                    </span>
                  )}
                </div>
                <div className="mt-2.5 h-1.5 overflow-hidden rounded-full bg-muted">
                  <div
                    className="h-full rounded-full bg-primary transition-[width] duration-300 ease-linear"
                    style={{ width: `${exitProgress}%` }}
                  />
                </div>
              </div>
            )}
          </div>

          {!isIconLaunch && (
            <>
              <div className="my-6 border-t border-border/60" />

              <div className="flex items-center gap-2 rounded-xl border border-border/70 bg-muted/35 px-3.5 py-2.5">
                <Terminal className="h-4 w-4 shrink-0 text-muted-foreground" />
                <span className="shrink-0 text-xs text-muted-foreground">
                  重新启动
                </span>
                <code className="min-w-0 flex-1 truncate font-mono text-sm text-foreground">
                  vpn-cc web
                </code>
                <Button
                  variant="ghost"
                  size="sm"
                  className="-mr-1 h-7 shrink-0 px-2 text-xs"
                  aria-label="复制启动命令"
                  title="复制启动命令"
                  onClick={() => void copyStartCommand()}
                >
                  {commandCopied ? (
                    <Check className="h-3.5 w-3.5" />
                  ) : (
                    <Copy className="h-3.5 w-3.5" />
                  )}
                  {commandCopied ? '已复制' : '复制'}
                </Button>
              </div>
            </>
          )}

          <p className="mt-5 text-center text-xs text-muted-foreground">
            也可以手动关闭此页签
          </p>
        </div>
        <Toaster />
      </div>
    )
  }

  if (loading) {
    return (
      <div className="min-h-screen bg-background p-6 lg:p-8">
        <div className="mx-auto max-w-[1280px] space-y-6">
          <div className="flex items-center justify-between">
            <Skeleton className="h-10 w-56" />
            <Skeleton className="h-9 w-40 rounded-lg" />
          </div>
          <div className="grid gap-5 sm:grid-cols-2 xl:grid-cols-4">
            {Array.from({ length: 4 }).map((_, index) => (
              <Skeleton key={index} className="h-44" />
            ))}
          </div>
          <Skeleton className="h-80" />
          <Skeleton className="h-52" />
        </div>
        <Toaster />
      </div>
    )
  }

  if (!data) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-background p-6">
        <Card className="w-full max-w-lg gap-0 [--card-spacing:--spacing(4)]">
          <CardHeader className="p-6 pb-4">
            <div className="mb-3 flex h-11 w-11 items-center justify-center rounded-xl bg-primary text-primary-foreground">
              <ShieldCheck className="h-5 w-5" />
            </div>
            <CardTitle>VPN-CC Web 控制台</CardTitle>
            <CardDescription className="text-xs">无法加载控制台状态</CardDescription>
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
        <Toaster />
      </div>
    )
  }

  const core = data.status.core
  const stopConfirmCopy =
    data.status.runMode === 'daemon'
      ? {
          title: '停止后台服务',
          description:
            '确认停止后台托管的代理服务？停止后将结束后台守护进程、还原系统代理设置并中断当前活动连接。',
          confirmLabel: '确认停止',
        }
      : {
          title: '停止核心服务',
          description: '确认停止本地代理服务？停止后将还原系统代理设置并中断当前活动连接。',
          confirmLabel: '确认停止',
        }

  return (
    <SidebarProvider>
      <AppSidebar
        groups={VIEW_GROUPS}
        view={view}
        onNavigate={changeView}
        core={core}
        captureMode={data.config.captureMode}
        captureModeLabel={
          data.config.captureModeLabel ||
          (data.config.captureMode === 'tun' ? 'TUN 模式' : '系统代理')
        }
        proxyModeLabel={
          data.config.proxyModeLabel ||
          (core.proxyMode === 'rule' ? '规则模式' : '全局模式')
        }
      />
      <SidebarInset className="h-svh overflow-hidden">
        <div className="flex h-full min-h-0 min-w-0 flex-col">
        <header className="shrink-0 sticky top-0 z-30 border-b border-border bg-background">
          <div className="flex h-16 items-center gap-3 px-6">
            <Breadcrumb className="min-w-0">
              <BreadcrumbList>
                <BreadcrumbItem>
                  <span>{currentGroup.label}</span>
                </BreadcrumbItem>
                <BreadcrumbSeparator />
                <BreadcrumbItem>
                  <BreadcrumbPage className="flex items-center gap-2 font-medium">
                    <CurrentViewIcon className="size-4 text-muted-foreground" />
                    {currentView.label}
                  </BreadcrumbPage>
                </BreadcrumbItem>
              </BreadcrumbList>
            </Breadcrumb>
            <div className="ml-auto flex shrink-0 items-center gap-2">
              <Button
                variant="outline"
                size="icon"
                onClick={() => void refresh()}
                aria-label="刷新"
                disabled={refreshing || exiting}
              >
                <RefreshCw className={`h-4 w-4 ${refreshing ? 'animate-spin' : ''}`} />
              </Button>
              {core.running ? (
                <Button
                  variant="destructive"
                  disabled={
                    exiting || coreBusy !== null || core.busy || core.state !== 'running'
                  }
                  onClick={() => setConfirmStop(true)}
                  aria-label="停止"
                >
                  <Square className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">
                    {coreBusy === 'stop' ? '停止中…' : '停止'}
                  </span>
                </Button>
              ) : (
                <Button
                  disabled={
                    exiting || coreBusy !== null || core.busy || core.state !== 'stopped'
                  }
                  onClick={() => void startCore()}
                  aria-label="启动"
                >
                  <Play className="h-3.5 w-3.5" />
                  <span className="hidden sm:inline">
                    {coreBusy === 'start' ? '启动中…' : '启动'}
                  </span>
                </Button>
              )}
              <Button
                variant="destructive"
                disabled={exiting}
                onClick={() => setConfirmExit(true)}
                aria-label="退出"
              >
                <LogOut className="h-3.5 w-3.5" />
                <span className="hidden sm:inline">
                  {exiting ? '退出中…' : '退出'}
                </span>
              </Button>
            </div>
          </div>
        </header>
        <nav
          aria-label="主导航"
          className="flex shrink-0 gap-1 overflow-x-auto border-b border-border bg-background px-3 py-1.5 lg:hidden"
        >
          {VIEWS.map((item) => (
            <button
              key={item.key}
              type="button"
              onClick={() => changeView(item.key)}
              className={`whitespace-nowrap rounded-md px-3 py-1.5 text-xs transition-colors ${
                item.key === view
                  ? 'bg-accent font-semibold text-accent-foreground'
                  : 'font-medium text-muted-foreground hover:bg-accent/60 hover:text-accent-foreground'
              }`}
            >
              {item.label}
            </button>
          ))}
        </nav>

        <div
          className={`min-h-0 w-full flex-1 p-6 ${
            ['overview', 'nodes', 'connections'].includes(view)
              ? 'overflow-hidden'
              : 'overflow-auto'
          }`}
        >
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
            <NodesView
              data={data}
              connected={connected}
              refresh={refresh}
              onNavigate={changeView}
              coreBusy={coreBusy}
              onStartCore={() => void startCore()}
              onStopCore={() => setConfirmStop(true)}
            />
          )}
          {view === 'connections' && (
            <ConnectionsView
              data={data}
              connected={connected}
              refresh={refresh}
              onNavigate={changeView}
              coreBusy={coreBusy}
              onStartCore={() => void startCore()}
              onStopCore={() => setConfirmStop(true)}
            />
          )}
          {view === 'subscription' && (
            <SubscriptionView
              data={data}
              connected={connected}
              refresh={refresh}
              onNavigate={changeView}
              onDirtyChange={subscriptionDirtyChange}
              coreBusy={coreBusy}
              onStartCore={() => void startCore()}
              onStopCore={() => setConfirmStop(true)}
            />
          )}
          {view === 'core' && (
            <CoreView
              data={data}
              connected={connected}
              refresh={refresh}
              onNavigate={changeView}
              onDirtyChange={coreDirtyChange}
              coreBusy={coreBusy}
              onStartCore={() => void startCore()}
              onStopCore={() => setConfirmStop(true)}
            />
          )}
        </div>
        </div>
      </SidebarInset>

      <ConfirmDialog
        open={confirmStop}
        onOpenChange={setConfirmStop}
        title={stopConfirmCopy.title}
        description={stopConfirmCopy.description}
        confirmLabel={stopConfirmCopy.confirmLabel}
        destructive
        busy={coreBusy === 'stop'}
        className="sm:w-[560px] sm:max-w-none"
        initialFocus={false}
        onConfirm={confirmStopCore}
      />
      <ConfirmDialog
        open={confirmExit}
        onOpenChange={setConfirmExit}
        title="退出 Web 控制台"
        description="确认退出 Web 控制台？退出后将停止正在运行的核心服务并关闭 Web 进程。"
        confirmLabel="确认退出"
        destructive
        busy={exiting}
        className="sm:w-[560px] sm:max-w-none"
        initialFocus={false}
        onConfirm={confirmExitAction}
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
        className="sm:w-[560px] sm:max-w-none"
        initialFocus={false}
        onConfirm={confirmViewChange}
      />
      <GeoStatusToast geo={data.status.geo} view={view} />
      <Toaster />
    </SidebarProvider>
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
    case 'delay-progress':
      setData((prev) =>
        prev
          ? {
              ...prev,
              config: { ...prev.config, delayTestProgress: payload },
            }
          : prev,
      )
      break
    case 'cores':
      setData((prev) => (prev ? { ...prev, cores: payload } : prev))
      break
    case 'nodes':
      setData((prev) => (prev ? { ...prev, nodes: payload } : prev))
      break
    case 'node-tested':
      setData((prev) =>
        prev
          ? { ...prev, nodeTestRevision: (prev.nodeTestRevision ?? 0) + 1 }
          : prev,
      )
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
