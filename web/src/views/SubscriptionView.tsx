import { useEffect, useRef, useState } from 'react'
import {
  ArrowRightLeft,
  Check,
  Circle,
  CircleCheck,
  Gauge,
  Globe,
  ListFilter,
  Minus,
  Pencil,
  Plus,
  RefreshCw,
  RotateCcw,
  Route,
  Rss,
  Save,
  Trash2,
  X,
} from 'lucide-react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { TableEmptyState } from '@/components/table-empty-state'
import { SubscriptionEmptyIllustration } from '@/components/table-empty-illustrations'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import {
  InputGroup,
  InputGroupAddon,
  InputGroupButton,
  InputGroupInput,
} from '@/components/ui/input-group'
import {
  Item,
  ItemContent,
  ItemHeader,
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
import { Textarea } from '@/components/ui/textarea'
import { useAction } from '@/hooks/use-action'
import { api } from '@/lib/api'
import { errorMessage, formatBytes } from '@/lib/format'
import { toast } from '@/lib/toast'
import type { SubscriptionTraffic } from '@/lib/types'
import { cn } from '@/lib/utils'
import type { ViewProps } from './types'
type SubscriptionViewProps = ViewProps & {
  onDirtyChange?: (dirty: boolean) => void
  coreBusy: string | null
  onStartCore: () => void
  onStopCore: () => void
}

type SubscriptionField =
  | 'subscription'
  | 'mode'
  | 'rules'
  | 'probe'
  | 'subscription-refresh'
const FIELD_ORDER: SubscriptionField[] = [
  'subscription',
  'mode',
  'rules',
  'probe',
  'subscription-refresh',
]

function formatUpdatedAt(value?: string | null) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) {
    return value.slice(0, 16).replace('T', ' ')
  }
  const pad = (part: number) => String(part).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function formatDateTimeSeconds(value?: string | null) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) return '—'
  const pad = (part: number) => String(part).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

function delayTestLabel(minutes: number) {
  return minutes >= 60 && minutes % 60 === 0 ? `${minutes / 60} 小时` : `${minutes} 分钟`
}

const DAILY_REFRESH_AT = 25

function subscriptionRefreshHoursLabel(hours: number) {
  if (hours <= 0) return '关闭'
  if (hours === DAILY_REFRESH_AT) return '每天 03:00'
  return `${hours} 小时`
}

function usedBytes(traffic?: SubscriptionTraffic | null) {
  if (!traffic) return 0
  return (traffic.upload ?? 0) + (traffic.download ?? 0)
}

function formatRemainingTraffic(traffic?: SubscriptionTraffic | null) {
  if (!traffic) return '—'
  if (!traffic.total || traffic.total <= 0) return '不限'
  return formatBytes(Math.max(traffic.total - usedBytes(traffic), 0))
}

function trafficExpired(traffic?: SubscriptionTraffic | null) {
  return Boolean(traffic?.expire && traffic.expire * 1000 <= Date.now())
}

function formatExpireTime(traffic?: SubscriptionTraffic | null) {
  if (!traffic) return '—'
  if (!traffic.expire) return '永不过期'
  const date = new Date(traffic.expire * 1000)
  if (Number.isNaN(date.getTime())) return '—'
  const pad = (part: number) => String(part).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

function trafficTitle(traffic?: SubscriptionTraffic | null) {
  if (!traffic) return '服务端未下发流量信息'
  const used = formatBytes(usedBytes(traffic))
  const total = !traffic.total || traffic.total <= 0 ? '不限' : formatBytes(traffic.total)
  const expire = traffic.expire
    ? formatExpireTime(traffic) + (trafficExpired(traffic) ? '（已过期）' : '')
    : '永不过期'
  const fetchedAt = traffic.fetchedAt ? `，获取于 ${formatUpdatedAt(traffic.fetchedAt)}` : ''
  return `已用 ${used} / 总量 ${total}，到期 ${expire}${fetchedAt}`
}

interface ChoiceCardProps {
  title: string
  description?: string
  selected: boolean
  disabled?: boolean
  onClick: () => void
}

function ChoiceCard({ title, description, selected, disabled, onClick }: ChoiceCardProps) {
  return (
    <button
      type="button"
      aria-pressed={selected}
      disabled={disabled}
      onClick={onClick}
      className={cn(
        'flex w-full flex-col gap-1 rounded-2xl border px-4 py-3 text-left transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/30 disabled:cursor-not-allowed disabled:opacity-60',
        selected
          ? 'border-primary/50 bg-primary/10 text-foreground ring-1 ring-primary/25'
          : 'border-border bg-card hover:border-primary/30 hover:bg-muted/40',
      )}
    >
      <span className="flex items-center justify-between gap-2">
        <span className="text-sm font-medium">{title}</span>
        <span
          className={cn(
            'flex size-4 shrink-0 items-center justify-center rounded-full border',
            selected
              ? 'border-primary bg-primary text-primary-foreground'
              : 'border-muted-foreground/40',
          )}
        >
          {selected && <Check className="size-3" />}
        </span>
      </span>
      {description && <span className="text-xs leading-snug text-muted-foreground">{description}</span>}
    </button>
  )
}

export function SubscriptionView({
  data,
  connected,
  refresh,
  onDirtyChange,
  coreBusy,
  onStartCore,
  onStopCore,
}: SubscriptionViewProps) {
  const { config, status } = data
  const { busy, run } = useAction(connected, refresh)
  const [url, setUrl] = useState('')
  const [healthUrl, setHealthUrl] = useState(config.healthCheckUrl)
  const [probeSamples, setProbeSamples] = useState(String(config.probeSamples))
  const [probeConcurrency, setProbeConcurrency] = useState(String(config.probeConcurrency))
  const [probeTimeout, setProbeTimeout] = useState(String(config.probeTimeoutMs))
  const [rulesText, setRulesText] = useState(config.rules.join('\n'))
  const [ruleTestTarget, setRuleTestTarget] = useState('')
  const [ruleTestResult, setRuleTestResult] = useState<string | null>(null)
  const [ruleTestMode, setRuleTestMode] = useState<string | null>(null)
  const [ruleTestChain, setRuleTestChain] = useState<string[]>([])
  const [ruleTestError, setRuleTestError] = useState<string | null>(null)
  const [ruleTestBusy, setRuleTestBusy] = useState(false)
  const [confirmReset, setConfirmReset] = useState(false)
  const [confirmDelete, setConfirmDelete] = useState<string | null>(null)
  const [editingTarget, setEditingTarget] = useState<string | null>(null)
  const [editingUrl, setEditingUrl] = useState('')
  const [activeField, setActiveField] = useState<SubscriptionField | null>(null)
  const editing = useRef({ rules: false })
  const pendingProbeRef = useRef<
    Partial<Record<'probeSamples' | 'probeConcurrency' | 'probeTimeoutMs', number>>
  >({})
  const urlRef = useRef<HTMLInputElement>(null)
  const healthUrlRef = useRef<HTMLInputElement>(null)
  const rulesRef = useRef<HTMLTextAreaElement>(null)
  const rulesActionBusy = busy === 'rules-save' || busy === 'rules-reset'
  const ruleTestLocked = ruleTestBusy || rulesActionBusy
  const healthUrlBusy = busy === 'health-url'
  const subscriptions = config.subscriptions ?? []
  const coreActionDisabled =
    coreBusy !== null ||
    status.core.busy ||
    (status.core.running
      ? status.core.state !== 'running'
      : status.core.state !== 'stopped')

  const rulesSignature = config.rules.join('\n')

  const clearRuleTestResult = () => {
    setRuleTestResult(null)
    setRuleTestMode(null)
    setRuleTestChain([])
    setRuleTestError(null)
  }

  useEffect(() => {
    if (!editing.current.rules) {
      setRulesText(rulesSignature)
      clearRuleTestResult()
    }
  }, [rulesSignature])
  useEffect(() => {
    setHealthUrl(config.healthCheckUrl)
  }, [config.healthCheckUrl])
  useEffect(() => {
    if (pendingProbeRef.current.probeSamples === undefined) {
      setProbeSamples(String(config.probeSamples))
    }
  }, [config.probeSamples])
  useEffect(() => {
    if (pendingProbeRef.current.probeConcurrency === undefined) {
      setProbeConcurrency(String(config.probeConcurrency))
    }
  }, [config.probeConcurrency])
  useEffect(() => {
    if (pendingProbeRef.current.probeTimeoutMs === undefined) {
      setProbeTimeout(String(config.probeTimeoutMs))
    }
  }, [config.probeTimeoutMs])
  useEffect(() => {
    if (busy !== null) return
    const pending = pendingProbeRef.current
    const entries = Object.entries(pending) as Array<
      ['probeSamples' | 'probeConcurrency' | 'probeTimeoutMs', number]
    >
    if (entries.length === 0) return
    pendingProbeRef.current = {}
    const patch: Record<string, number> = {}
    for (const [field, value] of entries) {
      if (value !== config[field]) patch[field] = value
    }
    const fields = Object.keys(patch)
    if (fields.length === 0) return
    void run(fields.length === 1 ? `probe-${fields[0]}` : 'probe-batch', () =>
      api.patchConfig(patch),
    )
  }, [busy, config.probeSamples, config.probeConcurrency, config.probeTimeoutMs])
  useEffect(() => {
    clearRuleTestResult()
  }, [config.coreType])
  useEffect(() => {
    if (
      editingTarget &&
      !(config.subscriptions ?? []).some((entry) => entry.url === editingTarget)
    ) {
      setEditingTarget(null)
      setEditingUrl('')
    }
  }, [config.subscriptions, editingTarget])

  const parseLines = (text: string) =>
    text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)

  const saveRules = async () => {
    if (ruleTestBusy) return
    const rules = parseLines(rulesText)
    const result = await run('rules-save', () => api.saveRules(rules))
    if (result) {
      const normalized = Array.isArray(result.rules)
        ? result.rules.join('\n')
        : rules.join('\n')
      setRulesText(normalized)
      editing.current.rules = false
      clearRuleTestResult()
    }
  }

  const resetRules = async () => {
    if (ruleTestBusy) return
    const result = await run('rules-reset', () => api.resetRules())
    if (result) {
      if (Array.isArray(result.rules)) setRulesText(result.rules.join('\n'))
      editing.current.rules = false
      clearRuleTestResult()
    }
    setConfirmReset(false)
  }

  const testRules = async () => {
    const target = ruleTestTarget.trim()
    if (!target) {
      clearRuleTestResult()
      setRuleTestError('请输入测试地址')
      return
    }
    if (ruleTestBusy || busy !== null) return
    setRuleTestBusy(true)
    clearRuleTestResult()
    try {
      const result = await api.testRules(target, parseLines(rulesText))
      setRuleTestResult(
        typeof result.rule === 'string' && result.rule.trim() ? result.rule : '--',
      )
      setRuleTestMode(
        typeof result.outboundMode === 'string' ? result.outboundMode : null,
      )
      setRuleTestChain(
        Array.isArray(result.proxyChain)
          ? result.proxyChain.filter(
              (item): item is string => typeof item === 'string' && item.length > 0,
            )
          : [],
      )
    } catch (error) {
      clearRuleTestResult()
      setRuleTestError(errorMessage(error))
    } finally {
      setRuleTestBusy(false)
    }
  }

  const applyMode = (mode: 'global' | 'rule') => {
    if (busy !== null || config.proxyMode === mode) return
    void run(`mode-${mode}`, () => api.patchConfig({ proxyMode: mode }))
  }

  const saveHealthUrl = () => {
    const value = healthUrl.trim()
    if (busy !== null || value.length === 0 || value === config.healthCheckUrl) return
    void run('health-url', () => api.patchConfig({ healthCheckUrl: value }))
  }

  const commitProbeNumber = (
    raw: string,
    current: number,
    min: number,
    max: number,
    field: 'probeSamples' | 'probeConcurrency' | 'probeTimeoutMs',
  ) => {
    const parsed = Number.parseInt(raw.trim(), 10)
    if (!Number.isFinite(parsed)) {
      const restore =
        field === 'probeSamples'
          ? setProbeSamples
          : field === 'probeConcurrency'
            ? setProbeConcurrency
            : setProbeTimeout
      restore(String(current))
      return
    }
    const clamped = Math.min(max, Math.max(min, parsed))
    const normalized = String(clamped)
    if (field === 'probeSamples') setProbeSamples(normalized)
    else if (field === 'probeConcurrency') setProbeConcurrency(normalized)
    else setProbeTimeout(normalized)
    if (clamped === current) {
      delete pendingProbeRef.current[field]
      return
    }
    if (busy !== null) {
      pendingProbeRef.current[field] = clamped
      return
    }
    delete pendingProbeRef.current[field]
    void run(`probe-${field}`, () => api.patchConfig({ [field]: clamped }))
  }

  const stepProbeNumber = (
    raw: string,
    current: number,
    min: number,
    max: number,
    step: number,
    delta: 1 | -1,
    field: 'probeSamples' | 'probeConcurrency' | 'probeTimeoutMs',
  ) => {
    const parsed = Number.parseInt(raw.trim(), 10)
    const base = Number.isFinite(parsed) ? Math.min(max, Math.max(min, parsed)) : current
    const next = Math.min(max, Math.max(min, base + delta * step))
    commitProbeNumber(String(next), current, min, max, field)
  }

  const probeNumberAtLimit = (
    raw: string,
    current: number,
    min: number,
    max: number,
    delta: 1 | -1,
  ) => {
    const parsed = Number.parseInt(raw.trim(), 10)
    const value = Number.isFinite(parsed) ? Math.min(max, Math.max(min, parsed)) : current
    return delta < 0 ? value <= min : value >= max
  }

  const cycleMode = (delta: 1 | -1) => {
    const options: Array<'global' | 'rule'> = ['global', 'rule']
    const current = Math.max(0, options.indexOf(config.proxyMode))
    const next = options[(current + delta + options.length) % options.length]
    applyMode(next)
  }

  const cycleDelayTestMinutes = (delta: 1 | -1) => {
    const options = config.refreshMinuteOptions
    if (options.length === 0 || busy !== null) return
    const current = Math.max(0, options.indexOf(config.refreshMinutes))
    const next = options[(current + delta + options.length) % options.length]
    if (next === config.refreshMinutes) return
    void run(`delay-test-minutes-${next}`, () => api.patchConfig({ refreshMinutes: next }))
  }

  const cycleSubscriptionRefreshHours = (delta: 1 | -1) => {
    const options = config.subscriptionRefreshHourOptions
    if (options.length === 0 || busy !== null) return
    const current = Math.max(0, options.indexOf(config.subscriptionRefreshHours))
    const next = options[(current + delta + options.length) % options.length]
    if (next === config.subscriptionRefreshHours) return
    void run(`subscription-refresh-hours-${next}`, () =>
      api.patchConfig({ subscriptionRefreshHours: next }),
    )
  }

  const refreshSubscription = (target?: string) => {
    if (busy !== null) return
    void run(`sub-refresh:${target ?? 'all'}`, () => api.refreshSubscription(target))
  }

  const refreshAllSubscriptions = () => {
    if (busy !== null) return
    if (subscriptions.length === 0) {
      toast.error('订阅列表为空；请先添加订阅')
      return
    }
    void run('sub-refresh-all', () => api.refreshAllSubscriptions())
  }

  const addSubscription = () => {
    const target = url.trim()
    if (busy !== null || target.length === 0) return
    void (async () => {
      const result = await run('sub-add', () => api.addSubscription(target))
      if (result) setUrl('')
    })()
  }

  const useSubscription = (target: string) => {
    if (busy !== null) return
    if (target === config.subscriptionUrl) {
      refreshSubscription(target)
      return
    }
    void run(`sub-use:${target}`, () => api.useSubscription(target))
  }

  const startEditSubscription = (target: string) => {
    if (busy !== null) return
    setEditingTarget(target)
    setEditingUrl(target)
  }

  const cancelEditSubscription = () => {
    setEditingTarget(null)
    setEditingUrl('')
  }

  const saveEditSubscription = () => {
    const target = editingTarget
    const nextUrl = editingUrl.trim()
    if (busy !== null || !target || nextUrl.length === 0) return
    void (async () => {
      const result = await run(`sub-edit:${target}`, () =>
        api.editSubscription(target, nextUrl),
      )
      if (result) {
        setEditingTarget(null)
        setEditingUrl('')
      }
    })()
  }

  const removeSubscription = (target: string) => {
    if (busy !== null) return
    if (target === config.subscriptionUrl) {
      setConfirmDelete(target)
      return
    }
    void run(`sub-remove:${target}`, () => api.removeSubscription(target))
  }

  const confirmRemoveSubscription = async () => {
    const target = confirmDelete
    if (!target || busy !== null) return
    const result = await run(`sub-remove:${target}`, () =>
      api.removeSubscription(target),
    )
    if (result) setConfirmDelete(null)
  }

  const rulesDirty = parseLines(rulesText).join('\n') !== rulesSignature
  const dirty =
    url.trim().length > 0 ||
    rulesDirty ||
    healthUrl.trim() !== config.healthCheckUrl

  useEffect(() => {
    if (!rulesDirty) editing.current.rules = false
  }, [rulesDirty])
  useEffect(() => {
    onDirtyChange?.(dirty)
  }, [dirty, onDirtyChange])

  useEffect(() => () => onDirtyChange?.(false), [onDirtyChange])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (confirmReset || confirmDelete !== null || event.metaKey) return
      const target = event.target as HTMLElement | null
      const editable = target?.closest(
        'input, textarea, select, [contenteditable="true"], [role="listbox"], [role="option"]',
      )
      if (event.ctrlKey) {
        if (event.key.toLowerCase() === 's' && editable === rulesRef.current) {
          event.preventDefault()
          if (busy === null && !ruleTestBusy && rulesDirty) void saveRules()
        }
        return
      }
      if (event.altKey) return
      if (editable) {
        if (event.key === 'Escape') {
          event.preventDefault()
          ;(editable as HTMLElement).blur()
          return
        }
        if (event.key === 'Enter' && editable === urlRef.current) {
          event.preventDefault()
          addSubscription()
        }
        if (event.key === 'Enter' && editable === healthUrlRef.current) {
          event.preventDefault()
          saveHealthUrl()
        }
        return
      }
      if (event.repeat) return
      if (target?.closest('button, a, [role="button"]')) return

      const key = event.key
      const lower = key.toLowerCase()
      if (key === 'ArrowDown' || lower === 'j') {
        event.preventDefault()
        setActiveField((current) => {
          if (current === null) return FIELD_ORDER[0]
          const index = FIELD_ORDER.indexOf(current)
          return index < FIELD_ORDER.length - 1 ? FIELD_ORDER[index + 1] : null
        })
        return
      }
      if (key === 'ArrowUp' || lower === 'k') {
        event.preventDefault()
        setActiveField((current) => {
          if (current === null) return FIELD_ORDER[FIELD_ORDER.length - 1]
          const index = FIELD_ORDER.indexOf(current)
          return index > 0 ? FIELD_ORDER[index - 1] : null
        })
        return
      }
      if (key === 'ArrowLeft' || key === 'ArrowRight') {
        if (activeField === null) return
        const delta = key === 'ArrowRight' ? 1 : -1
        if (activeField === 'mode') {
          event.preventDefault()
          cycleMode(delta)
        } else if (activeField === 'probe') {
          event.preventDefault()
          cycleDelayTestMinutes(delta)
        } else if (activeField === 'subscription-refresh') {
          event.preventDefault()
          cycleSubscriptionRefreshHours(delta)
        }
        return
      }
      if (key === 'Enter') {
        if (activeField === null) return
        event.preventDefault()
        if (activeField === 'subscription') {
          urlRef.current?.focus()
        } else if (activeField === 'mode') {
          cycleMode(1)
        } else if (activeField === 'rules') {
          rulesRef.current?.focus()
        } else if (activeField === 'probe') {
          cycleDelayTestMinutes(1)
        } else if (activeField === 'subscription-refresh') {
          cycleSubscriptionRefreshHours(1)
        }
        return
      }
      if (lower === 'r') {
        event.preventDefault()
        refreshAllSubscriptions()
        return
      }
      if (lower === 'x') {
        event.preventDefault()
        if (!ruleTestBusy) setConfirmReset(true)
        return
      }
      if (lower === 's') {
        event.preventDefault()
        if (!coreActionDisabled) {
          if (status.core.running) onStopCore()
          else onStartCore()
        }
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [
    activeField,
    busy,
    config.proxyMode,
    config.refreshMinuteOptions,
    config.refreshMinutes,
    config.subscriptionRefreshHourOptions,
    config.subscriptionRefreshHours,
    config.subscriptionUrl,
    confirmDelete,
    confirmReset,
    config.healthCheckUrl,
    coreActionDisabled,
    healthUrl,
    onStartCore,
    onStopCore,
    rulesDirty,
    rulesSignature,
    rulesText,
    ruleTestBusy,
    status.core.running,
    status.subscription.configured,
    subscriptions.length,
    url,
  ])

  return (
    <div className="space-y-4">
      <Card
        className={cn(
          'gap-0 [--card-spacing:--spacing(4)]',
          activeField === 'subscription' && 'border-primary/50 ring-2 ring-primary/20',
        )}
      >
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <Rss className="h-4 w-4 text-muted-foreground" /> 订阅列表
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex min-w-0 items-center gap-1.5 text-sm">
            <span className="shrink-0 text-muted-foreground">当前订阅：</span>
            <span
              className={cn(
                'truncate font-mono',
                !status.subscription.configured && 'text-muted-foreground',
              )}
              title={config.subscriptionUrl || undefined}
            >
              {status.subscription.configured
                ? config.subscriptionUrl || status.subscription.origin || '—'
                : '尚未配置订阅'}
            </span>
          </div>
          <div className="flex flex-col gap-2 sm:flex-row">
            <div className="relative min-w-0 flex-1">
              <Rss className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                ref={urlRef}
                value={url}
                onFocus={() => setActiveField(null)}
                onChange={(event) => setUrl(event.target.value)}
                placeholder="https://example.com/subscription"
                className="pl-8 font-mono"
                disabled={busy === 'sub-add'}
              />
            </div>
            <div className="flex shrink-0 gap-2">
              <Button
                disabled={busy === 'sub-add' || url.trim().length === 0}
                onClick={addSubscription}
              >
                <Plus className="h-3.5 w-3.5" />
                {busy === 'sub-add' ? '添加中…' : '添加'}
              </Button>
              <Button
                variant="outline"
                disabled={busy === 'sub-refresh-all' || subscriptions.length === 0}
                onClick={refreshAllSubscriptions}
              >
                <RefreshCw
                  className={cn('h-3.5 w-3.5', busy === 'sub-refresh-all' && 'animate-spin')}
                />
                {busy === 'sub-refresh-all' ? '刷新中…' : '全部刷新'}
              </Button>
            </div>
          </div>
          <div className="overflow-hidden rounded-xl border border-border/60 bg-background/25">
            <Table>
              <TableHeader className="bg-muted">
                <TableRow>
                  <TableHead>订阅地址</TableHead>
                  <TableHead className="w-[120px] text-center">剩余流量</TableHead>
                  <TableHead className="w-[120px] text-center">到期时间</TableHead>
                  <TableHead className="w-[150px] text-center">更新时间</TableHead>
                  <TableHead className="w-[148px] text-center">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {subscriptions.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={5} className="h-[320px] p-0">
                      <TableEmptyState
                        illustration={<SubscriptionEmptyIllustration />}
                        title="暂无订阅"
                        description="填写订阅地址后点击「添加」"
                      />
                    </TableCell>
                  </TableRow>
                ) : (
                  subscriptions.map((entry) => {
                    const isCurrent = entry.url === config.subscriptionUrl
                    const editingRow = editingTarget === entry.url
                    const currentMarker = (
                      <span
                        className={cn(
                          'inline-flex shrink-0 items-center',
                          isCurrent
                            ? 'text-emerald-600 dark:text-emerald-400'
                            : 'text-muted-foreground/60',
                        )}
                        title={isCurrent ? '当前订阅' : '未选中'}
                      >
                        {isCurrent ? (
                          <CircleCheck className="h-3.5 w-3.5" />
                        ) : (
                          <Circle className="h-3.5 w-3.5" />
                        )}
                      </span>
                    )
                    const remaining = formatRemainingTraffic(entry.traffic)
                    const expire = formatExpireTime(entry.traffic)
                    const expired = trafficExpired(entry.traffic)
                    return (
                      <TableRow
                        key={entry.id || entry.url}
                        className={cn(isCurrent && 'bg-muted/40')}
                      >
                        <TableCell className="font-mono">
                          <div className="flex min-w-0 items-center gap-2">
                            {currentMarker}
                            {editingRow ? (
                              <Input
                                autoFocus
                                value={editingUrl}
                                onChange={(event) => setEditingUrl(event.target.value)}
                                onKeyDown={(event) => {
                                  if (event.key === 'Enter') {
                                    event.preventDefault()
                                    event.stopPropagation()
                                    saveEditSubscription()
                                  } else if (event.key === 'Escape') {
                                    event.preventDefault()
                                    event.stopPropagation()
                                    cancelEditSubscription()
                                  }
                                }}
                                className="h-8 min-w-0 flex-1 font-mono"
                                disabled={busy === `sub-edit:${entry.url}`}
                              />
                            ) : (
                              <span className="block min-w-0 truncate" title={entry.url}>
                                {entry.url}
                              </span>
                            )}
                          </div>
                        </TableCell>
                        <TableCell
                          className="text-center font-mono text-muted-foreground"
                          title={trafficTitle(entry.traffic)}
                        >
                          {remaining}
                        </TableCell>
                        <TableCell
                          className={cn(
                            'text-center font-mono',
                            expired ? 'text-destructive' : 'text-muted-foreground',
                          )}
                          title={trafficTitle(entry.traffic)}
                        >
                          {expire}
                        </TableCell>
                        <TableCell className="text-center font-mono text-muted-foreground">
                          {formatUpdatedAt(entry.updatedAt)}
                        </TableCell>
                        <TableCell className="text-center">
                          {editingRow ? (
                            <div className="flex items-center justify-center gap-1">
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                disabled={
                                  busy === `sub-edit:${entry.url}` ||
                                  editingUrl.trim().length === 0
                                }
                                onClick={saveEditSubscription}
                                aria-label="保存订阅地址"
                                title="保存"
                              >
                                <Check className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                disabled={busy === `sub-edit:${entry.url}`}
                                onClick={cancelEditSubscription}
                                aria-label="取消编辑"
                                title="取消"
                              >
                                <X className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          ) : (
                            <div className="flex items-center justify-center gap-1">
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                disabled={busy === `sub-use:${entry.url}` || isCurrent}
                                onClick={() => useSubscription(entry.url)}
                                aria-label={isCurrent ? '当前订阅' : `切换到 ${entry.url}`}
                                title={isCurrent ? '当前订阅' : '切换为当前订阅'}
                              >
                                <ArrowRightLeft className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                disabled={busy === `sub-refresh:${entry.url}`}
                                onClick={() => refreshSubscription(entry.url)}
                                aria-label={`刷新 ${entry.url}`}
                                title="刷新订阅"
                              >
                                <RefreshCw className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                onClick={() => startEditSubscription(entry.url)}
                                aria-label={`编辑 ${entry.url}`}
                                title="编辑订阅地址"
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                                disabled={busy === `sub-remove:${entry.url}`}
                                onClick={() => removeSubscription(entry.url)}
                                aria-label={`删除 ${entry.url}`}
                                title="删除订阅"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </Button>
                            </div>
                          )}
                        </TableCell>
                      </TableRow>
                    )
                  })
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      <Item
        variant="outline"
        className={cn(
          'shrink-0 flex-col flex-nowrap items-stretch gap-3 p-4',
          activeField === 'mode' && 'border-primary/50 ring-2 ring-primary/20',
        )}
      >
        <ItemHeader className="basis-auto">
          <ItemTitle className="flex items-center gap-2 text-base">
            <Route className="h-4 w-4 text-muted-foreground" /> 代理模式
          </ItemTitle>
        </ItemHeader>
        <ItemContent>
          <div className="grid gap-3 sm:grid-cols-2">
            {[
              {
                value: 'global',
                label: '全局模式',
                desc: '忽略分流规则，代理流量全部走所选出口',
              },
              {
                value: 'rule',
                label: '规则模式',
                desc: '按分流规则匹配，未命中流量走所选出口',
              },
            ].map((mode) => (
              <ChoiceCard
                key={mode.value}
                title={mode.label}
                description={mode.desc}
                selected={config.proxyMode === mode.value}
                disabled={busy === `mode-${mode.value}`}
                onClick={() => {
                  setActiveField(null)
                  applyMode(mode.value as 'global' | 'rule')
                }}
              />
            ))}
          </div>
        </ItemContent>
      </Item>

      <Item
        variant="outline"
        className={cn(
          'flex-col flex-nowrap items-stretch gap-3 p-4',
          activeField === 'rules' && 'border-primary/50 ring-2 ring-primary/20',
        )}
      >
        <ItemHeader className="basis-auto">
          <ItemTitle className="flex items-center gap-2 text-base">
            <ListFilter className="h-4 w-4 text-muted-foreground" /> 分流规则
          </ItemTitle>
        </ItemHeader>
        <ItemContent>
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-sm font-medium">规则列表</span>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                variant="outline"
                disabled={rulesActionBusy || ruleTestBusy}
                onClick={() => setConfirmReset(true)}
              >
                <RotateCcw className="h-3.5 w-3.5" />
                {busy === 'rules-reset' ? '重置中…' : '重置'}
              </Button>
              <Button
                disabled={rulesActionBusy || ruleTestBusy || !rulesDirty}
                onClick={() => void saveRules()}
              >
                <Save className="h-3.5 w-3.5" />
                {busy === 'rules-save' ? '保存中…' : '保存'}
              </Button>
            </div>
          </div>
          <div className="mt-2 overflow-hidden rounded-2xl border border-transparent bg-input/50 focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/30">
            <Textarea
              ref={rulesRef}
              value={rulesText}
              onFocus={() => setActiveField(null)}
              onChange={(event) => {
                setRulesText(event.target.value)
                clearRuleTestResult()
                editing.current.rules = true
              }}
              disabled={rulesActionBusy || ruleTestBusy}
              className="max-h-[420px] min-h-[220px] overflow-y-auto rounded-none border-0 bg-transparent font-mono leading-relaxed focus-visible:ring-0"
              spellCheck={false}
            />
          </div>
          <div className="mt-2 flex flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>共 {parseLines(rulesText).length} 条</span>
            <span>每行一条规则，保存后立即生效</span>
          </div>

          <div className="mt-4">
            <div className="text-sm font-medium">分流测试</div>
            <div className="mt-2 grid grid-cols-2 gap-x-4 gap-y-2">
              <div className="flex min-w-0 items-center gap-2">
                <label
                  htmlFor="rule-test-target"
                  className="shrink-0 text-sm text-muted-foreground"
                >
                  测试地址：
                </label>
                <InputGroup className="min-w-0 flex-1">
                  <InputGroupInput
                    id="rule-test-target"
                    value={ruleTestTarget}
                    onChange={(event) => {
                      setRuleTestTarget(event.target.value)
                      clearRuleTestResult()
                    }}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter') {
                        event.preventDefault()
                        void testRules()
                      }
                    }}
                    placeholder="输入域名或 IP，例如 api.example.com"
                    autoComplete="off"
                    spellCheck={false}
                    disabled={ruleTestLocked}
                    className="font-normal"
                  />
                  <InputGroupAddon align="inline-end">
                    <InputGroupButton
                      type="button"
                      variant="secondary"
                      onClick={() => void testRules()}
                      disabled={ruleTestLocked}
                    >
                      {ruleTestBusy ? '测试中…' : '测试'}
                    </InputGroupButton>
                  </InputGroupAddon>
                </InputGroup>
              </div>
              <div className="flex min-w-0 items-center gap-2">
                <span className="shrink-0 text-sm text-muted-foreground">出口模式：</span>
                <div className="flex min-h-8 min-w-0 items-center">
                  {ruleTestMode ? (
                    <Badge
                      variant={
                        ruleTestMode === 'REJECT'
                          ? 'destructive'
                          : ruleTestMode === 'PROXY'
                            ? 'outline'
                            : 'secondary'
                      }
                      className={cn(
                        ruleTestMode === 'PROXY' &&
                          'border-sky-500/40 bg-sky-500/10 text-sky-600 dark:text-sky-400',
                      )}
                    >
                      {ruleTestMode}
                    </Badge>
                  ) : (
                    <span className="text-sm text-muted-foreground">--</span>
                  )}
                </div>
              </div>
              <div className="flex min-w-0 items-start gap-2 text-sm">
                <span className="shrink-0 text-muted-foreground">命中规则：</span>
                <span
                  className={cn(
                    'min-w-0 break-all',
                    ruleTestError
                      ? 'text-destructive'
                      : ruleTestResult && ruleTestResult !== '--'
                        ? 'font-mono'
                        : 'text-muted-foreground',
                  )}
                >
                  {ruleTestError
                    ? `错误：${ruleTestError}`
                    : ruleTestBusy
                      ? '测试中…'
                      : (ruleTestResult ?? '--')}
                </span>
              </div>
              <div className="flex min-w-0 items-start gap-2 text-sm">
                <span className="shrink-0 text-muted-foreground">代理链路：</span>
                <span
                  className={cn(
                    'min-w-0 break-all',
                    ruleTestChain.length > 0 && !ruleTestBusy && !ruleTestError
                      ? 'font-mono'
                      : 'text-muted-foreground',
                  )}
                >
                  {ruleTestBusy || ruleTestError || ruleTestChain.length === 0
                    ? '--'
                    : ruleTestChain.join(' → ')}
                </span>
              </div>
            </div>
          </div>
        </ItemContent>
      </Item>

      <Item
        variant="outline"
        className={cn(
          'shrink-0 flex-col flex-nowrap items-stretch gap-3 p-4',
          activeField === 'probe' && 'border-primary/50 ring-2 ring-primary/20',
        )}
      >
        <ItemHeader className="basis-auto">
          <ItemTitle className="flex items-center gap-2 text-base">
            <Gauge className="h-4 w-4 text-muted-foreground" /> 节点探测
          </ItemTitle>
        </ItemHeader>
        <ItemContent>
          <div className="flex flex-col">
            <div className="flex flex-col gap-1.5">
              <span className="text-sm font-medium text-foreground">探测周期</span>
              <div className="grid gap-3 sm:grid-cols-4">
                {config.refreshMinuteOptions.map((minutes) => (
                  <ChoiceCard
                    key={minutes}
                    title={delayTestLabel(minutes)}
                    selected={config.refreshMinutes === minutes}
                    disabled={busy === `delay-test-minutes-${minutes}`}
                    onClick={() => {
                      setActiveField(null)
                      if (config.refreshMinutes === minutes) return
                      void run(`delay-test-minutes-${minutes}`, () =>
                        api.patchConfig({ refreshMinutes: minutes }),
                      )
                    }}
                  />
                ))}
              </div>
            </div>
            <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
              <span>下次探测时间：{formatDateTimeSeconds(config.nextDelayTestAt)}</span>
              {config.delayTestProgress?.testing ? (
                <span className="text-primary">
                  正在探测 {config.delayTestProgress.completed}/
                  {config.delayTestProgress.total}（可用 {config.delayTestProgress.alive}，失败{' '}
                  {config.delayTestProgress.failed}）
                </span>
              ) : (
                <span>
                  上次探测完成：{formatDateTimeSeconds(config.delayTestProgress?.finishedAt)}
                </span>
              )}
            </div>
            <div className="mt-4 flex flex-col gap-1.5">
              <label
                htmlFor="health-url"
                className="text-sm font-medium text-foreground"
              >
                探测地址
              </label>
              <InputGroup className="min-w-0 border-border/70">
                <InputGroupAddon align="inline-start">
                  <Globe className="h-4 w-4" aria-hidden="true" />
                </InputGroupAddon>
                <InputGroupInput
                  id="health-url"
                  ref={healthUrlRef}
                  value={healthUrl}
                  aria-label="探测地址"
                  onFocus={() => setActiveField(null)}
                  onChange={(event) => setHealthUrl(event.target.value)}
                  placeholder="http://www.gstatic.com/generate_204"
                  className="font-mono font-normal"
                  disabled={healthUrlBusy}
                />
                <InputGroupAddon align="inline-end">
                  <InputGroupButton
                    type="button"
                    variant="secondary"
                    onClick={saveHealthUrl}
                    disabled={
                      healthUrlBusy ||
                      healthUrl.trim().length === 0 ||
                      healthUrl.trim() === config.healthCheckUrl
                    }
                  >
                    {busy === 'health-url' ? '保存中…' : '保存'}
                  </InputGroupButton>
                </InputGroupAddon>
              </InputGroup>
            </div>
            <div className="mt-2 grid gap-3 sm:grid-cols-3">
              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="probe-samples"
                  className="text-sm font-medium text-foreground"
                >
                  采样次数
                </label>
                <InputGroup className="min-w-0 border-border/70">
                  <InputGroupAddon align="inline-start">
                    <InputGroupButton
                      type="button"
                      variant="ghost"
                      onMouseDown={(event) => event.preventDefault()}
                      size="icon-xs"
                      aria-label="减少采样次数"
                      onClick={() =>
                        stepProbeNumber(
                          probeSamples,
                          config.probeSamples,
                          1,
                          10,
                          1,
                          -1,
                          'probeSamples',
                        )
                      }
                      disabled={
                        busy === 'probe-probeSamples' ||
                        probeNumberAtLimit(probeSamples, config.probeSamples, 1, 10, -1)
                      }
                    >
                      <Minus className="h-3 w-3" />
                    </InputGroupButton>
                  </InputGroupAddon>
                  <InputGroupInput
                    id="probe-samples"
                    inputMode="numeric"
                    value={probeSamples}
                    aria-label="采样次数"
                    placeholder="连续探测次数（1–10，默认 5）"
                    onFocus={() => setActiveField(null)}
                    onChange={(event) => {
                      delete pendingProbeRef.current.probeSamples
                      setProbeSamples(event.target.value)
                    }}
                    onBlur={() =>
                      commitProbeNumber(probeSamples, config.probeSamples, 1, 10, 'probeSamples')
                    }
                    onKeyDown={(event) => {
                      if (event.key === 'Enter') {
                        commitProbeNumber(
                          probeSamples,
                          config.probeSamples,
                          1,
                          10,
                          'probeSamples',
                        )
                      }
                    }}
                    className="font-mono font-normal"
                    disabled={busy === 'probe-probeSamples'}
                  />
                  <InputGroupAddon align="inline-end">
                    <InputGroupButton
                      type="button"
                      variant="ghost"
                      onMouseDown={(event) => event.preventDefault()}
                      size="icon-xs"
                      aria-label="增加采样次数"
                      onClick={() =>
                        stepProbeNumber(
                          probeSamples,
                          config.probeSamples,
                          1,
                          10,
                          1,
                          1,
                          'probeSamples',
                        )
                      }
                      disabled={
                        busy === 'probe-probeSamples' ||
                        probeNumberAtLimit(probeSamples, config.probeSamples, 1, 10, 1)
                      }
                    >
                      <Plus className="h-3 w-3" />
                    </InputGroupButton>
                  </InputGroupAddon>
                </InputGroup>
              </div>
              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="probe-concurrency"
                  className="text-sm font-medium text-foreground"
                >
                  并发数
                </label>
                <InputGroup className="min-w-0 border-border/70">
                  <InputGroupAddon align="inline-start">
                    <InputGroupButton
                      type="button"
                      variant="ghost"
                      onMouseDown={(event) => event.preventDefault()}
                      size="icon-xs"
                      aria-label="减少并发数"
                      onClick={() =>
                        stepProbeNumber(
                          probeConcurrency,
                          config.probeConcurrency,
                          1,
                          32,
                          1,
                          -1,
                          'probeConcurrency',
                        )
                      }
                      disabled={
                        busy === 'probe-probeConcurrency' ||
                        probeNumberAtLimit(probeConcurrency, config.probeConcurrency, 1, 32, -1)
                      }
                    >
                      <Minus className="h-3 w-3" />
                    </InputGroupButton>
                  </InputGroupAddon>
                  <InputGroupInput
                    id="probe-concurrency"
                    inputMode="numeric"
                    value={probeConcurrency}
                    aria-label="并发数"
                    placeholder="并发探测节点数（1–32，默认 8）"
                    onFocus={() => setActiveField(null)}
                    onChange={(event) => {
                      delete pendingProbeRef.current.probeConcurrency
                      setProbeConcurrency(event.target.value)
                    }}
                    onBlur={() =>
                      commitProbeNumber(
                        probeConcurrency,
                        config.probeConcurrency,
                        1,
                        32,
                        'probeConcurrency',
                      )
                    }
                    onKeyDown={(event) => {
                      if (event.key === 'Enter') {
                        commitProbeNumber(
                          probeConcurrency,
                          config.probeConcurrency,
                          1,
                          32,
                          'probeConcurrency',
                        )
                      }
                    }}
                    className="font-mono font-normal"
                    disabled={busy === 'probe-probeConcurrency'}
                  />
                  <InputGroupAddon align="inline-end">
                    <InputGroupButton
                      type="button"
                      variant="ghost"
                      onMouseDown={(event) => event.preventDefault()}
                      size="icon-xs"
                      aria-label="增加并发数"
                      onClick={() =>
                        stepProbeNumber(
                          probeConcurrency,
                          config.probeConcurrency,
                          1,
                          32,
                          1,
                          1,
                          'probeConcurrency',
                        )
                      }
                      disabled={
                        busy === 'probe-probeConcurrency' ||
                        probeNumberAtLimit(probeConcurrency, config.probeConcurrency, 1, 32, 1)
                      }
                    >
                      <Plus className="h-3 w-3" />
                    </InputGroupButton>
                  </InputGroupAddon>
                </InputGroup>
              </div>
              <div className="flex flex-col gap-1.5">
                <label
                  htmlFor="probe-timeout"
                  className="text-sm font-medium text-foreground"
                >
                  单次超时（毫秒）
                </label>
                <InputGroup className="min-w-0 border-border/70">
                  <InputGroupAddon align="inline-start">
                    <InputGroupButton
                      type="button"
                      variant="ghost"
                      onMouseDown={(event) => event.preventDefault()}
                      size="icon-xs"
                      aria-label="减少单次超时"
                      onClick={() =>
                        stepProbeNumber(
                          probeTimeout,
                          config.probeTimeoutMs,
                          1000,
                          15000,
                          500,
                          -1,
                          'probeTimeoutMs',
                        )
                      }
                      disabled={
                        busy === 'probe-probeTimeoutMs' ||
                        probeNumberAtLimit(probeTimeout, config.probeTimeoutMs, 1000, 15000, -1)
                      }
                    >
                      <Minus className="h-3 w-3" />
                    </InputGroupButton>
                  </InputGroupAddon>
                  <InputGroupInput
                    id="probe-timeout"
                    inputMode="numeric"
                    value={probeTimeout}
                    aria-label="单次超时"
                    placeholder="单次探测超时（1000–15000，默认 5000）"
                    onFocus={() => setActiveField(null)}
                    onChange={(event) => {
                      delete pendingProbeRef.current.probeTimeoutMs
                      setProbeTimeout(event.target.value)
                    }}
                    onBlur={() =>
                      commitProbeNumber(
                        probeTimeout,
                        config.probeTimeoutMs,
                        1000,
                        15000,
                        'probeTimeoutMs',
                      )
                    }
                    onKeyDown={(event) => {
                      if (event.key === 'Enter') {
                        commitProbeNumber(
                          probeTimeout,
                          config.probeTimeoutMs,
                          1000,
                          15000,
                          'probeTimeoutMs',
                        )
                      }
                    }}
                    className="font-mono font-normal"
                    disabled={busy === 'probe-probeTimeoutMs'}
                  />
                  <InputGroupAddon align="inline-end">
                    <InputGroupButton
                      type="button"
                      variant="ghost"
                      onMouseDown={(event) => event.preventDefault()}
                      size="icon-xs"
                      aria-label="增加单次超时"
                      onClick={() =>
                        stepProbeNumber(
                          probeTimeout,
                          config.probeTimeoutMs,
                          1000,
                          15000,
                          500,
                          1,
                          'probeTimeoutMs',
                        )
                      }
                      disabled={
                        busy === 'probe-probeTimeoutMs' ||
                        probeNumberAtLimit(probeTimeout, config.probeTimeoutMs, 1000, 15000, 1)
                      }
                    >
                      <Plus className="h-3 w-3" />
                    </InputGroupButton>
                  </InputGroupAddon>
                </InputGroup>
              </div>
            </div>
          </div>
        </ItemContent>
      </Item>

      <Item
        variant="outline"
        className={cn(
          'shrink-0 flex-col flex-nowrap items-stretch gap-3 p-4',
          activeField === 'subscription-refresh' &&
            'border-primary/50 ring-2 ring-primary/20',
        )}
      >
        <ItemHeader className="basis-auto">
          <ItemTitle className="flex items-center gap-2 text-base">
            <RefreshCw className="h-4 w-4 text-muted-foreground" /> 订阅更新
          </ItemTitle>
        </ItemHeader>
        <ItemContent className="gap-2">
          <div className="flex flex-col gap-1.5">
            <span className="text-sm font-medium text-foreground">更新周期</span>
            <div className="grid gap-3 sm:grid-cols-5">
              {config.subscriptionRefreshHourOptions.map((hours) => (
              <ChoiceCard
                key={hours}
                title={subscriptionRefreshHoursLabel(hours)}
                selected={config.subscriptionRefreshHours === hours}
                disabled={busy === `subscription-refresh-hours-${hours}`}
                onClick={() => {
                  setActiveField(null)
                  if (config.subscriptionRefreshHours === hours) return
                  void run(`subscription-refresh-hours-${hours}`, () =>
                    api.patchConfig({ subscriptionRefreshHours: hours }),
                  )
                }}
                />
              ))}
            </div>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-muted-foreground">
            <span>下次刷新时间：{formatDateTimeSeconds(config.subscriptionNextRefreshAt)}</span>
            {config.subscriptionRefreshProgress?.refreshing ? (
              <span className="text-primary">
                正在刷新 {config.subscriptionRefreshProgress.completed}/
                {config.subscriptionRefreshProgress.total}（成功{' '}
                {config.subscriptionRefreshProgress.succeeded}，失败{' '}
                {config.subscriptionRefreshProgress.failed}）
              </span>
            ) : (
              <span>上次更新完成：{formatDateTimeSeconds(config.subscriptionLastCompletedAt)}</span>
            )}
          </div>
        </ItemContent>
      </Item>

      <ConfirmDialog
        open={confirmReset}
        onOpenChange={setConfirmReset}
        title="重置分流规则？"
        description="当前规则将被替换为默认规则（存在订阅规则时恢复订阅原始规则），此操作不可撤销。"
        confirmLabel="重置规则"
        destructive
        busy={busy === 'rules-reset'}
        className="sm:w-[560px] sm:max-w-none"
        initialFocus={false}
        onConfirm={() => void resetRules()}
      />

      <ConfirmDialog
        open={confirmDelete !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmDelete(null)
        }}
        title="删除当前订阅？"
        description="删除后将自动切换到列表中剩余第一条订阅并拉取；若没有其它订阅，将清空当前节点与订阅配置。"
        confirmLabel="删除订阅"
        destructive
        busy={confirmDelete !== null && busy === `sub-remove:${confirmDelete}`}
        onConfirm={() => void confirmRemoveSubscription()}
      />
    </div>
  )
}
