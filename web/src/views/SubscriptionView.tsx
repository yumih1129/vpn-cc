import { useEffect, useRef, useState } from 'react'
import {
  Check,
  Download,
  ListFilter,
  RefreshCw,
  RotateCcw,
  Route,
  Rss,
  Save,
  Timer,
} from 'lucide-react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Item,
  ItemContent,
  ItemHeader,
  ItemTitle,
} from '@/components/ui/item'
import { Textarea } from '@/components/ui/textarea'
import { useAction } from '@/hooks/use-action'
import { api } from '@/lib/api'
import { toast } from '@/lib/toast'
import { cn } from '@/lib/utils'
import type { ViewProps } from './types'
type SubscriptionViewProps = ViewProps & {
  onDirtyChange?: (dirty: boolean) => void
  coreBusy: string | null
  onStartCore: () => void
  onStopCore: () => void
}

type SubscriptionField = 'subscription' | 'mode' | 'rules' | 'refresh'
const FIELD_ORDER: SubscriptionField[] = ['subscription', 'mode', 'rules', 'refresh']

function formatUpdatedAt(value?: string | null) {
  if (!value) return '—'
  const date = new Date(value)
  if (Number.isNaN(date.getTime())) {
    return value.slice(0, 16).replace('T', ' ')
  }
  const pad = (part: number) => String(part).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function refreshLabel(minutes: number) {
  return minutes >= 60 && minutes % 60 === 0 ? `${minutes / 60} 小时` : `${minutes} 分钟`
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
  const [url, setUrl] = useState(config.subscriptionUrl)
  const [rulesText, setRulesText] = useState(config.rules.join('\n'))
  const [confirmReset, setConfirmReset] = useState(false)
  const [activeField, setActiveField] = useState<SubscriptionField>('subscription')
  const editing = useRef({ url: false, rules: false })
  const urlRef = useRef<HTMLInputElement>(null)
  const rulesRef = useRef<HTMLTextAreaElement>(null)
  const coreActionDisabled =
    coreBusy !== null ||
    status.core.busy ||
    (status.core.running
      ? status.core.state !== 'running'
      : status.core.state !== 'stopped')

  const rulesSignature = config.rules.join('\n')

  useEffect(() => {
    if (!editing.current.url) setUrl(config.subscriptionUrl)
  }, [config.subscriptionUrl])
  useEffect(() => {
    if (!editing.current.rules) setRulesText(rulesSignature)
  }, [rulesSignature])

  const parseLines = (text: string) =>
    text
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter(Boolean)

  const saveRules = async () => {
    const rules = parseLines(rulesText)
    const result = await run('rules-save', () => api.saveRules(rules))
    if (result) {
      const normalized = Array.isArray(result.rules)
        ? result.rules.join('\n')
        : rules.join('\n')
      setRulesText(normalized)
      editing.current.rules = false
    }
  }

  const resetRules = async () => {
    const result = await run('rules-reset', () => api.resetRules())
    if (result) {
      if (Array.isArray(result.rules)) setRulesText(result.rules.join('\n'))
      editing.current.rules = false
    }
    setConfirmReset(false)
  }

  const applyMode = (mode: 'global' | 'rule') => {
    if (busy !== null || config.proxyMode === mode) return
    void run(`mode-${mode}`, () => api.patchConfig({ proxyMode: mode }))
  }

  const cycleMode = (delta: 1 | -1) => {
    const options: Array<'global' | 'rule'> = ['global', 'rule']
    const current = Math.max(0, options.indexOf(config.proxyMode))
    const next = options[(current + delta + options.length) % options.length]
    applyMode(next)
  }

  const cycleRefreshMinutes = (delta: 1 | -1) => {
    const options = config.refreshMinuteOptions
    if (options.length === 0 || busy !== null) return
    const current = Math.max(0, options.indexOf(config.refreshMinutes))
    const next = options[(current + delta + options.length) % options.length]
    if (next === config.refreshMinutes) return
    void run('refresh-minutes', () => api.patchConfig({ refreshMinutes: next }))
  }

  const importSubscription = () => {
    const target = url.trim()
    if (busy !== null || target.length === 0) return
    void (async () => {
      const result = await run('import', () => api.importSubscription(target))
      if (result) {
        setUrl(target)
        editing.current.url = false
      }
    })()
  }

  const refreshSubscription = () => {
    if (busy !== null) return
    if (!status.subscription.configured) {
      toast.error('尚未配置订阅地址；请先导入订阅')
      return
    }
    void run('refresh', () => api.refreshSubscription())
  }

  const rulesDirty = parseLines(rulesText).join('\n') !== rulesSignature
  const urlDirty = url !== config.subscriptionUrl
  const dirty = urlDirty || rulesDirty

  useEffect(() => {
    if (!urlDirty) editing.current.url = false
  }, [urlDirty])
  useEffect(() => {
    if (!rulesDirty) editing.current.rules = false
  }, [rulesDirty])
  useEffect(() => {
    onDirtyChange?.(dirty)
  }, [dirty, onDirtyChange])

  useEffect(() => () => onDirtyChange?.(false), [onDirtyChange])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (confirmReset || event.metaKey) return
      const target = event.target as HTMLElement | null
      const editable = target?.closest(
        'input, textarea, select, [contenteditable="true"], [role="listbox"], [role="option"]',
      )
      if (event.ctrlKey) {
        if (event.key.toLowerCase() === 's' && editable === rulesRef.current) {
          event.preventDefault()
          if (busy === null && rulesDirty) void saveRules()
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
          importSubscription()
        }
        return
      }
      if (event.repeat) return
      if (target?.closest('button, a, [role="button"]')) return

      const key = event.key
      const lower = key.toLowerCase()
      const index = FIELD_ORDER.indexOf(activeField)
      if (key === 'ArrowDown' || lower === 'j') {
        event.preventDefault()
        setActiveField(FIELD_ORDER[(index + 1) % FIELD_ORDER.length])
        return
      }
      if (key === 'ArrowUp' || lower === 'k') {
        event.preventDefault()
        setActiveField(FIELD_ORDER[(index + FIELD_ORDER.length - 1) % FIELD_ORDER.length])
        return
      }
      if (key === 'ArrowLeft' || key === 'ArrowRight') {
        const delta = key === 'ArrowRight' ? 1 : -1
        if (activeField === 'mode') {
          event.preventDefault()
          cycleMode(delta)
        } else if (activeField === 'refresh') {
          event.preventDefault()
          cycleRefreshMinutes(delta)
        }
        return
      }
      if (key === 'Enter') {
        event.preventDefault()
        if (activeField === 'subscription') {
          urlRef.current?.focus()
        } else if (activeField === 'mode') {
          cycleMode(1)
        } else if (activeField === 'rules') {
          rulesRef.current?.focus()
        } else {
          cycleRefreshMinutes(1)
        }
        return
      }
      if (lower === 'r') {
        event.preventDefault()
        refreshSubscription()
        return
      }
      if (lower === 'x') {
        event.preventDefault()
        setConfirmReset(true)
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
    confirmReset,
    coreActionDisabled,
    onStartCore,
    onStopCore,
    rulesDirty,
    rulesSignature,
    rulesText,
    status.core.running,
    status.subscription.configured,
    url,
  ])

  return (
    <div className="flex h-full min-h-0 flex-col gap-4">
      <Item
        variant="outline"
        className={cn(
          'shrink-0 flex-col flex-nowrap items-stretch gap-3 p-4',
          activeField === 'subscription' && 'border-primary/50 ring-2 ring-primary/20',
        )}
      >
        <ItemHeader className="flex-wrap basis-auto">
          <ItemTitle className="flex items-center gap-2 text-base">
            <Rss className="h-4 w-4" /> 订阅节点
          </ItemTitle>
          <span className="text-xs text-muted-foreground">
            最近刷新时间：{formatUpdatedAt(status.subscription.updatedAt)}
          </span>
        </ItemHeader>
        <ItemContent>
          <div className="flex flex-col gap-2 sm:flex-row sm:items-center">
            <div className="relative min-w-0 flex-1">
              <Rss className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                ref={urlRef}
                value={url}
                onFocus={() => setActiveField('subscription')}
                onChange={(event) => {
                  setUrl(event.target.value)
                  editing.current.url = true
                }}
                placeholder="https://example.com/subscription"
                className="pl-8 font-mono text-xs"
                disabled={busy === 'import' || busy === 'refresh'}
              />
            </div>
            <div className="flex shrink-0 items-center gap-2">
              <Button
                disabled={busy !== null || url.trim().length === 0}
                onClick={importSubscription}
              >
                <Download className="h-3.5 w-3.5" />
                {busy === 'import' ? '导入中…' : '导入'}
              </Button>
              <Button
                variant="outline"
                disabled={busy !== null || !status.subscription.configured}
                onClick={refreshSubscription}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {busy === 'refresh' ? '刷新中…' : '刷新'}
              </Button>
            </div>
          </div>
        </ItemContent>
      </Item>

      <Item
        variant="outline"
        className={cn(
          'shrink-0 flex-col flex-nowrap items-stretch gap-3 p-4',
          activeField === 'mode' && 'border-primary/50 ring-2 ring-primary/20',
        )}
      >
        <ItemHeader className="basis-auto">
          <ItemTitle className="flex items-center gap-2 text-base">
            <Route className="h-4 w-4" /> 代理模式
          </ItemTitle>
        </ItemHeader>
        <ItemContent>
          <div className="grid gap-3 sm:grid-cols-2">
            {[
              {
                value: 'global',
                label: '全局代理',
                desc: '全部流量经由所选出口节点转发',
              },
              {
                value: 'rule',
                label: '规则代理',
                desc: '按分流规则匹配，未命中流量走所选出口',
              },
            ].map((mode) => (
              <ChoiceCard
                key={mode.value}
                title={mode.label}
                description={mode.desc}
                selected={config.proxyMode === mode.value}
                disabled={busy !== null}
                onClick={() => {
                  setActiveField('mode')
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
          'min-h-0 flex-1 flex-col flex-nowrap items-stretch gap-3 p-4',
          activeField === 'rules' && 'border-primary/50 ring-2 ring-primary/20',
        )}
      >
        <ItemHeader className="basis-auto flex-wrap">
          <ItemTitle className="flex items-center gap-2 text-base">
            <ListFilter className="h-4 w-4" /> 分流规则
          </ItemTitle>
          <div className="flex flex-wrap items-center gap-2">
            <Button
              variant="outline"
              disabled={busy !== null}
              onClick={() => setConfirmReset(true)}
            >
              <RotateCcw className="h-3.5 w-3.5" />
              {busy === 'rules-reset' ? '重置中…' : '重置'}
            </Button>
            <Button
              disabled={busy !== null || !rulesDirty}
              onClick={() => void saveRules()}
            >
              <Save className="h-3.5 w-3.5" />
              {busy === 'rules-save' ? '保存中…' : '保存'}
            </Button>
          </div>
        </ItemHeader>
        <ItemContent className="flex min-h-0 flex-1 flex-col">
          <div className="min-h-0 flex-1 overflow-auto rounded-2xl border border-transparent bg-input/50 focus-within:border-ring focus-within:ring-3 focus-within:ring-ring/30">
            <Textarea
              ref={rulesRef}
              value={rulesText}
              onFocus={() => setActiveField('rules')}
              onChange={(event) => {
                setRulesText(event.target.value)
                editing.current.rules = true
              }}
              disabled={busy === 'rules-save' || busy === 'rules-reset'}
              className="h-full min-h-0 resize-none rounded-2xl border-0 field-sizing-fixed bg-transparent font-mono text-[12px] leading-relaxed focus-visible:ring-0"
              spellCheck={false}
            />
          </div>
          <div className="mt-2 flex shrink-0 flex-wrap items-center justify-between gap-2 text-xs text-muted-foreground">
            <span>共 {parseLines(rulesText).length} 条</span>
            <span>每行一条规则，保存后立即生效</span>
          </div>
        </ItemContent>
      </Item>

      <Item
        variant="outline"
        className={cn(
          'shrink-0 flex-col flex-nowrap items-stretch gap-3 p-4',
          activeField === 'refresh' && 'border-primary/50 ring-2 ring-primary/20',
        )}
      >
        <ItemHeader className="basis-auto">
          <ItemTitle className="flex items-center gap-2 text-base">
            <Timer className="h-4 w-4" /> 节点测速
          </ItemTitle>
        </ItemHeader>
        <ItemContent>
          <div className="grid gap-3 sm:grid-cols-3">
            {config.refreshMinuteOptions.map((minutes) => (
              <ChoiceCard
                key={minutes}
                title={refreshLabel(minutes)}
                selected={config.refreshMinutes === minutes}
                disabled={busy !== null}
                onClick={() => {
                  setActiveField('refresh')
                  if (config.refreshMinutes === minutes) return
                  void run('refresh-minutes', () =>
                    api.patchConfig({ refreshMinutes: minutes }),
                  )
                }}
              />
            ))}
          </div>
        </ItemContent>
      </Item>

      <ConfirmDialog
        open={confirmReset}
        onOpenChange={setConfirmReset}
        title="重置分流规则？"
        description="当前规则将被替换为内置的 20 条默认规则，此操作不可撤销。"
        confirmLabel="重置为默认"
        destructive
        busy={busy === 'rules-reset'}
        className="sm:w-[560px] sm:max-w-none"
        initialFocus={false}
        onConfirm={() => void resetRules()}
      />
    </div>
  )
}
