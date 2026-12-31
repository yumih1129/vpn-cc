import { memo, useEffect, useMemo, useRef, useState } from 'react'
import { ChartLine } from 'lucide-react'
import {
  CartesianGrid,
  ComposedChart,
  Line,
  ResponsiveContainer,
  Scatter,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts'

import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Tabs, TabsList, TabsTrigger } from '@/components/ui/tabs'
import { api } from '@/lib/api'
import { errorMessage } from '@/lib/format'
import { cn } from '@/lib/utils'
import type { DelayHistorySnapshot } from '@/lib/types'

type RangeKey = '10min' | '30min' | '1h' | '3h' | '6h' | '24h'

const RANGES: RangeKey[] = ['10min', '30min', '1h', '3h', '6h', '24h']
const RANGE_SECONDS: Record<RangeKey, number> = {
  '10min': 10 * 60,
  '30min': 30 * 60,
  '1h': 60 * 60,
  '3h': 3 * 60 * 60,
  '6h': 6 * 60 * 60,
  '24h': 24 * 60 * 60,
}

type ChartPoint = {
  at: number
  delay: number | null
  jitter: number | null
  loss: number | null
  failure: number | null
  alive: boolean
  rawDelay: number | null
  lossRate: number | null
  rawJitter: number | null
}

type NodeLatencyTrendProps = {
  nodeName: string | null
  refreshKey?: unknown
}

function pad(value: number) {
  return value.toString().padStart(2, '0')
}

function formatAxisTime(at: number, range: RangeKey) {
  const date = new Date(at * 1000)
  if (Number.isNaN(date.getTime())) return ''
  if (range === '6h' || range === '24h') {
    return `${date.getMonth() + 1}/${date.getDate()} ${pad(date.getHours())}:${pad(date.getMinutes())}`
  }
  return `${pad(date.getHours())}:${pad(date.getMinutes())}`
}

function formatFullTime(at: number) {
  const date = new Date(at * 1000)
  if (Number.isNaN(date.getTime())) return '—'
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`
}

function historySignature(history: DelayHistorySnapshot) {
  return [
    history.name,
    history.range,
    history.current ?? '',
    history.average ?? '',
    history.p95 ?? '',
    history.successRate ?? '',
    ...history.points.map(
      (point) =>
        `${point.at}:${point.delay ?? 'none'}:${point.alive ? '1' : '0'}:${point.lossRate ?? ''}:${point.jitter ?? ''}`,
    ),
  ].join('|')
}

function TrendTooltip({
  active,
  payload,
}: {
  active?: boolean
  payload?: Array<{ payload?: ChartPoint }>
}) {
  if (!active || !payload?.length) return null
  const point = payload[0]?.payload
  if (!point) return null
  const delayText = point.alive
    ? point.rawDelay !== null
      ? `${point.rawDelay} ms`
      : '—'
    : '超时'
  const rows: Array<{ label: string; value: string; dot: string; valueClass?: string }> = [
    {
      label: '延迟',
      value: delayText,
      dot: 'bg-[#10b981]',
      valueClass: point.alive ? undefined : 'text-red-400',
    },
    {
      label: '抖动',
      value: point.rawJitter === null ? '—' : `${point.rawJitter} ms`,
      dot: 'bg-[#f59e0b]',
    },
    {
      label: '丢包',
      value: point.lossRate === null ? '—' : `${point.lossRate.toFixed(1)}%`,
      dot: 'bg-[#ef4444]',
    },
  ]
  return (
    <div className="grid min-w-[150px] max-w-xs gap-1 rounded-xl bg-foreground px-3 py-2 text-xs text-background">
      {rows.map((row) => (
        <div
          key={row.label}
          className="flex items-center justify-between gap-4 leading-none"
        >
          <span className="flex items-center gap-2 text-background/75">
            <span className={cn('h-2 w-2 shrink-0 rounded-full', row.dot)} />
            {row.label}
          </span>
          <span
            className={cn(
              'font-mono font-medium tabular-nums',
              row.valueClass ?? 'text-background',
            )}
          >
            {row.value}
          </span>
        </div>
      ))}
      <div className="mt-1 border-t border-background/15 pt-1.5 font-mono text-[11px] text-background/60 tabular-nums">
        {formatFullTime(point.at)}
      </div>
    </div>
  )
}

export const NodeLatencyTrend = memo(function NodeLatencyTrend({
  nodeName,
  refreshKey,
}: NodeLatencyTrendProps) {
  const [range, setRange] = useState<RangeKey>('10min')
  const [snapshot, setSnapshot] = useState<DelayHistorySnapshot | null>(null)
  const [error, setError] = useState<string | null>(null)
  const rangeTouchedRef = useRef(false)

  useEffect(() => {
    let cancelled = false
    void api
      .getUiState()
      .then((state) => {
        if (cancelled || rangeTouchedRef.current) return
        const saved = state.nodeTrendRange
        if (saved && (RANGES as string[]).includes(saved)) {
          setRange(saved as RangeKey)
        }
      })
      .catch(() => {})
    return () => {
      cancelled = true
    }
  }, [])

  useEffect(() => {
    if (!nodeName) {
      setSnapshot(null)
      setError(null)
      return
    }
    const controller = new AbortController()
    setError(null)
    api
      .nodeHistory(nodeName, range, controller.signal)
      .then((result) => {
        if (controller.signal.aborted) return
        setSnapshot((current) => {
          if (
            current &&
            historySignature(current) === historySignature(result.history)
          ) {
            return current
          }
          return result.history
        })
      })
      .catch((reason) => {
        if (controller.signal.aborted) return
        setSnapshot(null)
        setError(errorMessage(reason))
      })
    return () => controller.abort()
  }, [nodeName, range, refreshKey])

  const activeSnapshot = snapshot?.name === nodeName ? snapshot : null
  const points = activeSnapshot?.points ?? []
  const lastPoint = points.length > 0 ? points[points.length - 1] : null

  const currentText = lastPoint
    ? lastPoint.alive
      ? lastPoint.delay !== null
        ? `${lastPoint.delay} ms`
        : '—'
      : '超时'
    : activeSnapshot?.current !== null && activeSnapshot?.current !== undefined
      ? `${activeSnapshot.current} ms`
      : '—'
  const averageText =
    activeSnapshot?.average !== null && activeSnapshot?.average !== undefined
      ? `${activeSnapshot.average} ms`
      : '—'
  const p95Text =
    activeSnapshot?.p95 !== null && activeSnapshot?.p95 !== undefined
      ? `${activeSnapshot.p95} ms`
      : '—'
  const successText =
    activeSnapshot?.successRate !== null && activeSnapshot?.successRate !== undefined
      ? `${activeSnapshot.successRate.toFixed(1)}%`
      : '—'

  const lossText =
    activeSnapshot?.currentLossRate !== null && activeSnapshot?.currentLossRate !== undefined
      ? `${activeSnapshot.currentLossRate.toFixed(1)}%`
      : '—'
  const jitterText =
    activeSnapshot?.currentJitter !== null && activeSnapshot?.currentJitter !== undefined
      ? `${activeSnapshot.currentJitter} ms`
      : '—'

  const chartData = useMemo<ChartPoint[]>(
    () =>
      points.map((point) => ({
        at: point.at,
        delay: point.alive ? point.delay : null,
        jitter: point.jitter ?? null,
        loss: point.lossRate ?? null,
        failure: point.alive ? null : 0,
        alive: point.alive,
        rawDelay: point.delay,
        lossRate: point.lossRate ?? null,
        rawJitter: point.jitter ?? null,
      })),
    [points],
  )

  const now = Math.floor(Date.now() / 1000)
  const minuteRange = range === '10min' || range === '30min'
  const domainStart = Math.min(now - RANGE_SECONDS[range], points[0]?.at ?? now)
  const domainEnd = Math.max(now, points[points.length - 1]?.at ?? now)
  const minuteTicks = minuteRange
    ? points
        .slice()
        .sort((left, right) => left.at - right.at)
        .reduce<number[]>((ticks, point) => {
          const minute = Math.floor(point.at / 60)
          if (ticks.length === 0 || Math.floor(ticks[ticks.length - 1] / 60) !== minute) {
            ticks.push(point.at)
          }
          return ticks
        }, [])
    : undefined
  const maxDelay = points.reduce(
    (current, point) =>
      point.alive && point.delay !== null ? Math.max(current, point.delay) : current,
    10,
  )
  const maxJitter = points.reduce((current, point) => {
    const value = point.jitter ?? null
    return value !== null ? Math.max(current, value) : current
  }, 0)
  const yMax = Math.max(10, Math.ceil(Math.max(maxDelay, maxJitter) * 1.2))
  const formatYAxis = (value: number) => `${Math.round(value)}ms`

  return (
    <Card className="h-[332px] shrink-0">
      <CardHeader className="shrink-0">
        <CardTitle className="flex items-center gap-2 text-base">
          <ChartLine className="h-4 w-4 text-muted-foreground" /> 质量趋势
        </CardTitle>
      </CardHeader>
      <CardContent className="min-h-0 flex-1 overflow-x-auto pb-1">
        <div className="flex h-full min-w-[1200px] flex-col gap-4">
        <div className="grid shrink-0 grid-cols-2 gap-x-4 gap-y-2 md:grid-cols-4">
          <div className="flex min-w-0 items-center justify-between gap-3">
            <span className="shrink-0 text-sm text-muted-foreground">节点名称：</span>
            <span className="truncate text-sm" title={nodeName ?? undefined}>
              {nodeName ?? '—'}
            </span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="shrink-0 text-sm text-muted-foreground">当前延迟：</span>
            <span className="truncate font-mono text-sm">{currentText}</span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="shrink-0 text-sm text-muted-foreground">当前丢包：</span>
            <span className="truncate font-mono text-sm">{lossText}</span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="shrink-0 text-sm text-muted-foreground">当前抖动：</span>
            <span className="truncate font-mono text-sm">{jitterText}</span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="shrink-0 text-sm text-muted-foreground">平均延迟：</span>
            <span className="truncate font-mono text-sm">{averageText}</span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="shrink-0 text-sm text-muted-foreground">P95：</span>
            <span className="truncate font-mono text-sm">{p95Text}</span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="shrink-0 text-sm text-muted-foreground">成功率：</span>
            <span className="truncate font-mono text-sm text-emerald-600 dark:text-emerald-400">
              {successText}
            </span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-3">
            <span className="shrink-0 text-sm text-muted-foreground">时间范围：</span>
            <Tabs
              value={range}
              onValueChange={(value) => {
                if (typeof value !== 'string') return
                const next = value as RangeKey
                if (!(RANGES as string[]).includes(next)) return
                rangeTouchedRef.current = true
                setRange(next)
                void api.setNodeTrendRange(next).catch(() => {})
              }}
            >
              <TabsList
                aria-label="时间范围"
                className="h-6 rounded-lg border border-border/60 p-0.5"
              >
                {RANGES.map((item) => (
                  <TabsTrigger
                    key={item}
                    value={item}
                    className="h-[18px] gap-1 rounded-md px-2 py-0 text-xs leading-none"
                  >
                    {item}
                  </TabsTrigger>
                ))}
              </TabsList>
            </Tabs>
          </div>
        </div>

        <div className="flex min-h-0 flex-1 flex-col gap-2">
        <div className="flex shrink-0 items-center justify-between gap-3">
          <span className="text-sm font-medium">趋势图</span>
          <div className="flex items-center gap-3 text-sm text-muted-foreground">
            <span className="flex items-center gap-1">
              <span className="h-0.5 w-4 rounded-full bg-[#10b981]" /> 延迟
            </span>
            <span className="flex items-center gap-1">
              <span className="h-0.5 w-4 rounded-full bg-[#ef4444]" /> 丢包
            </span>
            <span className="flex items-center gap-1">
              <span className="h-0.5 w-4 rounded-full bg-[#f59e0b]" /> 抖动
            </span>
            <span className="flex items-center gap-1">
              <span className="text-[#ef4444]">×</span> 失败
            </span>
          </div>
        </div>

        <div className="min-h-0 flex-1 [&_.recharts-surface]:outline-hidden">
          {!nodeName ? (
            <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
              暂无节点
            </div>
          ) : error ? (
            <div className="flex h-full items-center justify-center text-sm text-destructive">
              {error}
            </div>
          ) : !activeSnapshot ? (
            <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
              加载中…
            </div>
          ) : points.length === 0 ? (
            <div className="flex h-full items-center justify-center text-sm text-muted-foreground">
              暂无历史数据，完成一次测速后自动记录
            </div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={chartData} margin={{ top: 6, right: 8, bottom: 0, left: 0 }}>
                <CartesianGrid
                  vertical={false}
                  stroke="var(--color-border)"
                  strokeDasharray="3 6"
                />
                <XAxis
                  dataKey="at"
                  type="number"
                  scale="time"
                  domain={[domainStart, domainEnd]}
                  ticks={minuteTicks}
                  tickFormatter={(value) => formatAxisTime(Number(value), range)}
                  tick={{ fontSize: 14, fill: 'var(--color-muted-foreground)' }}
                  tickMargin={6}
                  tickLine={false}
                  axisLine={false}
                  minTickGap={28}
                />
                <YAxis
                  yAxisId="ms"
                  width={56}
                  domain={[0, yMax]}
                  allowDecimals={false}
                  tickFormatter={(value) => formatYAxis(Number(value))}
                  tick={{ fontSize: 14, fill: 'var(--color-muted-foreground)' }}
                  tickMargin={4}
                  tickLine={false}
                  axisLine={false}
                />
                <YAxis
                  yAxisId="percent"
                  orientation="right"
                  width={44}
                  domain={[0, 100]}
                  allowDecimals={false}
                  tickFormatter={(value) => `${Math.round(Number(value))}%`}
                  tick={{ fontSize: 14, fill: 'var(--color-muted-foreground)' }}
                  tickMargin={4}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip content={<TrendTooltip />} cursor={{ stroke: 'var(--color-border)' }} />
                <Line
                  yAxisId="ms"
                  type="linear"
                  dataKey="delay"
                  stroke="#10b981"
                  strokeWidth={2}
                  dot={{ r: 2.5, strokeWidth: 1.5, fill: 'var(--color-card)', stroke: '#10b981' }}
                  activeDot={{ r: 4, fill: '#10b981', stroke: '#10b981' }}
                  connectNulls={false}
                  isAnimationActive={false}
                />
                <Line
                  yAxisId="percent"
                  type="linear"
                  dataKey="loss"
                  stroke="#ef4444"
                  strokeWidth={2}
                  dot={{ r: 2.5, strokeWidth: 1.5, fill: 'var(--color-card)', stroke: '#ef4444' }}
                  activeDot={{ r: 4, fill: '#ef4444', stroke: '#ef4444' }}
                  connectNulls={false}
                  isAnimationActive={false}
                />
                <Line
                  yAxisId="ms"
                  type="linear"
                  dataKey="jitter"
                  stroke="#f59e0b"
                  strokeWidth={2}
                  dot={{ r: 2.5, strokeWidth: 1.5, fill: 'var(--color-card)', stroke: '#f59e0b' }}
                  activeDot={{ r: 4, fill: '#f59e0b', stroke: '#f59e0b' }}
                  connectNulls={false}
                  isAnimationActive={false}
                />
                <Scatter
                  yAxisId="ms"
                  dataKey="failure"
                  shape="cross"
                  fill="#ef4444"
                  isAnimationActive={false}
                />
              </ComposedChart>
            </ResponsiveContainer>
          )}
        </div>
        </div>
        </div>
      </CardContent>
    </Card>
  )
})
