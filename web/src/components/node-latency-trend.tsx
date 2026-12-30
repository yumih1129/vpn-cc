import { memo, useEffect, useMemo, useState } from 'react'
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
  failure: number | null
  alive: boolean
  rawDelay: number | null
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
      (point) => `${point.at}:${point.delay ?? 'none'}:${point.alive ? '1' : '0'}`,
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
  return (
    <div className="grid min-w-32 max-w-xs items-start gap-1.5 rounded-xl bg-foreground px-3 py-1.5 text-xs text-background">
      <div className="flex items-center gap-2 leading-none">
        <span
          className={cn(
            'h-2.5 w-2.5 shrink-0 border',
            point.alive
              ? 'rounded-full border-emerald-500 bg-emerald-500'
              : 'rounded-[2px] border-destructive bg-destructive',
          )}
        />
        <span className="font-mono font-medium text-background tabular-nums">
          {point.alive ? (point.rawDelay !== null ? `${point.rawDelay} ms` : '—') : '超时'}
        </span>
      </div>
      <div className="font-mono text-background/70 tabular-nums">{formatFullTime(point.at)}</div>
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

  const chartData = useMemo<ChartPoint[]>(
    () =>
      points.map((point) => ({
        at: point.at,
        delay: point.alive ? point.delay : null,
        failure: point.alive ? null : 0,
        alive: point.alive,
        rawDelay: point.delay,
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
  const yMax = Math.max(10, Math.ceil(maxDelay * 1.2))

  return (
    <Card className="h-[332px] shrink-0">
      <CardHeader className="shrink-0">
        <CardTitle className="flex items-center gap-2 text-base">
          <ChartLine className="h-4 w-4 text-muted-foreground" /> 延迟趋势
        </CardTitle>
      </CardHeader>
      <CardContent className="flex min-h-0 flex-1 flex-col gap-4">
        <div className="grid shrink-0 grid-cols-2 gap-x-4 gap-y-2 md:grid-cols-3">
          <div className="flex min-w-0 items-center justify-between gap-3">
            <span className="shrink-0 text-sm text-muted-foreground">节点名称：</span>
            <span className="truncate text-sm font-semibold" title={nodeName ?? undefined}>
              {nodeName ?? '—'}
            </span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="shrink-0 text-sm text-muted-foreground">当前延迟：</span>
            <span className="truncate font-mono text-sm font-semibold">{currentText}</span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-3">
            <span className="shrink-0 text-sm text-muted-foreground">时间范围：</span>
            <div
              className="inline-flex shrink-0 items-center gap-0.5 rounded-lg bg-muted p-0.5"
              role="tablist"
              aria-label="时间范围"
            >
              {RANGES.map((item) => (
                <button
                  key={item}
                  type="button"
                  role="tab"
                  aria-selected={range === item}
                  onClick={() => setRange(item)}
                  className={cn(
                    'rounded-md px-2 py-0.5 text-sm font-medium transition-colors',
                    range === item
                      ? 'bg-background text-foreground shadow-sm'
                      : 'text-muted-foreground hover:text-foreground',
                  )}
                >
                  {item}
                </button>
              ))}
            </div>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="shrink-0 text-sm text-muted-foreground">平均延迟：</span>
            <span className="truncate font-mono text-sm font-semibold">{averageText}</span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="shrink-0 text-sm text-muted-foreground">P95：</span>
            <span className="truncate font-mono text-sm font-semibold">{p95Text}</span>
          </div>
          <div className="flex min-w-0 items-center justify-between gap-2">
            <span className="shrink-0 text-sm text-muted-foreground">成功率：</span>
            <span className="truncate font-mono text-sm font-semibold text-emerald-600 dark:text-emerald-400">
              {successText}
            </span>
          </div>
        </div>

        <div className="flex min-h-0 flex-1 flex-col gap-2">
        <div className="flex shrink-0 items-center justify-between gap-3">
          <span className="text-sm font-medium">趋势图</span>
          <div className="flex items-center gap-3 text-sm text-muted-foreground">
            <span className="flex items-center gap-1">
              <span className="h-0.5 w-4 rounded-full bg-emerald-500 dark:bg-emerald-400" /> 延迟
            </span>
            <span className="flex items-center gap-1">
              <span className="text-destructive">×</span> 失败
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
                  width={56}
                  domain={[0, yMax]}
                  allowDecimals={false}
                  tickFormatter={(value) => `${Math.round(Number(value))}ms`}
                  tick={{ fontSize: 14, fill: 'var(--color-muted-foreground)' }}
                  tickMargin={4}
                  tickLine={false}
                  axisLine={false}
                />
                <Tooltip content={<TrendTooltip />} cursor={{ stroke: 'var(--color-border)' }} />
                <Line
                  type="linear"
                  dataKey="delay"
                  stroke="#10b981"
                  strokeWidth={2}
                  dot={{ r: 2.5, strokeWidth: 1.5, fill: 'var(--color-card)', stroke: '#10b981' }}
                  activeDot={{ r: 4, fill: '#10b981', stroke: '#10b981' }}
                  connectNulls={false}
                  isAnimationActive={false}
                />
                <Scatter
                  dataKey="failure"
                  shape="cross"
                  fill="var(--destructive)"
                  isAnimationActive={false}
                />
              </ComposedChart>
            </ResponsiveContainer>
          )}
        </div>
        </div>
      </CardContent>
    </Card>
  )
})
