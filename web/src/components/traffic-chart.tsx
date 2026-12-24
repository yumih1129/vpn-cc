import { ArrowDownToLine, ArrowUpFromLine, type LucideIcon } from 'lucide-react'
import { Area, AreaChart, CartesianGrid, XAxis, YAxis } from 'recharts'

import { ChartContainer, type ChartConfig } from '@/components/ui/chart'
import { formatRate } from '@/lib/format'
import type { TrafficSnapshot } from '@/lib/types'
import { cn } from '@/lib/utils'

interface TrafficChartProps {
  traffic: TrafficSnapshot
}

type RateChartProps = {
  title: string
  icon: LucideIcon
  iconClassName: string
  value: number
  dataKey: 'down' | 'up'
  gradientId: string
  valueClassName: string
  data: Array<{ at: string; time: string; down: number; up: number }>
}

const chartConfig = {
  down: {
    label: '下行速率',
    theme: { light: '#0284c7', dark: '#38bdf8' },
  },
  up: {
    label: '上行速率',
    theme: { light: '#7c3aed', dark: '#a78bfa' },
  },
} satisfies ChartConfig

function RateChart({
  title,
  icon: Icon,
  iconClassName,
  value,
  dataKey,
  gradientId,
  valueClassName,
  data,
}: RateChartProps) {
  return (
    <div className="relative h-[160px] overflow-hidden rounded-2xl border bg-card p-4">
      <div className="absolute left-4 top-3 z-10 flex items-center gap-2 text-sm font-medium">
        <Icon className={cn('size-4', iconClassName)} />
        {title}
      </div>
      <div
        className={cn(
          'absolute right-4 bottom-3 z-10 font-mono text-sm font-semibold tabular-nums',
          valueClassName,
        )}
      >
        {formatRate(value)}
      </div>
      <ChartContainer config={chartConfig} className="h-full w-full aspect-auto">
        <AreaChart data={data} margin={{ top: 28, right: 8, bottom: 28, left: 8 }}>
          <defs>
            <linearGradient id={gradientId} x1="0" x2="0" y1="0" y2="1">
              <stop offset="0%" stopColor={`var(--color-${dataKey})`} stopOpacity={0.28} />
              <stop offset="100%" stopColor={`var(--color-${dataKey})`} stopOpacity={0} />
            </linearGradient>
          </defs>
          <CartesianGrid
            vertical={false}
            stroke="var(--color-border)"
            strokeOpacity={0.55}
            strokeDasharray="3 6"
          />
          <XAxis dataKey="time" hide />
          <YAxis hide domain={[0, 'auto']} />
          <Area
            type="monotone"
            dataKey={dataKey}
            stroke={`var(--color-${dataKey})`}
            strokeWidth={2}
            fill={`url(#${gradientId})`}
            dot={false}
            activeDot={false}
            isAnimationActive={false}
          />
        </AreaChart>
      </ChartContainer>
    </div>
  )
}

export function TrafficChart({ traffic }: TrafficChartProps) {
  const data = (traffic.history ?? []).map((point) => ({
    ...point,
    time: point.at.slice(11, 19),
  }))

  return (
    <div className="grid shrink-0 gap-4 lg:grid-cols-2">
      <RateChart
        title="下行速率"
        icon={ArrowDownToLine}
        iconClassName="text-sky-600 dark:text-sky-400"
        value={traffic.down}
        dataKey="down"
        gradientId="traffic-down-fill"
        valueClassName="text-sky-600 dark:text-sky-400"
        data={data}
      />
      <RateChart
        title="上行速率"
        icon={ArrowUpFromLine}
        iconClassName="text-violet-600 dark:text-violet-400"
        value={traffic.up}
        dataKey="up"
        gradientId="traffic-up-fill"
        valueClassName="text-violet-600 dark:text-violet-400"
        data={data}
      />
    </div>
  )
}
