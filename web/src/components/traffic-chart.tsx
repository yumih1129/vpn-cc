import { formatRate } from '@/lib/format'
import type { TrafficSnapshot } from '@/lib/types'

interface TrafficChartProps {
  traffic: TrafficSnapshot
}

const WIDTH = 640
const HEIGHT = 180
const PADDING_X = 10
const PADDING_Y = 14

function buildPath(values: number[], max: number) {
  if (values.length === 0) return { line: '', area: '' }
  const usableWidth = WIDTH - PADDING_X * 2
  const usableHeight = HEIGHT - PADDING_Y * 2
  const step = values.length > 1 ? usableWidth / (values.length - 1) : 0
  const points = values.map((value, index) => {
    const ratio = max > 0 ? value / max : 0
    const x = PADDING_X + step * index
    const y = HEIGHT - PADDING_Y - ratio * usableHeight
    return [x, y] as const
  })
  const line = points
    .map(([x, y], index) => `${index === 0 ? 'M' : 'L'} ${x.toFixed(1)} ${y.toFixed(1)}`)
    .join(' ')
  const firstX = points[0][0]
  const lastX = points[points.length - 1][0]
  const area = `${line} L ${lastX.toFixed(1)} ${HEIGHT - PADDING_Y} L ${firstX.toFixed(1)} ${
    HEIGHT - PADDING_Y
  } Z`
  return { line, area }
}

export function TrafficChart({ traffic }: TrafficChartProps) {
  const history = traffic.history ?? []
  const max = Math.max(1, ...history.map((point) => Math.max(point.down, point.up)))
  const downPath = buildPath(
    history.map((point) => point.down),
    max,
  )
  const upPath = buildPath(
    history.map((point) => point.up),
    max,
  )
  const latest = history[history.length - 1]
  const hasData = history.length > 0

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-end justify-between gap-4">
        <div className="flex items-center gap-8">
          <div>
            <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-muted-foreground/80">
              下行速率
            </div>
            <div className="mt-1 flex items-center gap-2 text-[26px] font-semibold tabular-nums tracking-[-0.03em] text-sky-600 dark:text-sky-400">
              <span className="inline-block h-2 w-2 rounded-full bg-sky-500 shadow-[0_0_0_4px_rgba(14,165,233,0.12)]" />
              {formatRate(traffic.down)}
            </div>
          </div>
          <div>
            <div className="text-[11px] font-medium uppercase tracking-[0.06em] text-muted-foreground/80">
              上行速率
            </div>
            <div className="mt-1 flex items-center gap-2 text-[26px] font-semibold tabular-nums tracking-[-0.03em] text-violet-600 dark:text-violet-400">
              <span className="inline-block h-2 w-2 rounded-full bg-violet-500 shadow-[0_0_0_4px_rgba(139,92,246,0.12)]" />
              {formatRate(traffic.up)}
            </div>
          </div>
        </div>
        <div className="text-[11px] text-muted-foreground">
          {hasData ? `最近 ${history.length} 个采样 · ${latest?.at ?? ''}` : '暂无流量采样'}
        </div>
      </div>
      <div className="relative h-[190px] w-full overflow-hidden rounded-xl border border-border/60 bg-gradient-to-b from-background/70 to-background/30">
        {hasData ? (
          <svg
            viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
            preserveAspectRatio="none"
            className="h-full w-full"
            role="img"
            aria-label="上下行速率曲线"
          >
            <defs>
              <linearGradient id="traffic-down" x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor="#0A84FF" stopOpacity="0.32" />
                <stop offset="100%" stopColor="#0A84FF" stopOpacity="0" />
              </linearGradient>
              <linearGradient id="traffic-up" x1="0" x2="0" y1="0" y2="1">
                <stop offset="0%" stopColor="#BF5AF2" stopOpacity="0.26" />
                <stop offset="100%" stopColor="#BF5AF2" stopOpacity="0" />
              </linearGradient>
            </defs>
            {[0.25, 0.5, 0.75].map((ratio) => (
              <line
                key={ratio}
                x1={0}
                x2={WIDTH}
                y1={(HEIGHT - PADDING_Y) * ratio}
                y2={(HEIGHT - PADDING_Y) * ratio}
                stroke="currentColor"
                strokeOpacity="0.07"
                strokeDasharray="3 6"
              />
            ))}
            <path d={downPath.area} fill="url(#traffic-down)" />
            <path d={downPath.line} fill="none" stroke="#0A84FF" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
            <path d={upPath.line} fill="none" stroke="#BF5AF2" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
          </svg>
        ) : (
          <div className="flex h-full items-center justify-center text-[13px] text-muted-foreground">
            启动核心后将显示实时上下行速率曲线
          </div>
        )}
      </div>
    </div>
  )
}
