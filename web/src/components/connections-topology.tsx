import { useEffect, useMemo, useState } from 'react'
import type { CSSProperties, ReactNode } from 'react'
import { Activity, ArrowDownToLine, ArrowUpFromLine, Cable, Cpu, Globe2 } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import {
  Tooltip,
  TooltipContent,
  TooltipProvider,
  TooltipTrigger,
} from '@/components/ui/tooltip'
import { TableEmptyState } from '@/components/table-empty-state'
import {
  ConnectionsEmptyIllustration,
  ConnectionsHistoryEmptyIllustration,
  CoreStoppedIllustration,
} from '@/components/table-empty-illustrations'
import { formatBytes, formatClock, formatDelay, formatRate } from '@/lib/format'
import {
  buildConnectionsTopology,
  type ConnectionRateState,
  type ConnectionsTopologyData,
  type TopologyBranch,
  type TopologyBranchKind,
} from '@/lib/connections-topology'
import type { DashboardSnapshot } from '@/lib/types'
import { cn } from '@/lib/utils'

const STAGE_WIDTH = 1500
const STAGE_HEIGHT = 580
const BRANCH_X = 807
const BRANCH_WIDTH = 300
const BRANCH_HEIGHT = 90
const BRANCH_GAP = 26

const APP_BOX = { x: 19, y: 206, w: 210, h: 168 }
const INGRESS_BOX = { x: 275, y: 220, w: 200, h: 140 }
const CORE_BOX = { x: 523, y: 215, w: 230, h: 150 }
const TARGET_BOX = { x: 1161, y: 140, w: 320, h: 300 }

const NODE_BASE =
  'absolute z-10 flex flex-col overflow-hidden rounded-2xl border border-border bg-card p-3 text-card-foreground shadow-sm ring-1 ring-foreground/5 transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40 dark:ring-foreground/10'

const BRANCH_BASE =
  'absolute z-10 flex flex-col justify-center gap-0.5 overflow-hidden rounded-xl border border-border bg-card px-3 py-1.5 text-card-foreground shadow-sm ring-1 ring-foreground/5 transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring/40 dark:ring-foreground/10'

const NODE_BADGE = 'h-5 px-2 py-0 text-xs leading-none'

type EdgeKind = 'common' | TopologyBranchKind

interface TopologyEdge {
  id: string
  d: string
  kind: EdgeKind
  rate: number
  flowing: boolean
}

function branchHasDataFlow(branch: TopologyBranch, topology: ConnectionsTopologyData) {
  if (branch.kind === 'reject') return false
  if (!topology.bytesKnown) return branch.connections > 0
  if (topology.sampling) return false
  return branch.uploadRate + branch.downloadRate > 0
}

const EDGE_TONES: Record<EdgeKind, { line: string; marker: string }> = {
  common: { line: 'text-chart-1', marker: 'url(#topology-arrow-common)' },
  proxy: { line: 'text-chart-2', marker: 'url(#topology-arrow-proxy)' },
  direct: { line: 'text-emerald-500 dark:text-emerald-400', marker: 'url(#topology-arrow-direct)' },
  reject: { line: 'text-destructive', marker: 'url(#topology-arrow-reject)' },
}

function boxStyle(box: { x: number; y: number; w: number; h: number }): CSSProperties {
  return {
    left: `${(box.x / STAGE_WIDTH) * 100}%`,
    top: `${(box.y / STAGE_HEIGHT) * 100}%`,
    width: `${(box.w / STAGE_WIDTH) * 100}%`,
    height: `${(box.h / STAGE_HEIGHT) * 100}%`,
  }
}

const APP_STYLE = boxStyle(APP_BOX)
const INGRESS_STYLE = boxStyle(INGRESS_BOX)
const CORE_STYLE = boxStyle(CORE_BOX)
const TARGET_STYLE = boxStyle(TARGET_BOX)

function usePrefersReducedMotion() {
  const [reduced, setReduced] = useState(() => {
    if (typeof window === 'undefined') return false
    return window.matchMedia('(prefers-reduced-motion: reduce)').matches
  })
  useEffect(() => {
    const media = window.matchMedia('(prefers-reduced-motion: reduce)')
    const update = () => setReduced(media.matches)
    media.addEventListener('change', update)
    return () => media.removeEventListener('change', update)
  }, [])
  return reduced
}

function formatCompactRate(value: number) {
  if (!Number.isFinite(value) || value <= 0) return '0'
  const units = ['B', 'K', 'M', 'G', 'T']
  let size = value
  let index = 0
  while (size >= 1024 && index < units.length - 1) {
    size /= 1024
    index += 1
  }
  const digits = index === 0 ? 0 : size >= 100 ? 0 : 1
  return `${size.toFixed(digits)}${units[index]}`
}

function compactHost(host: string, maxLength = 26) {
  if (host.length <= maxLength) return host
  const parts = host.split('.')
  const suffix =
    parts.length >= 3
      ? parts.slice(-3).join('.')
      : host.slice(-Math.min(16, Math.floor(maxLength * 0.6)))
  const prefixLength = maxLength - suffix.length - 1
  if (prefixLength >= 4) {
    return `${host.slice(0, prefixLength)}…${suffix}`
  }
  const head = Math.max(4, Math.floor(maxLength * 0.45))
  return `${host.slice(0, head)}…${host.slice(-(maxLength - head - 1))}`
}

function formatTotalRate(value: number, bytesKnown: boolean, sampling: boolean) {
  if (!bytesKnown) return '—'
  if (sampling) return '采样中'
  return formatRate(value)
}

function captureModeBadgeClass(mode: string) {
  return mode === 'tun'
    ? 'border-violet-500/30 bg-violet-500/15 text-violet-800 dark:bg-violet-500/20 dark:text-violet-200'
    : 'border-slate-500/30 bg-slate-500/15 text-slate-800 dark:bg-slate-500/20 dark:text-slate-200'
}

function proxyModeBadgeClass(mode: string) {
  return mode === 'rule'
    ? 'border-sky-500/30 bg-sky-500/15 text-sky-800 dark:bg-sky-500/20 dark:text-sky-200'
    : 'border-orange-500/30 bg-orange-500/15 text-orange-800 dark:bg-orange-500/20 dark:text-orange-200'
}

function BranchMetrics({
  branch,
  topology,
}: {
  branch: TopologyBranch
  topology: ConnectionsTopologyData
}) {
  if (branch.kind === 'reject') {
    return (
      <div className="truncate font-mono text-xs tabular-nums text-muted-foreground">
        {branch.connections} 次拦截
      </div>
    )
  }
  const activeLabel = topology.history ? '记录' : '活跃'
  const statsLine = `${activeLabel} ${branch.connections} · 进程 ${branch.processCount}`
  return (
    <>
      <div className="flex items-center gap-1.5 font-mono text-xs tabular-nums whitespace-nowrap text-muted-foreground">
        {branch.kind === 'proxy' ? (
          <span className="shrink-0">延迟 {formatDelay(branch.delay, branch.alive)}</span>
        ) : null}
        {!topology.bytesKnown ? (
          <span>速率 —</span>
        ) : topology.sampling ? (
          <span>速率采样中</span>
        ) : (
          <>
            <span className="inline-flex min-w-0 items-center gap-1 text-sky-600 dark:text-sky-400">
              <ArrowDownToLine className="size-3.5 shrink-0" aria-hidden="true" />
              {formatCompactRate(branch.downloadRate)}
            </span>
            <span className="inline-flex min-w-0 items-center gap-1 text-violet-600 dark:text-violet-400">
              <ArrowUpFromLine className="size-3.5 shrink-0" aria-hidden="true" />
              {formatCompactRate(branch.uploadRate)}
            </span>
          </>
        )}
      </div>
      <div className="truncate font-mono text-xs tabular-nums text-muted-foreground">
        {statsLine}
      </div>
    </>
  )
}

function branchRole(branch: TopologyBranch) {
  if (branch.aggregate) return `聚合 ${branch.aggregateCount}`
  if (branch.default) return '默认'
  if (branch.backup) return '备用'
  return null
}

function branchStatusLabel(branch: TopologyBranch) {
  if (branch.kind === 'reject') return '已拦截'
  if (branch.kind === 'direct') return '直连'
  if (branch.aggregate) return `聚合 ${branch.aggregateCount} 个活跃代理节点`
  if (branch.alive === false) return '不可用'
  if (branch.default && branch.selected) return '默认节点（当前）'
  if (branch.backup && branch.selected) return '备用节点（当前）'
  if (branch.default) return '默认节点'
  if (branch.backup) return '备用节点'
  if (branch.selected) return '当前节点'
  return '活跃节点'
}

function branchConnectionLabel(branch: TopologyBranch, topology: ConnectionsTopologyData) {
  if (branch.kind === 'reject') return `${branch.connections} 次拦截`
  return topology.history ? `${branch.connections} 条访问日志` : `${branch.connections} 条活动连接`
}

function branchTooltip(branch: TopologyBranch, topology: ConnectionsTopologyData) {
  const protocolLine = branch.protocol
    ? `${branch.protocol.toUpperCase()} · ${branch.network || 'tcp'}${branch.tls ? ' · TLS' : ''}`
    : null
  const endpoint =
    branch.server !== null && branch.port !== null ? `${branch.server}:${branch.port}` : null
  const rateContent = topology.bytesKnown ? (
    topology.sampling ? (
      <span>速率：采样中</span>
    ) : (
      <>
        <span className="inline-flex items-center gap-1">
          <ArrowDownToLine className="size-3 shrink-0" aria-hidden="true" />
          {formatRate(branch.downloadRate)}
        </span>
        <span className="inline-flex items-center gap-1">
          <ArrowUpFromLine className="size-3 shrink-0" aria-hidden="true" />
          {formatRate(branch.uploadRate)}
        </span>
      </>
    )
  ) : (
    <span>速率：—（当前核心不提供单连接字节）</span>
  )
  return (
    <>
      <div className="font-medium">{branch.name}</div>
      <div className="text-background/70">{branchStatusLabel(branch)}</div>
      <div>{branchConnectionLabel(branch, topology)}</div>
      {branch.kind !== 'reject' ? (
        <>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-background/70">
            {rateContent}
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-background/70">
            <span className="inline-flex items-center gap-1">
              <ArrowDownToLine className="size-3 shrink-0" aria-hidden="true" />
              累计 {topology.bytesKnown ? formatBytes(branch.downloadTotal) : '—'}
            </span>
            <span className="inline-flex items-center gap-1">
              <ArrowUpFromLine className="size-3 shrink-0" aria-hidden="true" />
              累计 {topology.bytesKnown ? formatBytes(branch.uploadTotal) : '—'}
            </span>
          </div>
          <div className="text-background/70">活跃目标：{branch.targets} 个</div>
          <div className="text-background/70">
            进程数：{branch.processCount}（按当前分支去重）
          </div>
        </>
      ) : null}
      {protocolLine ? <div className="text-background/70">{protocolLine}</div> : null}
      {endpoint ? <div className="font-mono text-background/70">{endpoint}</div> : null}
      {branch.kind === 'proxy' && !branch.aggregate && branch.delay !== null ? (
        <div className="text-background/70">延迟：{formatDelay(branch.delay, branch.alive)}</div>
      ) : null}
      {branch.alive === false ? <div className="text-background/70">健康检查：不可用</div> : null}
      {branch.rules.length > 0 ? (
        <div className="pt-1 text-background/70">
          命中规则
          <div className="mt-0.5 grid gap-0.5">
            {branch.rules.map((rule) => (
              <span key={rule} className="font-mono break-all">
                {rule}
              </span>
            ))}
          </div>
        </div>
      ) : null}
    </>
  )
}

function NodeTooltip({
  className,
  style,
  tooltip,
  children,
}: {
  className: string
  style: CSSProperties
  tooltip: ReactNode
  children: ReactNode
}) {
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <div className={className} style={style} tabIndex={0}>
            {children}
          </div>
        }
      />
      <TooltipContent side="bottom" sideOffset={8} align="center" className="max-w-xs">
        <div className="grid gap-1 text-left">{tooltip}</div>
      </TooltipContent>
    </Tooltip>
  )
}

function LegendItem({ className, label }: { className: string; label: string }) {
  return (
    <span className="inline-flex items-center gap-1.5 whitespace-nowrap">
      <span className={cn('h-0.5 w-4 rounded-full', className)} />
      {label}
    </span>
  )
}

const PARTICLE_FADE_KEY_TIMES = '0;0.12;0.26;0.74;0.88;1'

function FlowParticle({
  d,
  radius,
  duration,
  begin,
  reverse = false,
  className,
}: {
  d: string
  radius: number
  duration: string
  begin: string
  reverse?: boolean
  className: string
}) {
  return (
    <circle r={0} opacity={0} className={className}>
      <animateMotion
        path={d}
        dur={duration}
        begin={begin}
        repeatCount="indefinite"
        keyPoints={reverse ? '1;0' : undefined}
        keyTimes={reverse ? '0;1' : undefined}
        calcMode={reverse ? 'linear' : undefined}
      />
      <animate
        attributeName="r"
        values={`0;0;${radius};${radius};0;0`}
        keyTimes={PARTICLE_FADE_KEY_TIMES}
        dur={duration}
        begin={begin}
        repeatCount="indefinite"
        calcMode="linear"
      />
      <animate
        attributeName="opacity"
        values="0;0;1;1;0;0"
        keyTimes={PARTICLE_FADE_KEY_TIMES}
        dur={duration}
        begin={begin}
        repeatCount="indefinite"
        calcMode="linear"
      />
    </circle>
  )
}

export function ConnectionsTopology({
  data,
  rateState,
}: {
  data: DashboardSnapshot
  rateState: ConnectionRateState
}) {
  const { connections, status } = data
  const rows = connections.connections
  const topology = useMemo(
    () => buildConnectionsTopology(data, rateState),
    [data, rateState],
  )
  const reducedMotion = usePrefersReducedMotion()

  const layout = useMemo(() => {
    const count = topology.branches.length
    const total = count * BRANCH_HEIGHT + Math.max(0, count - 1) * BRANCH_GAP
    const start = (STAGE_HEIGHT - total) / 2
    const items = topology.branches.map((branch, index) => {
      const y = start + index * (BRANCH_HEIGHT + BRANCH_GAP)
      return { branch, y, cy: y + BRANCH_HEIGHT / 2 }
    })
    const totalRate = topology.totalUploadRate + topology.totalDownloadRate
    const branchFlows = new Map(
      items.map((item) => [item.branch.key, branchHasDataFlow(item.branch, topology)]),
    )
    const commonFlowing = items.some((item) => branchFlows.get(item.branch.key) === true)
    const targetItems = items.filter((item) => item.branch.kind !== 'reject')
    const edges: TopologyEdge[] = [
      {
        id: 'common:app-ingress',
        d: 'M229 290 H275',
        kind: 'common',
        rate: totalRate,
        flowing: commonFlowing,
      },
      {
        id: 'common:ingress-core',
        d: 'M475 290 H523',
        kind: 'common',
        rate: totalRate,
        flowing: commonFlowing,
      },
    ]
    items.forEach((item) => {
      const rate = item.branch.uploadRate + item.branch.downloadRate
      const flowing = branchFlows.get(item.branch.key) === true
      edges.push({
        id: `core:${item.branch.key}`,
        d: `M753 290 C780 290 780 ${item.cy} 807 ${item.cy}`,
        kind: item.branch.kind,
        rate,
        flowing,
      })
      if (item.branch.kind === 'reject') return
      const targetIndex = targetItems.findIndex(
        (target) => target.branch.key === item.branch.key,
      )
      const anchorY =
        TARGET_BOX.y +
        36 +
        ((targetIndex + 1) / (targetItems.length + 1)) * (TARGET_BOX.h - 72)
      edges.push({
        id: `target:${item.branch.key}`,
        d: `M1107 ${item.cy} C1134 ${item.cy} 1134 ${anchorY} 1161 ${anchorY}`,
        kind: item.branch.kind,
        rate,
        flowing,
      })
    })
    return { items, edges }
  }, [topology])

  if (rows.length === 0) {
    const history = topology.history
    return (
      <div className="min-h-0 flex-1 overflow-auto rounded-xl border border-border/60 bg-background/25">
        <TableEmptyState
          illustration={
            history ? (
              <ConnectionsHistoryEmptyIllustration />
            ) : status.core.running ? (
              <ConnectionsEmptyIllustration />
            ) : (
              <CoreStoppedIllustration />
            )
          }
          title={
            history ? '暂无访问日志' : status.core.running ? '暂无活动连接' : '核心未运行'
          }
          description={
            history
              ? '有访问记录后将自动生成拓扑'
              : status.core.running
                ? '有活动连接后将自动生成拓扑'
                : '启动核心后显示拓扑'
          }
        />
      </div>
    )
  }

  const visibleBranchKinds = new Set(layout.items.map((item) => item.branch.kind))

  const appTooltip = (
    <>
      <div className="font-medium">应用进程</div>
      <div className="text-background/70">
        {rows.length} 条{topology.history ? '访问日志记录' : '活动连接'} ·{' '}
        {topology.processCount} 个进程
      </div>
      {topology.topProcesses.length > 0 ? (
        <div className="grid gap-0.5 pt-0.5">
          {topology.topProcesses.map((process) => (
            <div key={process.name} className="flex items-center justify-between gap-4">
              <span className="min-w-0 flex-1 truncate font-mono">{process.name}</span>
              <span className="shrink-0 font-mono tabular-nums text-background/70">
                {process.connections}
              </span>
            </div>
          ))}
        </div>
      ) : (
        <div className="text-background/70">暂无进程信息</div>
      )}
      <div className="pt-1 text-background/70">
        连接数可相加；进程数为全局去重，同一进程可出现在多个分支或目标。
      </div>
    </>
  )

  const ingressTooltip = (
    <>
      <div className="font-medium">本地代理入口</div>
      <div className="font-mono text-background/70">{topology.ingressAddress}</div>
      <div className="text-background/70">流量接管：{topology.captureModeLabel}</div>
      <div className="text-background/70">协议：HTTP / SOCKS</div>
    </>
  )

  const coreTooltip = (
    <>
      <div className="font-medium">代理核心</div>
      <div className="text-background/70">
        {topology.coreKindLabel || topology.coreKind} ·{' '}
        {topology.coreRunning ? '运行中' : '未运行'}
      </div>
      <div className="text-background/70">代理模式：{topology.proxyModeLabel}</div>
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-background/70">
        <span className="inline-flex items-center gap-1">
          <ArrowDownToLine className="size-3 shrink-0" aria-hidden="true" />
          {formatTotalRate(topology.totalDownloadRate, topology.bytesKnown, topology.sampling)}
        </span>
        <span className="inline-flex items-center gap-1">
          <ArrowUpFromLine className="size-3 shrink-0" aria-hidden="true" />
          {formatTotalRate(topology.totalUploadRate, topology.bytesKnown, topology.sampling)}
        </span>
      </div>
      <div className="text-background/70">
        {topology.history ? '访问日志聚合，约 3 秒更新' : '实时连接聚合，约 1 秒更新'}
      </div>
    </>
  )

  const targetActiveLabel = topology.history ? '记录' : '活跃'
  const targetTooltip = (
    <>
      <div className="font-medium">目标网络</div>
      <div className="text-background/70">
        按目标域名 / IP 聚合（不含拒绝连接），按连接数排序；进程按目标去重，同一进程可出现在多个目标
      </div>
      {topology.targets.map((target) => (
        <div key={target.host} className="flex items-start justify-between gap-3">
          <span className="min-w-0 flex-1 break-all font-mono">{target.host}</span>
          <span className="shrink-0 font-mono tabular-nums text-background/70">
            {targetActiveLabel} {target.connections} · 进程 {target.processCount}
          </span>
        </div>
      ))}
      {topology.hiddenTargets > 0 ? (
        <div className="text-background/70">
          其他 {topology.hiddenTargets} 个目标 · {targetActiveLabel}{' '}
          {topology.hiddenTargetConnections} · 进程 {topology.hiddenTargetProcesses}
        </div>
      ) : null}
    </>
  )

  return (
    <TooltipProvider>
      <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl border border-border/60 bg-background/25">
        <div className="flex min-h-0 flex-1 overflow-auto p-3">
          <div className="relative m-auto h-[520px] max-h-full min-h-[500px] w-full max-w-[1400px] min-w-[1100px] shrink-0">
            <svg
              viewBox={`0 0 ${STAGE_WIDTH} ${STAGE_HEIGHT}`}
              preserveAspectRatio="none"
              className="pointer-events-none absolute inset-0 h-full w-full"
              aria-hidden="true"
            >
              <defs>
                <marker
                  id="topology-arrow-common"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" className="fill-chart-1" />
                </marker>
                <marker
                  id="topology-arrow-proxy"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" className="fill-chart-2" />
                </marker>
                <marker
                  id="topology-arrow-direct"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" className="fill-emerald-500" />
                </marker>
                <marker
                  id="topology-arrow-reject"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 0 L 10 5 L 0 10 z" className="fill-destructive" />
                </marker>
              </defs>

              {layout.edges.map((edge) => {
                const tone = EDGE_TONES[edge.kind]
                const intensity = Math.min(1, Math.max(0.12, edge.rate / (8 * 1024 * 1024)))
                const dashStyle: CSSProperties = {
                  strokeDasharray: '5 7',
                  strokeLinecap: 'round',
                  strokeWidth: edge.flowing ? 1.4 + intensity * 1.8 : 1.4,
                  opacity: edge.flowing ? 0.92 : 0.32,
                  ...(edge.flowing && !reducedMotion
                    ? { animation: 'topology-flow 1.2s linear infinite' }
                    : {}),
                }
                return (
                  <g key={edge.id}>
                    <path
                      d={edge.d}
                      fill="none"
                      stroke="currentColor"
                      vectorEffect="non-scaling-stroke"
                      className={tone.line}
                      style={{
                        strokeLinecap: 'round',
                        strokeWidth: 6 + intensity * 5,
                        opacity: edge.flowing ? 0.08 + intensity * 0.06 : 0,
                      }}
                    />
                    <path
                      d={edge.d}
                      fill="none"
                      stroke="currentColor"
                      vectorEffect="non-scaling-stroke"
                      className={tone.line}
                      style={dashStyle}
                      markerStart={tone.marker}
                      markerEnd={tone.marker}
                    />
                  </g>
                )
              })}

              {!reducedMotion
                ? layout.edges
                    .filter((edge) => edge.flowing)
                    .map((edge) => (
                      <g key={`particles:${edge.id}`} className="pointer-events-none">
                        {[0, 1].map((index) => (
                          <FlowParticle
                            key={`forward:${index}`}
                            d={edge.d}
                            radius={2.5}
                            duration={edge.kind === 'reject' ? '2.2s' : '2.1s'}
                            begin={`${index * 0.65}s`}
                            className="fill-foreground"
                          />
                        ))}
                        {edge.kind !== 'reject'
                          ? [0, 1].map((index) => (
                              <FlowParticle
                                key={`response:${index}`}
                                d={edge.d}
                                radius={2.1}
                                duration="2.8s"
                                begin={`${index * 0.8 + 0.35}s`}
                                reverse
                                className="fill-chart-1"
                              />
                            ))
                          : null}
                      </g>
                    ))
                : null}
            </svg>

            <NodeTooltip
              className={cn(NODE_BASE, 'justify-between')}
              style={APP_STYLE}
              tooltip={appTooltip}
            >
              <div className="flex items-center gap-1.5">
                <Activity className="size-4 shrink-0 text-muted-foreground" />
                <span className="truncate text-sm font-medium">应用进程</span>
                <span className="ml-auto size-1.5 shrink-0 rounded-full bg-emerald-500" />
              </div>
              {topology.topProcesses.length > 0 ? (
                <div className="rounded-lg border border-border/60 bg-muted/30 p-1">
                  {topology.topProcesses.map((process, index) => (
                    <div
                      key={process.name}
                      className={cn(
                        'flex items-center justify-between gap-2 px-1.5 py-0.5 text-xs',
                        index > 0 && 'border-t border-border/40',
                      )}
                    >
                      <span className="min-w-0 flex-1 truncate font-mono text-foreground/85">
                        {process.name}
                      </span>
                      <span className="shrink-0 font-mono tabular-nums text-muted-foreground">
                        {process.connections}
                      </span>
                    </div>
                  ))}
                </div>
              ) : (
                <div className="truncate text-xs text-muted-foreground">暂无进程信息</div>
              )}
              <div className="flex flex-wrap items-center gap-1">
                <Badge variant="secondary" className={NODE_BADGE}>
                  {rows.length} {topology.history ? '记录' : '连接'}
                </Badge>
                <Badge
                  variant="outline"
                  className={NODE_BADGE}
                  title="全局去重进程数；同一进程可出现在多个分支或目标"
                >
                  {topology.processCount} 进程
                </Badge>
              </div>
            </NodeTooltip>

            <NodeTooltip
              className={cn(NODE_BASE, 'justify-between')}
              style={INGRESS_STYLE}
              tooltip={ingressTooltip}
            >
              <div className="flex items-center gap-1.5">
                <Cable className="size-4 shrink-0 text-muted-foreground" />
                <span className="truncate text-sm font-medium">本地入口</span>
                <span className="ml-auto size-1.5 shrink-0 rounded-full bg-emerald-500" />
              </div>
              <div className="grid gap-1 text-xs">
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">协议</span>
                  <span className="min-w-0 truncate text-right font-mono text-foreground/85">
                    HTTP · SOCKS
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">本机代理</span>
                  <span
                    title={topology.ingressAddress}
                    className="min-w-0 truncate text-right font-mono text-foreground/85"
                  >
                    {topology.ingressAddress}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-2">
                  <span className="shrink-0 text-muted-foreground">流量接管</span>
                  <Badge
                    variant="outline"
                    className={cn(
                      NODE_BADGE,
                      'shrink-0 font-semibold',
                      captureModeBadgeClass(topology.captureMode),
                    )}
                  >
                    {topology.captureModeLabel}
                  </Badge>
                </div>
              </div>
            </NodeTooltip>

            <NodeTooltip
              className={cn(NODE_BASE, 'justify-center gap-1.5')}
              style={CORE_STYLE}
              tooltip={coreTooltip}
            >
              <div className="flex items-center gap-1.5">
                <Cpu className="size-4 shrink-0 text-muted-foreground" />
                <span className="truncate text-sm font-medium">代理核心</span>
                <span
                  className={cn(
                    'ml-auto size-1.5 shrink-0 rounded-full',
                    topology.coreRunning ? 'bg-emerald-500' : 'bg-muted-foreground',
                  )}
                />
              </div>
              <div className="grid gap-1 text-xs">
                <div className="flex items-center justify-between gap-1">
                  <span className="shrink-0 text-muted-foreground">核心类型</span>
                  <span
                    title={`${topology.coreKindLabel || topology.coreKind} · ${
                      topology.coreRunning ? '运行中' : '未运行'
                    }`}
                    className="min-w-0 truncate text-right font-mono text-foreground/85"
                  >
                    {topology.coreKindLabel || topology.coreKind} ·{' '}
                    {topology.coreRunning ? '运行中' : '未运行'}
                  </span>
                </div>
                <div className="flex items-center justify-between gap-1">
                  <span className="shrink-0 text-muted-foreground">代理模式</span>
                  <Badge
                    variant="outline"
                    className={cn(
                      NODE_BADGE,
                      'shrink-0 font-semibold',
                      proxyModeBadgeClass(topology.proxyMode),
                    )}
                  >
                    {topology.proxyModeLabel}
                  </Badge>
                </div>
              </div>
              {topology.bytesKnown && !topology.sampling ? (
                <div className="flex items-center justify-between gap-2 border-t border-border/50 pt-1.5 font-mono text-xs tabular-nums whitespace-nowrap">
                  <span className="inline-flex items-center gap-1 text-sky-600 dark:text-sky-400">
                    <ArrowDownToLine className="size-3.5 shrink-0" aria-hidden="true" />
                    {formatCompactRate(topology.totalDownloadRate)}
                  </span>
                  <span className="inline-flex items-center gap-1 text-violet-600 dark:text-violet-400">
                    <ArrowUpFromLine className="size-3.5 shrink-0" aria-hidden="true" />
                    {formatCompactRate(topology.totalUploadRate)}
                  </span>
                </div>
              ) : (
                <div className="truncate border-t border-border/50 pt-1.5 font-mono text-xs text-muted-foreground">
                  {topology.bytesKnown ? '速率采样中' : '速率 —'}
                </div>
              )}
            </NodeTooltip>

            {layout.items.map(({ branch, y }) => {
              const style: CSSProperties = {
                left: `${(BRANCH_X / STAGE_WIDTH) * 100}%`,
                top: `${(y / STAGE_HEIGHT) * 100}%`,
                width: `${(BRANCH_WIDTH / STAGE_WIDTH) * 100}%`,
                height: `${(BRANCH_HEIGHT / STAGE_HEIGHT) * 100}%`,
              }
              const role = branchRole(branch)
              const dotClass =
                branch.alive === false
                  ? 'bg-destructive'
                  : branch.kind === 'reject'
                    ? 'bg-destructive'
                    : 'bg-emerald-500'
              return (
                <NodeTooltip
                  key={branch.key}
                  className={cn(
                    BRANCH_BASE,
                    branch.selected && 'border-primary/60 ring-2 ring-primary/15',
                    branch.alive === false && 'border-destructive/60 ring-2 ring-destructive/20',
                    branch.aggregate && 'border-dashed',
                  )}
                  style={style}
                  tooltip={branchTooltip(branch, topology)}
                >
                  <div className="flex min-w-0 items-center gap-1.5">
                    <span className={cn('size-2 shrink-0 rounded-full', dotClass)} />
                    <span className="min-w-0 flex-1 truncate text-sm font-medium">
                      {branch.name}
                    </span>
                    {role === '默认' || role === '备用' ? (
                      <span
                        title={role === '默认' ? '默认节点' : '备用节点'}
                        className={cn(
                          'ml-auto shrink-0 text-xs font-medium',
                          role === '默认'
                            ? 'text-primary'
                            : 'text-amber-600 dark:text-amber-400',
                        )}
                      >
                        {role}
                      </span>
                    ) : role ? (
                      <Badge
                        variant="outline"
                        className={cn('ml-auto shrink-0', NODE_BADGE)}
                      >
                        {role}
                      </Badge>
                    ) : null}
                  </div>
                  <BranchMetrics branch={branch} topology={topology} />
                </NodeTooltip>
              )
            })}

            <NodeTooltip
              className={cn(NODE_BASE, 'justify-start')}
              style={TARGET_STYLE}
              tooltip={targetTooltip}
            >
              <div className="flex items-center gap-1.5">
                <Globe2 className="size-4 shrink-0 text-muted-foreground" />
                <span className="truncate text-sm font-medium">目标网络</span>
              </div>
              <div className="truncate text-xs text-muted-foreground">按域名 / IP 聚合</div>
              <div className="mt-1.5 grid gap-0.5 border-t border-border/50 pt-1.5">
                <div className="grid grid-cols-[minmax(0,1fr)_2rem_2rem] gap-x-2 px-1.5 text-xs text-muted-foreground">
                  <span />
                  <span className="text-right" title="不含拒绝连接与未知目标">
                    {targetActiveLabel}
                  </span>
                  <span
                    className="text-right"
                    title="按目标去重，同一进程可出现在多个目标"
                  >
                    进程
                  </span>
                </div>
                {topology.targets.length === 0 ? (
                  <div className="px-1.5 text-xs text-muted-foreground">暂无目标</div>
                ) : (
                  topology.targets.map((target) => (
                    <div
                      key={target.host}
                      className="grid grid-cols-[minmax(0,1fr)_2rem_2rem] items-center gap-x-2 rounded-md px-1.5 py-0.5 text-xs transition-colors hover:bg-muted/40"
                    >
                      <span
                        title={target.host}
                        className="min-w-0 truncate font-mono text-foreground/80"
                      >
                        {compactHost(target.host)}
                      </span>
                      <span className="text-right font-mono tabular-nums text-muted-foreground">
                        {target.connections}
                      </span>
                      <span className="text-right font-mono tabular-nums text-muted-foreground">
                        {target.processCount}
                      </span>
                    </div>
                  ))
                )}
                {topology.hiddenTargets > 0 ? (
                  <div className="grid grid-cols-[minmax(0,1fr)_2rem_2rem] items-center gap-x-2 border-t border-border/50 px-1.5 pt-1.5 text-xs text-muted-foreground">
                    <span className="truncate">其他 {topology.hiddenTargets} 个目标</span>
                    <span className="text-right font-mono tabular-nums">
                      {topology.hiddenTargetConnections}
                    </span>
                    <span className="text-right font-mono tabular-nums">
                      {topology.hiddenTargetProcesses}
                    </span>
                  </div>
                ) : null}
              </div>
            </NodeTooltip>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 border-t border-border/60 px-3 py-1.5 text-xs text-muted-foreground">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <LegendItem className="bg-chart-1" label="入口 / 核心" />
            {visibleBranchKinds.has('proxy') ? (
              <LegendItem className="bg-chart-2" label="代理" />
            ) : null}
            {visibleBranchKinds.has('direct') ? (
              <LegendItem className="bg-emerald-500" label="直连" />
            ) : null}
            {visibleBranchKinds.has('reject') ? (
              <LegendItem className="bg-destructive" label="拒绝" />
            ) : null}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <span title="连接数可相加；全局、分支、目标的进程数分别按各自范围去重，因此分组进程数之和可能大于全局进程数；拒绝连接不进入目标网络">
              连接可相加 · 进程按分组去重
            </span>
            <span>{topology.history ? '访问日志聚合 · 约 3 秒更新' : '实时连接 · 1 秒更新'}</span>
            {topology.bytesKnown && topology.sampling ? (
              <Badge variant="outline" className={NODE_BADGE}>
                速率采样中
              </Badge>
            ) : null}
            {topology.hiddenProxyNodes > 0 ? (
              <span>
                另有 {topology.hiddenProxyNodes} 个代理节点 · {topology.hiddenProxyConnections}{' '}
                {topology.history ? '条记录' : '连接'}
              </span>
            ) : null}
            {topology.truncated ? (
              <span>基于当前{topology.history ? '日志' : '连接'}列表</span>
            ) : null}
            <span className="font-mono tabular-nums">{formatClock(topology.updatedAt)}</span>
          </div>
        </div>
      </div>
    </TooltipProvider>
  )
}
