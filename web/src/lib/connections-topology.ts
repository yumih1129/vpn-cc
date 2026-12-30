import { useEffect, useRef, useState } from 'react'
import type {
  ConfigSnapshot,
  ConnectionRow,
  Connections,
  CoreStatus,
  DashboardSnapshot,
  PublicNode,
  StatusSnapshot,
} from './types'

const MAX_TOPOLOGY_BRANCHES = 5
const MAX_TOPOLOGY_TARGETS = 6
const MAX_TOP_PROCESSES = 3
const CONNECTION_LIST_LIMIT = 150
const MAX_BRANCH_RULES = 4

const DIRECT_NAMES = new Set(['DIRECT', 'PASS', 'COMPATIBLE'])
const REJECT_NAMES = new Set(['REJECT', 'REJECT-DROP', 'REJECT-TINYGIF'])

export interface TopologyRate {
  upload: number
  download: number
}

export type TopologyRates = Record<string, TopologyRate>

export interface ConnectionRateState {
  rates: TopologyRates
  sampling: boolean
}

export type TopologyBranchKind = 'proxy' | 'direct' | 'reject'

export interface TopologyBranch {
  key: string
  kind: TopologyBranchKind
  name: string
  connections: number
  uploadRate: number
  downloadRate: number
  uploadTotal: number
  downloadTotal: number
  targets: number
  selected: boolean
  backup: boolean
  default: boolean
  alive: boolean | null
  delay: number | null
  protocol: string | null
  network: string | null
  tls: boolean
  server: string | null
  port: number | null
  rules: string[]
  processCount: number
  aggregate: boolean
  aggregateCount: number
}

export interface TopologyTarget {
  host: string
  connections: number
  processCount: number
  uploadRate: number
  downloadRate: number
  uploadTotal: number
  downloadTotal: number
  branches: number
}

export interface ConnectionsTopologyData {
  totalConnections: number
  processCount: number
  topProcesses: Array<{ name: string; connections: number }>
  totalUploadRate: number
  totalDownloadRate: number
  branches: TopologyBranch[]
  hiddenProxyNodes: number
  hiddenProxyConnections: number
  targets: TopologyTarget[]
  hiddenTargets: number
  hiddenTargetConnections: number
  hiddenTargetProcesses: number
  bytesKnown: boolean
  history: boolean
  sampling: boolean
  truncated: boolean
  updatedAt: string
  ingressAddress: string
  coreKind: string
  coreKindLabel: string
  coreRunning: boolean
  proxyMode: string
  proxyModeLabel: string
  captureMode: string
  captureModeLabel: string
}

interface BranchAccumulator {
  key: string
  kind: TopologyBranchKind
  name: string
  connections: number
  uploadRate: number
  downloadRate: number
  uploadTotal: number
  downloadTotal: number
  targetHosts: Set<string>
  processes: Set<string>
  rules: string[]
}

interface TargetAccumulator {
  host: string
  connections: number
  processes: Set<string>
  uploadRate: number
  downloadRate: number
  uploadTotal: number
  downloadTotal: number
  branches: Set<string>
}

function classifyBranch(row: ConnectionRow) {
  const raw = (row.chains[0] ?? row.rawChains?.[0] ?? '').trim()
  const upper = raw.toUpperCase()
  if (DIRECT_NAMES.has(upper)) {
    return { key: 'direct', kind: 'direct' as const, name: 'DIRECT' }
  }
  if (REJECT_NAMES.has(upper)) {
    return { key: 'reject', kind: 'reject' as const, name: 'REJECT' }
  }
  return {
    key: `proxy:${raw || 'unknown'}`,
    kind: 'proxy' as const,
    name: raw || '未知出口',
  }
}

function pushUniqueRule(rules: string[], raw: string | null | undefined) {
  const value = (raw ?? '').trim()
  if (!value || rules.includes(value) || rules.length >= MAX_BRANCH_RULES) return
  rules.push(value)
}

function emptyAccumulator(
  key: string,
  kind: TopologyBranchKind,
  name: string,
): BranchAccumulator {
  return {
    key,
    kind,
    name,
    connections: 0,
    uploadRate: 0,
    downloadRate: 0,
    uploadTotal: 0,
    downloadTotal: 0,
    targetHosts: new Set<string>(),
    processes: new Set<string>(),
    rules: [],
  }
}

function branchHasTraffic(
  branch: BranchAccumulator,
  bytesKnown: boolean,
  sampling: boolean,
) {
  if (!bytesKnown || sampling) return branch.connections > 0
  if (branch.kind === 'reject') return branch.connections > 0
  return branch.uploadRate + branch.downloadRate > 0
}

function mergeAccumulators(
  items: BranchAccumulator[],
  key: string,
  name: string,
): BranchAccumulator {
  const merged: BranchAccumulator = {
    key,
    kind: 'proxy',
    name,
    connections: 0,
    uploadRate: 0,
    downloadRate: 0,
    uploadTotal: 0,
    downloadTotal: 0,
    targetHosts: new Set<string>(),
    processes: new Set<string>(),
    rules: [],
  }
  for (const item of items) {
    merged.connections += item.connections
    merged.uploadRate += item.uploadRate
    merged.downloadRate += item.downloadRate
    merged.uploadTotal += item.uploadTotal
    merged.downloadTotal += item.downloadTotal
    item.targetHosts.forEach((host) => merged.targetHosts.add(host))
    item.processes.forEach((process) => merged.processes.add(process))
    for (const rule of item.rules) pushUniqueRule(merged.rules, rule)
  }
  return merged
}

function toBranch(
  accumulator: BranchAccumulator,
  node: PublicNode | undefined,
  aggregateCount: number,
): TopologyBranch {
  return {
    key: accumulator.key,
    kind: accumulator.kind,
    name: accumulator.name,
    connections: accumulator.connections,
    uploadRate: accumulator.uploadRate,
    downloadRate: accumulator.downloadRate,
    uploadTotal: accumulator.uploadTotal,
    downloadTotal: accumulator.downloadTotal,
    targets: accumulator.targetHosts.size,
    selected: node?.selected ?? false,
    backup: node?.backup ?? false,
    default: node?.default ?? false,
    alive: node?.alive ?? null,
    delay: node?.delay ?? null,
    protocol: node?.type ?? null,
    network: node?.network ?? null,
    tls: node?.tls ?? false,
    server: node?.server ?? null,
    port: node?.port ?? null,
    rules: accumulator.rules,
    processCount: accumulator.processes.size,
    aggregate: accumulator.key === 'proxy:__other__',
    aggregateCount,
  }
}

function buildProcessSummary(rows: ConnectionRow[]) {
  const counts = new Map<string, number>()
  for (const row of rows) {
    const name = row.process.trim()
    if (!name) continue
    counts.set(name, (counts.get(name) ?? 0) + 1)
  }
  const topProcesses = [...counts.entries()]
    .map(([name, connections]) => ({ name, connections }))
    .sort((left, right) => {
      if (right.connections !== left.connections) {
        return right.connections - left.connections
      }
      return left.name.localeCompare(right.name, 'zh-CN')
    })
    .slice(0, MAX_TOP_PROCESSES)
  return { processCount: counts.size, topProcesses }
}

function buildTargets(
  accumulators: Map<string, TargetAccumulator>,
): {
  targets: TopologyTarget[]
  hiddenTargets: number
  hiddenTargetConnections: number
  hiddenTargetProcesses: number
} {
  const all = [...accumulators.values()]
    .map((item) => ({
      host: item.host,
      connections: item.connections,
      processCount: item.processes.size,
      processes: item.processes,
      uploadRate: item.uploadRate,
      downloadRate: item.downloadRate,
      uploadTotal: item.uploadTotal,
      downloadTotal: item.downloadTotal,
      branches: item.branches.size,
    }))
    .sort((left, right) => {
      if (right.connections !== left.connections) {
        return right.connections - left.connections
      }
      const leftRate = left.uploadRate + left.downloadRate
      const rightRate = right.uploadRate + right.downloadRate
      if (rightRate !== leftRate) return rightRate - leftRate
      const leftTotal = left.uploadTotal + left.downloadTotal
      const rightTotal = right.uploadTotal + right.downloadTotal
      if (rightTotal !== leftTotal) return rightTotal - leftTotal
      return left.host.localeCompare(right.host, 'zh-CN')
    })
  const picked = all.slice(0, MAX_TOPOLOGY_TARGETS)
  const rest = all.slice(MAX_TOPOLOGY_TARGETS)
  const hiddenProcesses = new Set<string>()
  for (const item of rest) {
    item.processes.forEach((process) => hiddenProcesses.add(process))
  }
  return {
    targets: picked.map(({ processes, ...target }) => target),
    hiddenTargets: rest.length,
    hiddenTargetConnections: rest.reduce((sum, item) => sum + item.connections, 0),
    hiddenTargetProcesses: hiddenProcesses.size,
  }
}

function resolveCoreStatus(status: StatusSnapshot): CoreStatus {
  return status.core
}

function resolveModeLabels(
  status: StatusSnapshot,
  config: ConfigSnapshot,
): { proxyModeLabel: string; captureModeLabel: string } {
  return {
    proxyModeLabel:
      config.proxyModeLabel || (status.core.proxyMode === 'global' ? '全局代理' : '规则模式'),
    captureModeLabel:
      config.captureModeLabel ||
      (status.core.captureMode === 'tun' ? 'TUN' : '系统代理'),
  }
}

export function buildConnectionsTopology(
  data: DashboardSnapshot,
  rateState: ConnectionRateState,
): ConnectionsTopologyData {
  const { connections, nodes, status, config } = data
  const rows = connections.connections
  const rates = rateState.rates
  const core = resolveCoreStatus(status)
  const history =
    connections.connectionHistory === true ||
    (status.core.running && status.kind === 'xray' && !connections.bytesKnown)
  const { proxyModeLabel, captureModeLabel } = resolveModeLabels(status, config)

  const branchMap = new Map<string, BranchAccumulator>()
  const targetMap = new Map<string, TargetAccumulator>()
  let totalUploadRate = 0
  let totalDownloadRate = 0

  for (const row of rows) {
    const branchMeta = classifyBranch(row)
    let branch = branchMap.get(branchMeta.key)
    if (!branch) {
      branch = emptyAccumulator(branchMeta.key, branchMeta.kind, branchMeta.name)
      branchMap.set(branchMeta.key, branch)
    }

    const rate = rates[row.id]
    const uploadRate = rate?.upload ?? 0
    const downloadRate = rate?.download ?? 0
    branch.connections += 1
    branch.uploadRate += uploadRate
    branch.downloadRate += downloadRate
    branch.uploadTotal += row.upload
    branch.downloadTotal += row.download
    const processName = row.process.trim()
    if (processName) branch.processes.add(processName)
    pushUniqueRule(branch.rules, row.rule)
    totalUploadRate += uploadRate
    totalDownloadRate += downloadRate

    if (branchMeta.kind !== 'reject') {
      const host = row.host.trim()
      if (host && host !== '未知目标') branch.targetHosts.add(host)
    }
  }

  const directAccumulator =
    branchMap.get('direct') ?? emptyAccumulator('direct', 'direct', 'DIRECT')
  branchMap.set('direct', directAccumulator)
  const rejectAccumulator =
    branchMap.get('reject') ?? emptyAccumulator('reject', 'reject', 'REJECT')
  branchMap.set('reject', rejectAccumulator)

  const requiredProxyNames = new Set<string>()
  for (const node of nodes) {
    if (!(node.default || node.backup || node.selected)) continue
    requiredProxyNames.add(node.name)
    const key = `proxy:${node.name}`
    if (!branchMap.has(key)) {
      branchMap.set(key, emptyAccumulator(key, 'proxy', node.name))
    }
  }

  for (const row of rows) {
    const branchMeta = classifyBranch(row)
    if (branchMeta.kind === 'reject') continue
    const host = row.host.trim()
    if (!host || host === '未知目标') continue
    const rate = rates[row.id]
    let target = targetMap.get(host)
    if (!target) {
      target = {
        host,
        connections: 0,
        processes: new Set<string>(),
        uploadRate: 0,
        downloadRate: 0,
        uploadTotal: 0,
        downloadTotal: 0,
        branches: new Set<string>(),
      }
      targetMap.set(host, target)
    }
    target.connections += 1
    const processName = row.process.trim()
    if (processName) target.processes.add(processName)
    target.uploadRate += rate?.upload ?? 0
    target.downloadRate += rate?.download ?? 0
    target.uploadTotal += row.upload
    target.downloadTotal += row.download
    target.branches.add(branchMeta.key)
  }

  const nodeByName = new Map<string, PublicNode>()
  for (const node of nodes) nodeByName.set(node.name, node)

  const proxyAccumulators = [...branchMap.values()]
    .filter(
      (item) =>
        item.kind === 'proxy' &&
        (requiredProxyNames.has(item.name) ||
          branchHasTraffic(item, connections.bytesKnown, rateState.sampling)),
    )
    .sort((left, right) => {
      const leftNode = nodeByName.get(left.name)
      const rightNode = nodeByName.get(right.name)
      const leftRank = leftNode?.selected ? 0 : leftNode?.default ? 1 : leftNode?.backup ? 2 : 3
      const rightRank = rightNode?.selected ? 0 : rightNode?.default ? 1 : rightNode?.backup ? 2 : 3
      if (leftRank !== rightRank) return leftRank - rightRank
      const leftTotal = left.uploadTotal + left.downloadTotal
      const rightTotal = right.uploadTotal + right.downloadTotal
      if (rightTotal !== leftTotal) return rightTotal - leftTotal
      return left.name.localeCompare(right.name, 'zh-CN')
    })

  const requiredCount = proxyAccumulators.filter((item) =>
    requiredProxyNames.has(item.name),
  ).length
  const reserved = 2
  const proxyBudget = Math.max(1, MAX_TOPOLOGY_BRANCHES - reserved)
  let visibleProxies = proxyAccumulators
  let overflowAccumulator: BranchAccumulator | null = null
  let hiddenProxyNodes = 0
  let hiddenProxyConnections = 0

  if (proxyAccumulators.length > proxyBudget) {
    const overflowStart = proxyBudget - 1
    const overflow = proxyAccumulators.slice(overflowStart)
    const requiresFullVisible = requiredCount >= proxyBudget
    if (!requiresFullVisible && proxyBudget >= 2) {
      visibleProxies = proxyAccumulators.slice(0, overflowStart)
      hiddenProxyNodes = overflow.length
      hiddenProxyConnections = overflow.reduce((sum, item) => sum + item.connections, 0)
      overflowAccumulator = mergeAccumulators(overflow, 'proxy:__other__', '其他代理节点')
    } else {
      visibleProxies = proxyAccumulators.slice(0, proxyBudget)
      const hidden = proxyAccumulators.slice(proxyBudget)
      hiddenProxyNodes = hidden.length
      hiddenProxyConnections = hidden.reduce((sum, item) => sum + item.connections, 0)
    }
  }

  const branches: TopologyBranch[] = []
  for (const item of visibleProxies) {
    branches.push(toBranch(item, nodeByName.get(item.name), 1))
  }
  if (overflowAccumulator) {
    branches.push(toBranch(overflowAccumulator, undefined, hiddenProxyNodes))
  }
  branches.push(toBranch(directAccumulator, undefined, 1))
  branches.push(toBranch(rejectAccumulator, undefined, 1))

  const { processCount, topProcesses } = buildProcessSummary(rows)
  const { targets, hiddenTargets, hiddenTargetConnections, hiddenTargetProcesses } =
    buildTargets(targetMap)

  return {
    totalConnections: rows.length,
    processCount,
    topProcesses,
    totalUploadRate,
    totalDownloadRate,
    branches,
    hiddenProxyNodes,
    hiddenProxyConnections,
    targets,
    hiddenTargets,
    hiddenTargetConnections,
    hiddenTargetProcesses,
    bytesKnown: connections.bytesKnown,
    history,
    sampling: rateState.sampling,
    truncated: rows.length >= CONNECTION_LIST_LIMIT,
    updatedAt: status.time,
    ingressAddress: core.proxyAddress || `127.0.0.1:${core.mixedPort}`,
    coreKind: status.kind,
    coreKindLabel: status.kindLabel,
    coreRunning: core.running,
    proxyMode: core.proxyMode,
    proxyModeLabel,
    captureMode: core.captureMode,
    captureModeLabel,
  }
}

export function useConnectionRates(connections: Connections): ConnectionRateState {
  const previousRef = useRef<{
    at: number
    rows: Map<string, { upload: number; download: number }>
  } | null>(null)
  const [state, setState] = useState<ConnectionRateState>({
    rates: {},
    sampling: true,
  })

  useEffect(() => {
    const rows = connections.connections
    if (!connections.bytesKnown) {
      previousRef.current = null
      setState((current) =>
        current.sampling === false && Object.keys(current.rates).length === 0
          ? current
          : { rates: {}, sampling: false },
      )
      return
    }
    if (rows.length === 0) {
      previousRef.current = null
      setState((current) =>
        current.sampling && Object.keys(current.rates).length === 0
          ? current
          : { rates: {}, sampling: true },
      )
      return
    }

    const now = Date.now()
    const previous = previousRef.current
    const nextRows = new Map<string, { upload: number; download: number }>()
    for (const row of rows) {
      nextRows.set(row.id, { upload: row.upload, download: row.download })
    }

    const rates: TopologyRates = {}
    if (previous) {
      const elapsed = Math.max((now - previous.at) / 1000, 0.2)
      for (const row of rows) {
        const old = previous.rows.get(row.id)
        if (!old) continue
        const upload = Math.max(0, row.upload - old.upload) / elapsed
        const download = Math.max(0, row.download - old.download) / elapsed
        if (upload > 0 || download > 0) {
          rates[row.id] = { upload, download }
        }
      }
    }

    previousRef.current = { at: now, rows: nextRows }
    setState({ rates, sampling: !previous })
  }, [connections])

  return state
}
