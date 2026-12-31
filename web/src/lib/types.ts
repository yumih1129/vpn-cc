export type ProxyMode = 'global' | 'rule'
export type CaptureMode = 'system-proxy' | 'tun'
export type CoreState = 'stopped' | 'starting' | 'running' | 'stopping'
export type AssetStatus = 'not_ready' | 'downloading' | 'ready' | 'invalid'

export interface SystemProxyStatus {
  enabled: boolean
  supported: boolean
  platform: string
  automatic: boolean
  stale: boolean
}

export interface CoreStatus {
  state: CoreState
  running: boolean
  busy: boolean
  pid: number | null
  version: string
  lastError: string
  mixedPort: number
  proxyAddress: string
  proxyMode: ProxyMode
  captureMode: CaptureMode
  systemProxy: SystemProxyStatus
  restartPending: boolean
  crashRestarts: number
}

export interface PublicNode {
  name: string
  type: string
  server: string
  port: number
  network: string
  tls: boolean
  selected: boolean
  default: boolean
  backup: boolean
  delay: number | null
  alive: boolean | null
  lossRate?: number | null
  jitter?: number | null
}

export interface DelayHistoryPoint {
  at: number
  delay: number | null
  alive: boolean
  lossRate?: number | null
  jitter?: number | null
}

export interface DelayHistorySnapshot {
  name: string
  range: string
  current: number | null
  average: number | null
  p95: number | null
  successRate: number | null
  currentLossRate?: number | null
  currentJitter?: number | null
  points: DelayHistoryPoint[]
}

export interface TrafficPoint {
  at: string
  down: number
  up: number
}

export interface TrafficSnapshot {
  down: number
  up: number
  history: TrafficPoint[]
}

export interface GeoFile {
  name: string
  status: AssetStatus
  statusLabel: string
  bytes: number
}

export interface GeoInfo {
  dir: string
  status: AssetStatus
  statusLabel: string
  files: GeoFile[]
  hint: string | null
}

export interface PlatformInfo {
  platform: string
  cpu: string
  memory: string
  detectedAt: string
}

export interface LanInfo {
  addresses: string[]
  firewall: string
  firewallLabel: string
}

export interface SkippedNode {
  index: number
  reason: string
}

export interface SubscriptionTraffic {
  upload: number
  download: number
  total: number
  expire: number | null
  fetchedAt: string | null
}

export interface SubscriptionEntry {
  id: string
  url: string
  updatedAt: string | null
  traffic?: SubscriptionTraffic | null
  nodeCount?: number
}

export interface SubscriptionInfo {
  configured: boolean
  origin: string | null
  updatedAt: string | null
  nodes: number
  selected: string | null
  skipped: SkippedNode[]
  subscriptions: SubscriptionEntry[]
}

export interface DaemonInfo {
  pid: number
  logPath: string
}

export interface WebInfo {
  pid: number
  port: number
  url: string
  logPath: string
  launchSource?: string
}

export interface StorageInfo {
  binDir: string
  configDir: string
  coreDir: string
  dataDir: string
}

export interface StatusSnapshot {
  core: CoreStatus
  kind: string
  kindLabel: string
  coreDir: string
  corePath: string
  coreFileStatus: AssetStatus
  coreFileStatusLabel: string
  geo: GeoInfo
  subscription: SubscriptionInfo
  runMode: string
  daemon: DaemonInfo | null
  web: WebInfo | null
  lan: LanInfo
  platform: PlatformInfo
  dataDir: string
  storage: StorageInfo
  time: string
}

export interface DelayTestProgress {
  testing: boolean
  trigger?: string | null
  startedAt?: string | null
  finishedAt?: string | null
  total: number
  completed: number
  alive: number
  failed: number
  updatedAt?: string | null
}

export interface SubscriptionRefreshProgress {
  refreshing: boolean
  startedAt?: string | null
  finishedAt?: string | null
  total: number
  completed: number
  succeeded: number
  failed: number
  updatedAt?: string | null
}

export interface DnsOptions {
  enabled: boolean
  domestic: string[]
  foreign: string[]
}

export interface FailoverState {
  activeNode?: string | null
  activeRole?: string | null
  defaultHealthy?: boolean | null
  backupHealthy?: boolean | null
  bothUnavailable: boolean
  switchFailed?: boolean
  switchError?: string | null
  migrationFailed?: boolean
  migrationError?: string | null
  message?: string | null
  notice?: string | null
  updatedAt?: string | null
}

export interface ConfigSnapshot {
  subscriptionUrl: string
  updatedAt: string | null
  subscriptions: SubscriptionEntry[]
  mixedPort: number
  proxyMode: ProxyMode
  proxyModeLabel: string
  captureMode: CaptureMode
  captureModeLabel: string
  refreshMinutes: number
  refreshMinuteOptions: number[]
  subscriptionRefreshHours: number
  subscriptionRefreshHourOptions: number[]
  subscriptionNextRefreshAt: string | null
  subscriptionLastCompletedAt: string | null
  subscriptionRefreshProgress: SubscriptionRefreshProgress
  nextDelayTestAt: string | null
  delayTestProgress: DelayTestProgress
  xrayConnMinutes: number
  coreType: string
  coreTypeLabel: string
  coreDir: string
  coreDirRaw: string
  blockAds: boolean
  ipv6: boolean
  lanShare: boolean
  dns: DnsOptions
  healthCheckUrl: string
  probeSamples: number
  probeConcurrency: number
  probeTimeoutMs: number
  mirrors: string[]
  mirrorMode: string
  mirrorModeLabel: string
  rules: string[]
  skipped: SkippedNode[]
  geo: GeoInfo
  failover?: FailoverState
}

export interface ConnectionRow {
  id: string
  network: string
  host: string
  port: string
  process: string
  chains: string[]
  rawChains?: string[]
  rule?: string | null
  upload: number
  download: number
  start: string
  active?: boolean
}

export interface Connections {
  connections: ConnectionRow[]
  uploadTotal: number
  downloadTotal: number
  bytesKnown: boolean
  connectionHistory?: boolean
}

export interface LogEntry {
  timestamp: string
  level: string
  message: string
  chain?: string | null
}

export interface CoreInfo {
  kind: string
  label: string
  displayName: string
  status: AssetStatus
  statusLabel: string
  path: string
  version: string | null
  latestVersion: string
  updateAvailable: boolean
  active: boolean
}

export interface Job {
  id: string
  kind: string
  target: string
  label: string
  status: 'running' | 'done' | 'error' | 'cancelled'
  percent: number | null
  speed: string | null
  message: string
  error: string | null
  startedAt: string
  finishedAt: string | null
}

export interface DashboardSnapshot {
  status: StatusSnapshot
  config: ConfigSnapshot
  nodes: PublicNode[]
  connections: Connections
  logs: LogEntry[]
  cores: CoreInfo[]
  jobs: Job[]
  traffic: TrafficSnapshot
  nodeTestRevision?: number
}

export interface MirrorProbe {
  prefix: string
  label: string
  ok: boolean
  millis: number | null
  error: string
}

export type ViewKey = 'overview' | 'nodes' | 'connections' | 'subscription' | 'core'
