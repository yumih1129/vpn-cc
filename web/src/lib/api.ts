import type { DashboardSnapshot, MirrorProbe } from './types'

const TOKEN_KEY = 'vpn-cc-token'
const API_BASE = '/api/v1'

export class ApiError extends Error {
  status: number
  code?: number

  constructor(message: string, status: number, code?: number) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.code = code
  }
}

export function initToken() {
  const params = new URLSearchParams(window.location.search)
  const token = params.get('token')
  if (token) {
    localStorage.setItem(TOKEN_KEY, token)
    params.delete('token')
    const query = params.toString()
    const next = `${window.location.pathname}${query ? `?${query}` : ''}${window.location.hash}`
    window.history.replaceState(null, '', next)
  }
}

export function getToken() {
  return localStorage.getItem(TOKEN_KEY) ?? ''
}

async function request<T>(path: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers)
  const token = getToken()
  if (token) headers.set('X-VPN-CC-Token', token)
  if (options.body && !headers.has('Content-Type')) {
    headers.set('Content-Type', 'application/json')
  }
  let response: Response
  try {
    response = await fetch(`${API_BASE}${path}`, { ...options, headers })
  } catch {
    throw new ApiError('无法连接本地服务，请确认 vpn-cc web 正在运行', 0)
  }
  let data: any = null
  try {
    data = await response.json()
  } catch {
    data = null
  }
  if (!response.ok || data?.ok === false) {
    const message = data?.error?.message ?? `请求失败（HTTP ${response.status}）`
    throw new ApiError(message, response.status, data?.error?.code)
  }
  return data as T
}

function post<T = any>(path: string, body?: unknown) {
  return request<T>(path, {
    method: 'POST',
    body: body === undefined ? undefined : JSON.stringify(body),
  })
}

function put<T = any>(path: string, body: unknown) {
  return request<T>(path, { method: 'PUT', body: JSON.stringify(body) })
}

export const api = {
  snapshot: () => request<DashboardSnapshot>('/snapshot'),
  startCore: () => post('/core/start'),
  stopCore: () => post('/core/stop'),
  selectNode: (name: string) => post('/nodes/select', { name }),
  testNode: (name: string) => post('/nodes/test', { name }),
  testAllNodes: () => post('/nodes/test', { all: true }),
  importSubscription: (url: string) => post('/subscription/import', { url }),
  refreshSubscription: () => post('/subscription/refresh'),
  saveRules: (rules: string[]) => put('/rules', { rules }),
  resetRules: () => post('/rules/reset'),
  patchConfig: (patch: Record<string, unknown>) => put('/config', patch),
  useCore: (kind: string) => post('/cores/use', { kind }),
  installCore: (target: string, force = false) =>
    post<{ ok: boolean; job: any }>('/cores/install', { target, force }),
  installGeo: (force = false) =>
    post<{ ok: boolean; job: any }>('/geo/install', { force }),
  checkUpdates: () => post('/cores/check-updates'),
  addMirror: (url: string) => post('/mirrors', { url }),
  removeMirror: (target: string) => post('/mirrors/remove', { target }),
  setMirrorMode: (mode: string) => put('/mirrors/mode', { mode }),
  probeMirrors: () => post<{ ok: boolean; probes: MirrorProbe[]; message: string }>('/mirrors/probe'),
  cancelJob: (id: string) => post(`/jobs/${encodeURIComponent(id)}/cancel`),
}

const EVENT_NAMES = [
  'snapshot',
  'status',
  'config',
  'cores',
  'nodes',
  'connections',
  'logs',
  'traffic',
  'job',
  'toast',
] as const

export function subscribeEvents(
  onEvent: (event: string, data: any) => void,
  onConnectionChange: (connected: boolean) => void,
) {
  const token = getToken()
  const source = new EventSource(`${API_BASE}/events?token=${encodeURIComponent(token)}`)
  const listeners: Array<[string, (event: MessageEvent) => void]> = EVENT_NAMES.map((name) => [
    name,
    (event: MessageEvent) => {
      try {
        onEvent(name, JSON.parse(event.data))
      } catch {
        // 忽略无法解析的事件
      }
    },
  ])
  for (const [name, listener] of listeners) {
    source.addEventListener(name, listener as EventListener)
  }
  source.onopen = () => onConnectionChange(true)
  source.onerror = () => onConnectionChange(false)
  return () => {
    for (const [name, listener] of listeners) {
      source.removeEventListener(name, listener as EventListener)
    }
    source.close()
  }
}
