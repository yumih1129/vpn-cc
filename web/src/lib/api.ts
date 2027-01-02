import type {
  DashboardSnapshot,
  DelayHistorySnapshot,
  MirrorProbe,
  StorageInfo,
} from './types'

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

let memoryToken = ''

export function initToken() {
  const params = new URLSearchParams(window.location.search)
  const token = params.get('token')
  if (token) {
    memoryToken = token
    try {
      localStorage.setItem(TOKEN_KEY, token)
    } catch {
      // 本地存储不可用时回退内存令牌
    }
    params.delete('token')
    const query = params.toString()
    const next = `${window.location.pathname}${query ? `?${query}` : ''}${window.location.hash}`
    window.history.replaceState(null, '', next)
  }
}

export function getToken() {
  if (memoryToken) return memoryToken
  try {
    return localStorage.getItem(TOKEN_KEY) ?? ''
  } catch {
    return ''
  }
}

type RequestOptions = RequestInit & { allowOkFalse?: boolean }

async function request<T>(path: string, options: RequestOptions = {}): Promise<T> {
  const { allowOkFalse = false, ...requestOptions } = options
  const headers = new Headers(requestOptions.headers)
  const token = getToken()
  if (token) headers.set('X-VPN-CC-Token', token)
  if (
    requestOptions.body &&
    !(requestOptions.body instanceof FormData) &&
    !headers.has('Content-Type')
  ) {
    headers.set('Content-Type', 'application/json')
  }
  let response: Response
  try {
    response = await fetch(`${API_BASE}${path}`, { ...requestOptions, headers })
  } catch {
    throw new ApiError('无法连接本地服务，请确认 vpn-cc web 正在运行', 0)
  }
  let data: any = null
  try {
    data = await response.json()
  } catch {
    data = null
  }
  if (!response.ok || (data?.ok === false && !allowOkFalse)) {
    const errors = Array.isArray(data?.errors)
      ? data.errors.filter(Boolean).join('；')
      : ''
    const message =
      data?.error?.message ?? data?.message ?? (errors || `请求失败（HTTP ${response.status}）`)
    throw new ApiError(message, response.status, data?.error?.code)
  }
  return data as T
}

function get<T = any>(
  path: string,
  options: { signal?: AbortSignal } = {},
) {
  return request<T>(path, {
    method: 'GET',
    signal: options.signal,
    cache: 'no-store',
  })
}

function post<T = any>(
  path: string,
  body?: unknown,
  options: { allowOkFalse?: boolean } = {},
) {
  return request<T>(path, {
    method: 'POST',
    body: body === undefined ? undefined : JSON.stringify(body),
    allowOkFalse: options.allowOkFalse,
  })
}

function put<T = any>(path: string, body: unknown) {
  return request<T>(path, { method: 'PUT', body: JSON.stringify(body) })
}

export type UploadFileItem = { file: File; name: string }

export type UploadResponse = {
  ok: boolean
  message?: string
  level?: string
  installed?: string[]
  unchanged?: string[]
  warnings?: string[]
  version?: string
}

function uploadFiles(path: string, files: UploadFileItem[]) {
  const form = new FormData()
  for (const item of files) {
    form.append('files', item.file, item.name)
  }
  return request<UploadResponse>(path, { method: 'POST', body: form })
}

export const api = {
  snapshot: (signal?: AbortSignal) =>
    request<DashboardSnapshot>('/snapshot', { signal, cache: 'no-store' }),
  clearLogs: () => post<{ ok: boolean; message?: string }>('/logs/clear'),
  getUiState: () =>
    get<{
      ok: boolean
      connectionsView?: 'table' | 'topology' | null
      nodeTrendRange?: string | null
    }>('/ui-state'),
  setConnectionsView: (connectionsView: 'table' | 'topology') =>
    put('/ui-state', { connectionsView }),
  setNodeTrendRange: (nodeTrendRange: string) =>
    put('/ui-state', { nodeTrendRange }),
  startCore: () => post('/core/start'),
  stopCore: () =>
    post<{
      ok: boolean
      state?: string
      coreStopped?: boolean
      proxyRestored?: boolean
      message?: string
    }>('/core/stop', undefined, { allowOkFalse: true }),
  exitWeb: () =>
    post<{ ok: boolean; message?: string; core?: any }>('/web/exit'),
  confirmExitWeb: () => post<{ ok: boolean; message?: string }>('/web/exit/confirm'),
  selectNode: (name: string) => post('/nodes/select', { name }),
  setBackupNode: (name: string) => post('/nodes/backup', { name }),
  testNode: (name: string) => post('/nodes/test', { name }),
  nodePagePresence: (name: string) => post('/nodes/page-presence', { name }),
  clearNodePagePresence: () => post('/nodes/page-presence/clear'),
  testAllNodes: () => post('/nodes/test', { all: true }),
  nodeHistory: (name: string, range: string, signal?: AbortSignal) =>
    get<{ ok: boolean; history: DelayHistorySnapshot }>(
      `/nodes/history?name=${encodeURIComponent(name)}&range=${encodeURIComponent(range)}`,
      { signal },
    ),
  importSubscription: (url: string) => post('/subscription/import', { url }),
  addSubscription: (url: string) => post('/subscription/add', { url }),
  useSubscription: (target: string) => post('/subscription/use', { target }),
  removeSubscription: (target: string) => post('/subscription/remove', { target }),
  editSubscription: (target: string, url: string) =>
    post('/subscription/edit', { target, url }),
  refreshSubscription: (target?: string) =>
    post('/subscription/refresh', target ? { target } : {}),
  refreshAllSubscriptions: () => post('/subscription/refresh-all'),
  saveRules: (rules: string[]) => put('/rules', { rules }),
  resetRules: () => post('/rules/reset'),
  testRules: (target: string, rules: string[]) =>
    post<{
      ok: boolean
      target: string
      rule: string | null
      outboundMode: string | null
      proxyChain: string[]
    }>('/rules/test', {
      target,
      rules,
    }),
  patchConfig: (patch: Record<string, unknown>) => put('/config', patch),
  setStorageField: (field: string, value: string) =>
    put<{ ok: boolean; fieldLabel: string; storage: StorageInfo; message?: string }>(
      '/storage',
      { field, value },
    ),
  useCore: (kind: string) => post('/cores/use', { kind }),
  installCore: (target: string, force = false) =>
    post<{ ok: boolean; job: any }>('/cores/install', { target, force }),
  installCores: (targets: Array<{ target: string; force: boolean }>) =>
    post<{
      ok: boolean
      jobs: any[]
      failed: Array<{ target: string; code: number; message: string }>
      message?: string
    }>('/cores/install-batch', { targets }, { allowOkFalse: true }),
  installGeo: (force = false) =>
    post<{ ok: boolean; job: any }>('/geo/install', { force }),
  uploadCore: (target: string, files: UploadFileItem[]) =>
    uploadFiles(`/cores/${encodeURIComponent(target)}/upload`, files),
  uploadGeo: (files: UploadFileItem[]) => uploadFiles('/geo/upload', files),
  checkUpdates: () =>
    post<{ ok: boolean; message?: string; errors?: string[]; level?: string }>('/cores/check-updates', undefined, {
      allowOkFalse: true,
    }),
  addMirror: (url: string) => post('/mirrors', { url }),
  removeMirror: (target: string) => post('/mirrors/remove', { target }),
  setMirrorMode: (mode: string) => put('/mirrors/mode', { mode }),
  probeMirrors: () => post<{ ok: boolean; probes: MirrorProbe[]; message: string }>('/mirrors/probe'),
  cancelJob: (id: string) => post(`/jobs/${encodeURIComponent(id)}/cancel`),
  cancelDownload: (target: string) =>
    post(`/downloads/${encodeURIComponent(target)}/cancel`),
  restartDownload: (target: string) =>
    post<{ ok: boolean; job: any }>(`/downloads/${encodeURIComponent(target)}/restart`),
}
