import { useEffect, useRef, useState } from 'react'
import { toast } from '@/lib/toast'
import {
  ArrowRightLeft,
  Check,
  CheckCircle2,
  CircleAlert,
  CloudDownload,
  Cpu,
  FileCheck,
  FolderOpen,
  Gauge,
  Globe2,
  Hash,
  Monitor,
  Network,
  Plus,
  RefreshCw,
  RotateCcw,
  Server,
  Trash2,
  Upload,
  Wifi,
  X,
} from 'lucide-react'
import { ConfirmDialog } from '@/components/confirm-dialog'
import { CoreUploadDialog, type UploadTarget } from '@/components/core-upload-dialog'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Card, CardContent, CardHeader, CardTitle } from '@/components/ui/card'
import { Input } from '@/components/ui/input'
import {
  Item,
  ItemContent,
  ItemMedia,
} from '@/components/ui/item'
import { Progress } from '@/components/ui/progress'
import { Switch } from '@/components/ui/switch'
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from '@/components/ui/table'
import { useConcurrentActions } from '@/hooks/use-action'
import { api, type UploadFileItem } from '@/lib/api'
import type { AssetStatus, Job, MirrorProbe, StorageInfo } from '@/lib/types'
import { cn } from '@/lib/utils'
import type { ViewProps } from './types'

type CoreViewProps = ViewProps & {
  onDirtyChange?: (dirty: boolean) => void
  coreBusy: string | null
  onStartCore: () => void
  onStopCore: () => void
}

const MIRROR_MODES = [
  { value: 'mixed', label: '混合探索' },
  { value: 'direct', label: '直链优先' },
  { value: 'mirror', label: '镜像优先' },
]

const STORAGE_FIELDS = [
  { key: 'bin', label: '程序目录', infoKey: 'binDir' },
  { key: 'config', label: '配置目录', infoKey: 'configDir' },
  { key: 'core', label: '核心目录', infoKey: 'coreDir' },
  { key: 'data', label: '数据目录', infoKey: 'dataDir' },
] as const

type StorageKey = (typeof STORAGE_FIELDS)[number]['key']

function storageDraftsFromInfo(info: StorageInfo): Record<StorageKey, string> {
  return {
    bin: info.binDir,
    config: info.configDir,
    core: info.coreDir,
    data: info.dataDir,
  }
}

function mirrorLabel(prefix: string) {
  const value = prefix.trim().replace(/^https?:\/\//, '')
  return value.split('/')[0] || prefix
}

function assetStatusClass(status: AssetStatus) {
  switch (status) {
    case 'ready':
      return 'border-emerald-500/20 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
    case 'downloading':
      return 'border-sky-500/20 bg-sky-500/10 text-sky-700 dark:text-sky-400'
    case 'invalid':
      return 'border-destructive/20 bg-destructive/10 text-destructive'
    default:
      return 'bg-muted text-muted-foreground'
  }
}

function assetStatusTextClass(status: AssetStatus) {
  switch (status) {
    case 'ready':
      return 'text-emerald-600 dark:text-emerald-400'
    case 'downloading':
      return 'text-sky-600 dark:text-sky-400'
    case 'invalid':
      return 'text-destructive'
    default:
      return 'text-muted-foreground'
  }
}

function AssetStatusIcon({ status }: { status: AssetStatus }) {
  if (status === 'ready') return <CheckCircle2 className="h-3 w-3" />
  if (status === 'invalid') return <CircleAlert className="h-3 w-3" />
  return <CloudDownload className="h-3 w-3" />
}

function runningJobFor(jobs: Job[], target: string) {
  return jobs.find(
    (job) =>
      job.status === 'running' &&
      (target === 'geo'
        ? job.target === 'geo' || job.kind === 'geo'
        : job.target === target),
  )
}

function InfoLine({
  label,
  value,
  mono,
}: {
  label: string
  value: string
  mono?: boolean
}) {
  return (
    <div className="flex min-w-0 gap-1.5">
      <span className="shrink-0 text-muted-foreground">{label}：</span>
      <span className={cn('min-w-0 break-all', mono && 'font-mono')}>{value}</span>
    </div>
  )
}

export function CoreView({
  data,
  connected,
  refresh,
  onDirtyChange,
  coreBusy,
  onStartCore,
  onStopCore,
}: CoreViewProps) {
  const { status, config } = data
  const { busyKeys, isBusy, run } = useConcurrentActions(connected, refresh)
  const [coreDir, setCoreDir] = useState(config.coreDirRaw)
  const [port, setPort] = useState(String(config.mixedPort))
  const [mirrorInput, setMirrorInput] = useState('')
  const [probes, setProbes] = useState<MirrorProbe[] | null>(null)
  const [selectedTargets, setSelectedTargets] = useState<string[]>([])
  const [uploadTarget, setUploadTarget] = useState<UploadTarget | null>(null)
  const [confirmMirror, setConfirmMirror] = useState<{
    mirror: string
    index: number
  } | null>(null)
  const [storageDrafts, setStorageDrafts] = useState<Record<StorageKey, string>>(
    () => storageDraftsFromInfo(status.storage),
  )
  const storageEditingRef = useRef<Partial<Record<StorageKey, boolean>>>({})
  const storageAttemptRef = useRef<Partial<Record<StorageKey, string>>>({})
  const storageTimerRef = useRef<Partial<Record<StorageKey, number>>>({})
  const [listSelection, setListSelection] = useState(0)
  const editing = useRef({ coreDir: false, port: false })
  const mirrorInputRef = useRef<HTMLInputElement>(null)
  const selectedListRowRef = useRef<HTMLTableRowElement>(null)
  const listNavigatedRef = useRef(false)
  const dirAttemptRef = useRef<string | null>(null)
  const portAttemptRef = useRef<string | null>(null)
  const dirTimerRef = useRef<number | null>(null)
  const portTimerRef = useRef<number | null>(null)

  useEffect(() => {
    if (!editing.current.coreDir) setCoreDir(config.coreDirRaw)
  }, [config.coreDirRaw])
  useEffect(() => {
    if (!editing.current.port) setPort(String(config.mixedPort))
  }, [config.mixedPort])
  const coreRunning = status.core.running
  const coreLocked = status.core.state !== 'stopped' || status.core.busy
  const coreKindLocked =
    status.core.busy ||
    status.core.state === 'starting' ||
    status.core.state === 'stopping'
  const coreActionDisabled =
    coreBusy !== null ||
    status.core.busy ||
    (coreRunning
      ? status.core.state !== 'running'
      : status.core.state !== 'stopped')
  const dirty =
    coreDir.trim() !== config.coreDirRaw.trim() ||
    port !== String(config.mixedPort) ||
    mirrorInput.length > 0

  useEffect(() => {
    if (coreDir.trim() === config.coreDirRaw.trim()) editing.current.coreDir = false
  }, [coreDir, config.coreDirRaw])
  useEffect(() => {
    if (port === String(config.mixedPort)) editing.current.port = false
  }, [port, config.mixedPort])
  useEffect(() => {
    onDirtyChange?.(dirty)
  }, [dirty, onDirtyChange])

  useEffect(() => () => onDirtyChange?.(false), [onDirtyChange])

  const startCoreInstall = (kind: string, force: boolean) =>
    void run(`install-${kind}`, () => api.installCore(kind, force))
  const startGeoInstall = (force: boolean) =>
    void run('install-geo', () => api.installGeo(force))
  const cancelCoreDownload = (kind: string, job?: Job) => {
    const key = `cancel-${job?.id ?? kind}`
    void run(key, () => (job ? api.cancelJob(job.id) : api.cancelDownload(kind)))
  }
  const refreshCoreDownload = (kind: string) => {
    void run(`refresh-${kind}`, () => api.restartDownload(kind))
  }
  const uploadBusyFor = (kind: string) => isBusy(`upload-${kind}`)
  const useBusyFor = (kind: string) => isBusy(`use-${kind}`)

  const coreDirBusy = Boolean(busyKeys['core-dir'])
  const portBusy = Boolean(busyKeys.port)
  const storageBusy = STORAGE_FIELDS.some((item) => Boolean(busyKeys[`storage-${item.key}`]))
  const mirrorAddBusy = Boolean(busyKeys['mirror-add'])
  const probeBusy = Boolean(busyKeys.probe)
  const captureBusy = Boolean(busyKeys['capture-system-proxy']) || Boolean(busyKeys['capture-tun'])
  const batchBusy = Boolean(busyKeys['install-batch'])
  const checkUpdatesBusy = Boolean(busyKeys['check-updates'])
  const lanShareBusy = Boolean(busyKeys['lan-share'])

  const uploadBlockReasonFor = (kind: UploadTarget['kind'], key: string) => {
    const inUse = status.core.running || status.core.busy || status.core.state !== 'stopped'
    if (kind === 'geo') {
      return inUse ? 'Geo 数据正在使用，请先停止核心后再上传替换' : null
    }
    if (key === status.kind && inUse) {
      return `当前核心 ${status.kindLabel} 正在使用，请先停止核心后再上传替换`
    }
    return null
  }
  const openUpload = (target: UploadTarget) => {
    if (uploadBusyFor(target.key)) {
      toast.info(`${target.label} 上传任务正在进行`)
      return
    }
    const reason = uploadBlockReasonFor(target.kind, target.key)
    if (reason) {
      toast.warning(reason)
      return
    }
    setUploadTarget(target)
  }
  const uploadBlockedReason = uploadTarget
    ? uploadBlockReasonFor(uploadTarget.kind, uploadTarget.key)
    : null
  const uploadBusyKey = uploadTarget ? `upload-${uploadTarget.key}` : null
  const sendUpload = async (items: UploadFileItem[]): Promise<boolean> => {
    const target = uploadTarget
    if (!target) return false
    const reason = uploadBlockReasonFor(target.kind, target.key)
    if (reason) {
      toast.warning(reason)
      return false
    }
    const key = `upload-${target.key}`
    if (isBusy(key)) {
      toast.info(`${target.label} 上传任务正在进行`)
      return false
    }
    setUploadTarget(null)
    void run(
      key,
      () => (target.kind === 'geo' ? api.uploadGeo(items) : api.uploadCore(target.key, items)),
      { silentSuccess: true },
    ).then((result) => {
      if (!result || connected) return
      const message = result.message
      if (!message) return
      if (result.level === 'warning' || (result.warnings?.length ?? 0) > 0) {
        toast.warning(message)
      } else {
        toast.success(message)
      }
    })
    return true
  }

  const saveCoreDir = async () => {
    const result = await run('core-dir', () => api.patchConfig({ coreDir: coreDir.trim() }))
    if (result) {
      if (result.config?.coreDirRaw !== undefined) setCoreDir(result.config.coreDirRaw)
      editing.current.coreDir = false
    }
  }
  const saveStorageField = async (key: StorageKey, value: string) => {
    const result = await run(
      `storage-${key}`,
      () => api.setStorageField(key, value),
      { silentSuccess: true },
    )
    if (!result) return
    const field = STORAGE_FIELDS.find((item) => item.key === key)
    const saved = field ? result.storage?.[field.infoKey] ?? value : value
    setStorageDrafts((current) => ({ ...current, [key]: saved }))
    storageEditingRef.current[key] = false
    toast.success(result.message ?? '已保存存储路径')
  }
  const savePort = async () => {
    const value = Number(port)
    if (!Number.isInteger(value) || value < 1 || value > 65535) {
      void run('port', () => Promise.reject(new Error('监听端口必须是 1–65535 之间的整数')))
      return
    }
    if (value === 9090) {
      void run('port', () => Promise.reject(new Error('监听端口不能与核心控制端口 9090 相同')))
      return
    }
    if (status.web && value === status.web.port) {
      void run('port', () =>
        Promise.reject(new Error(`监听端口不能与 Web 端口 ${status.web?.port} 相同`)),
      )
      return
    }
    const result = await run('port', () => api.patchConfig({ mixedPort: value }))
    if (result) {
      if (result.config?.mixedPort !== undefined) setPort(String(result.config.mixedPort))
      editing.current.port = false
    }
  }
  useEffect(() => {
    const value = coreDir.trim()
    if (dirTimerRef.current !== null) {
      window.clearTimeout(dirTimerRef.current)
      dirTimerRef.current = null
    }
    if (
      !value ||
      coreLocked ||
      coreDirBusy ||
      value === config.coreDirRaw.trim() ||
      value === dirAttemptRef.current
    ) {
      return
    }
    dirTimerRef.current = window.setTimeout(() => {
      dirTimerRef.current = null
      dirAttemptRef.current = value
      void saveCoreDir()
    }, 500)
    return () => {
      if (dirTimerRef.current !== null) {
        window.clearTimeout(dirTimerRef.current)
        dirTimerRef.current = null
      }
    }
  }, [config.coreDirRaw, coreDir, coreDirBusy, coreLocked])

  useEffect(() => {
    setStorageDrafts((current) => {
      let changed = false
      const next = { ...current }
      for (const field of STORAGE_FIELDS) {
        if (storageEditingRef.current[field.key]) continue
        const serverValue = status.storage[field.infoKey] ?? ''
        if (next[field.key] !== serverValue) {
          next[field.key] = serverValue
          changed = true
        }
      }
      return changed ? next : current
    })
  }, [status.storage])

  useEffect(() => {
    for (const field of STORAGE_FIELDS) {
      const timer = storageTimerRef.current[field.key]
      if (timer !== undefined) {
        window.clearTimeout(timer)
        delete storageTimerRef.current[field.key]
      }
    }
    if (coreLocked || storageBusy) return
    for (const field of STORAGE_FIELDS) {
      const key = field.key
      const value = (storageDrafts[key] ?? '').trim()
      const serverValue = (status.storage[field.infoKey] ?? '').trim()
      if (
        !value ||
        value === serverValue ||
        value === storageAttemptRef.current[key]
      ) {
        continue
      }
      storageTimerRef.current[key] = window.setTimeout(() => {
        delete storageTimerRef.current[key]
        storageAttemptRef.current[key] = value
        void saveStorageField(key, value)
      }, 500)
      break
    }
    return () => {
      for (const field of STORAGE_FIELDS) {
        const timer = storageTimerRef.current[field.key]
        if (timer !== undefined) {
          window.clearTimeout(timer)
          delete storageTimerRef.current[field.key]
        }
      }
    }
  }, [coreLocked, status.storage, storageBusy, storageDrafts])

  useEffect(() => {
    const raw = port.trim()
    const value = Number(raw)
    if (portTimerRef.current !== null) {
      window.clearTimeout(portTimerRef.current)
      portTimerRef.current = null
    }
    if (
      !raw ||
      !Number.isInteger(value) ||
      value < 1 ||
      value > 65535 ||
      coreLocked ||
      portBusy ||
      value === config.mixedPort ||
      raw === portAttemptRef.current
    ) {
      return
    }
    portTimerRef.current = window.setTimeout(() => {
      portTimerRef.current = null
      portAttemptRef.current = raw
      void savePort()
    }, 500)
    return () => {
      if (portTimerRef.current !== null) {
        window.clearTimeout(portTimerRef.current)
        portTimerRef.current = null
      }
    }
  }, [config.mixedPort, coreLocked, port, portBusy])

  const probeMirrors = async () => {
    const result = await run('probe', () => api.probeMirrors())
    if (result?.probes) setProbes(result.probes)
  }
  const addMirror = () => {
    const value = mirrorInput.trim()
    if (mirrorAddBusy || value.length === 0) return
    void (async () => {
      const result = await run('mirror-add', () => api.addMirror(value))
      if (result) {
        setMirrorInput('')
        setProbes(null)
      }
    })()
  }
  const confirmRemoveMirror = async () => {
    if (!confirmMirror) return
    const target = confirmMirror
    const result = await run(`mirror-remove-${target.index}`, () =>
      api.removeMirror(target.mirror),
    )
    if (result) {
      setProbes(null)
      setConfirmMirror(null)
    }
  }
  const checkUpdates = async () => {
    const result = await run('check-updates', () => api.checkUpdates(), { silentSuccess: true })
    if (!result || connected) return
    if (result.level === 'warning' || !result.ok) {
      toast.warning(result.message ?? result.errors?.join('；') ?? '部分核心检查失败')
    } else if (result.level === 'success') {
      toast.success(result.message ?? '发现新版本')
    } else {
      toast.info(result.message ?? '未发现可用更新')
    }
  }

  const activeCore = data.cores.find((core) => core.active)
  const version = status.core.version || activeCore?.version || '—'
  const coreList = data.cores
  const geoJob = runningJobFor(data.jobs, 'geo')
  const geoReady = status.geo.status === 'ready'
  const geoStatus = status.geo.status
  const geoBusy = geoStatus === 'downloading' || Boolean(geoJob)
  const displayGeoStatus: AssetStatus = geoBusy ? 'downloading' : geoStatus
  const geoPercent = geoJob?.percent ?? (geoReady ? 100 : 0)
  const geoPath = `${status.geo.dir.replace(/[\\/]+$/, '')}${status.geo.dir.includes('\\') ? '\\' : '/'}GeoSite.dat`
  const downloadTargets = [
    ...coreList.map((core) => {
      const job = runningJobFor(data.jobs, core.kind)
      const currentStatus = job ? 'downloading' : core.status
      return {
        target: core.kind,
        label: core.label,
        force: core.status !== 'not_ready',
        selectable: currentStatus !== 'downloading' && !(core.active && coreLocked),
      }
    }),
    {
      target: 'geo',
      label: 'Geo 数据',
      force: geoReady,
      selectable: !geoBusy,
    },
  ]
  const selectedDownloadTargets = downloadTargets.filter(
    (item) => item.selectable && selectedTargets.includes(item.target),
  )
  const toggleTargetSelection = (target: string, checked: boolean) => {
    setSelectedTargets((current) =>
      checked
        ? current.includes(target)
          ? current
          : [...current, target]
        : current.filter((item) => item !== target),
    )
  }
  const startSelectedDownloads = () => {
    if (batchBusy || selectedDownloadTargets.length === 0) return
    const items = selectedDownloadTargets.map(({ target, force }) => ({ target, force }))
    void (async () => {
      const result = await run('install-batch', () => api.installCores(items), {
        silentSuccess: true,
      })
      if (!result) return
      const failed = result.failed ?? []
      const failedTargets = new Set(failed.map((item) => item.target))
      setSelectedTargets((current) => current.filter((target) => failedTargets.has(target)))
      if (failed.length > 0) {
        toast.warning(
          `${result.message ?? '部分下载任务启动失败'}：${failed
            .map((item) => `${item.target}：${item.message}`)
            .join('；')}`,
        )
      } else if (!connected) {
        toast.success(result.message ?? `已开始 ${items.length} 个下载任务`)
      }
    })()
  }

  const routes = [
    ...config.mirrors.map((mirror, index) => ({
      key: `mirror-${index}`,
      label: mirrorLabel(mirror),
      prefix: mirror,
      kind: '镜像',
      mirror,
      index,
    })),
    {
      key: 'direct',
      label: 'GitHub 直连',
      prefix: '',
      kind: '直连',
      mirror: '',
      index: -1,
    },
  ]

  const lanEntries = config.lanShare
    ? status.lan.addresses.map((address) => {
        const state = !coreRunning
          ? '未启动'
          : status.lan.firewall === 'allowed'
            ? '可用'
            : status.lan.firewall === 'blocked'
              ? '未放行'
              : '未知'
        return { address: `${address}:${config.mixedPort}`, state }
      })
    : [
        {
          address: `127.0.0.1:${config.mixedPort}`,
          state: coreRunning ? '可用' : '未启动',
        },
      ]

  const targetCount = coreList.length + 1
  const selectedIndex = Math.min(listSelection, Math.max(0, targetCount - 1))

  const coreSwitchBusy = coreList.some((core) => isBusy(`use-${core.kind}`))
  const mirrorModeBusy = MIRROR_MODES.some((mode) => isBusy(`mirror-mode-${mode.value}`))

  const cycleCoreKind = (delta: 1 | -1) => {
    if (coreSwitchBusy || coreKindLocked || coreList.length === 0) return
    const current = Math.max(
      0,
      coreList.findIndex((core) => core.kind === config.coreType),
    )
    const next = coreList[(current + delta + coreList.length) % coreList.length]
    if (!next || next.kind === config.coreType) return
    void run(`use-${next.kind}`, () => api.useCore(next.kind))
  }

  const cycleMirrorMode = (delta: 1 | -1) => {
    if (mirrorModeBusy) return
    const options = MIRROR_MODES.map((mode) => mode.value)
    const current = Math.max(0, options.indexOf(config.mirrorMode))
    const next = options[(current + delta + options.length) % options.length]
    if (!next || next === config.mirrorMode) return
    void run(`mirror-mode-${next}`, () => api.setMirrorMode(next))
  }

  useEffect(() => {
    if (!listNavigatedRef.current) return
    selectedListRowRef.current?.scrollIntoView({ block: 'nearest', inline: 'nearest' })
  }, [selectedIndex])

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.repeat || event.metaKey || event.ctrlKey || event.altKey) return
      const target = event.target as HTMLElement | null
      const editable = target?.closest(
        'input, textarea, select, [contenteditable="true"], [role="listbox"], [role="option"]',
      )
      if (editable) {
        if (event.key === 'Escape') {
          event.preventDefault()
          ;(editable as HTMLElement).blur()
          return
        }
        if (event.key === 'Enter' && editable === mirrorInputRef.current) {
          event.preventDefault()
          addMirror()
        }
        return
      }
      const key = event.key
      const lower = key.toLowerCase()
      if (lower === 'r') {
        event.preventDefault()
        void refresh()
        return
      }
      if (lower === 's') {
        event.preventDefault()
        if (!coreActionDisabled) {
          if (status.core.running) onStopCore()
          else onStartCore()
        }
        return
      }
      if (target?.closest('button, a, [role="button"]')) return

      if (key === 'ArrowLeft' || key === 'ArrowRight') {
        event.preventDefault()
        cycleCoreKind(key === 'ArrowRight' ? 1 : -1)
        return
      }
      if (key === 'ArrowDown' || lower === 'j') {
        event.preventDefault()
        listNavigatedRef.current = true
        setListSelection((current) =>
          Math.min(targetCount - 1, Math.min(current, targetCount - 1) + 1),
        )
        return
      }
      if (key === 'ArrowUp' || lower === 'k') {
        event.preventDefault()
        listNavigatedRef.current = true
        setListSelection((current) =>
          Math.max(0, Math.min(current, targetCount - 1) - 1),
        )
        return
      }
      if (key === 'Enter') {
        event.preventDefault()
        if (selectedIndex < coreList.length) {
          const core = coreList[selectedIndex]
          if (core.status === 'invalid') {
            startCoreInstall(core.kind, true)
          } else if (core.status === 'not_ready') {
            startCoreInstall(core.kind, false)
          } else if (core.status === 'ready') {
            toast.info(
              core.updateAvailable
                ? `${core.label} 已就绪，发现新版本 ${core.latestVersion}；按 u 更新`
                : `${core.label} 已就绪，按 u 检查`,
            )
          }
        } else if (geoBusy) {
          return
        } else if (!geoReady) {
          startGeoInstall(false)
        } else {
          toast.info('Geo 数据已就绪，按 u 重新下载')
        }
        return
      }
      if (lower === 'u') {
        event.preventDefault()
        if (selectedIndex < coreList.length) {
          const core = coreList[selectedIndex]
          if (core.status === 'downloading') {
            return
          }
          if (core.status !== 'ready') {
            toast.info(`${core.label} ${core.statusLabel}，按 Enter 下载`)
          } else if (core.updateAvailable) {
            startCoreInstall(core.kind, true)
          } else {
            void checkUpdates()
          }
        } else if (geoBusy) {
          return
        } else if (geoReady) {
          startGeoInstall(true)
        } else {
          toast.info(`Geo 数据 ${status.geo.statusLabel}，按 Enter 下载`)
        }
        return
      }
      if (key === 'Escape') {
        const job =
          selectedIndex < coreList.length
            ? runningJobFor(data.jobs, coreList[selectedIndex]?.kind ?? '')
            : geoJob
        if (job && !isBusy(`cancel-${job.id}`)) {
          event.preventDefault()
          void run(`cancel-${job.id}`, () => api.cancelJob(job.id))
        }
        return
      }
      if (lower === 'm') {
        event.preventDefault()
        cycleMirrorMode(1)
        return
      }
      if (lower === 't') {
        event.preventDefault()
        void probeMirrors()
        return
      }
      if (lower === 'a') {
        event.preventDefault()
        mirrorInputRef.current?.focus()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [
    busyKeys,
    config.coreType,
    config.mirrorMode,
    connected,
    coreActionDisabled,
    coreKindLocked,
    coreList,
    coreLocked,
    data.jobs,
    geoBusy,
    geoReady,
    geoJob,
    listSelection,
    mirrorInput,
    onStartCore,
    onStopCore,
    refresh,
    selectedIndex,
    status.core.running,
    status.geo.statusLabel,
    targetCount,
  ])

  return (
    <div className="space-y-4">
      <Card className="gap-0 [--card-spacing:--spacing(4)]">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <Cpu className="h-4 w-4 text-muted-foreground" /> 核心信息
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 lg:grid-cols-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-sm text-muted-foreground">核心类型：</span>
              {coreList.map((core) => {
                const selected = core.kind === config.coreType
                return (
                  <Button
                    key={core.kind}
                    size="sm"
                    variant={selected ? 'default' : 'outline'}
                    disabled={coreKindLocked || useBusyFor(core.kind)}
                    onClick={() => {
                      if (selected || coreSwitchBusy) return
                      void run(`use-${core.kind}`, () => api.useCore(core.kind))
                    }}
                  >
                    {selected && <CheckCircle2 className="h-3.5 w-3.5" />}
                    {core.label}
                  </Button>
                )
              })}
            </div>
            <InfoLine label="核心版本" value={version} mono />
          </div>
          <div className="grid gap-3 lg:grid-cols-2">
            <div className="flex items-center gap-2">
              <span className="shrink-0 text-sm text-muted-foreground">核心目录：</span>
              <Input
                value={coreDir}
                onChange={(event) => {
                  dirAttemptRef.current = null
                  setCoreDir(event.target.value)
                  editing.current.coreDir = true
                }}
                placeholder="core"
                className="min-w-0 flex-1 font-mono"
                disabled={coreLocked || coreDirBusy}
              />
            </div>
            <div className="flex min-w-0 items-center gap-2">
              <span className="shrink-0 text-sm text-muted-foreground">核心文件：</span>
              <span
                className={cn(
                  'truncate font-mono',
                  assetStatusTextClass(status.coreFileStatus),
                )}
                title={status.corePath}
              >
                {status.corePath}
              </span>
            </div>
          </div>
          {coreRunning && (
            <p className="text-xs text-muted-foreground">
              核心运行中，切换核心类型会先停止当前核心，再启动新核心；修改核心目录与监听端口前请先停止核心。
            </p>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-3 md:grid-cols-3">
        <Item variant="outline" className="flex-nowrap items-center gap-3 py-4">
          <ItemMedia
            variant="icon"
            className="size-8 self-center rounded-lg bg-muted/60"
          >
            <FileCheck className="size-4" />
          </ItemMedia>
          <ItemContent className="min-w-0 flex-row items-center justify-between gap-3 self-center">
            <span className="text-sm text-muted-foreground">文件状态</span>
            <span
              className={cn(
                'text-sm font-medium',
                assetStatusTextClass(status.coreFileStatus),
              )}
            >
              {status.coreFileStatusLabel}
            </span>
          </ItemContent>
        </Item>
        <Item variant="outline" className="flex-nowrap items-center gap-3 py-4">
          <ItemMedia
            variant="icon"
            className="size-8 self-center rounded-lg bg-muted/60"
          >
            <Network className="size-4" />
          </ItemMedia>
          <ItemContent className="min-w-0 flex-row items-center justify-between gap-2 self-center">
            <span className="shrink-0 text-sm text-muted-foreground">监听端口</span>
            <div className="flex min-w-0 items-center gap-2">
              <Input
                type="number"
                min={1}
                max={65535}
                value={port}
                onChange={(event) => {
                  portAttemptRef.current = null
                  setPort(event.target.value)
                  editing.current.port = true
                }}
                className="h-8 w-28 text-right font-mono [appearance:textfield] [&::-webkit-inner-spin-button]:appearance-none [&::-webkit-outer-spin-button]:appearance-none"
                disabled={coreLocked || portBusy}
              />
            </div>
          </ItemContent>
        </Item>
        <Item variant="outline" className="flex-nowrap items-center gap-3 py-4">
          <ItemMedia
            variant="icon"
            className="size-8 self-center rounded-lg bg-muted/60"
          >
            <Hash className="size-4" />
          </ItemMedia>
          <ItemContent className="min-w-0 flex-row items-center justify-between gap-3 self-center">
            <span className="text-sm text-muted-foreground">进程号</span>
            <span className="font-mono text-sm font-medium">
              {status.core.pid ?? '—'}
            </span>
          </ItemContent>
        </Item>
      </div>

      <Card className="gap-0 [--card-spacing:--spacing(4)]">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <Monitor className="h-4 w-4 text-muted-foreground" /> 系统平台
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-x-8 gap-y-2 text-sm sm:grid-cols-2">
          <InfoLine label="平台类型" value={status.platform.platform || '—'} />
          <InfoLine label="处理器" value={status.platform.cpu || '—'} />
          <InfoLine label="运行内存" value={status.platform.memory || '—'} />
          <InfoLine label="检测时间" value={status.platform.detectedAt || '—'} />
        </CardContent>
      </Card>

      <Card className="gap-0 [--card-spacing:--spacing(4)]">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <Network className="h-4 w-4 text-muted-foreground" /> 流量接管
          </CardTitle>
        </CardHeader>
        <CardContent className="grid gap-3 sm:grid-cols-2">
          {(
            [
              {
                value: 'system-proxy',
                label: '系统代理',
                description: '仅对遵循系统代理设置的应用生效',
              },
              {
                value: 'tun',
                label: 'TUN 模式',
                description: '通过虚拟网卡按系统路由接管设备流量',
              },
            ] as const
          ).map((mode) => {
            const selected = config.captureMode === mode.value
            return (
              <button
                key={mode.value}
                type="button"
                aria-pressed={selected}
                disabled={isBusy(`capture-${mode.value}`)}
                onClick={() => {
                  if (selected || captureBusy) return
                  void run(`capture-${mode.value}`, () =>
                    api.patchConfig({ captureMode: mode.value }),
                  )
                }}
                className={cn(
                  'flex w-full flex-col gap-1 rounded-2xl border px-4 py-3 text-left transition-colors outline-none focus-visible:ring-3 focus-visible:ring-ring/30 disabled:cursor-not-allowed disabled:opacity-60',
                  selected
                    ? 'border-primary/50 bg-primary/10 text-foreground ring-1 ring-primary/25'
                    : 'border-border bg-card hover:border-primary/30 hover:bg-muted/40',
                )}
              >
                <span className="flex items-center justify-between gap-2">
                  <span className="text-sm font-medium">{mode.label}</span>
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
                <span className="text-xs leading-snug text-muted-foreground">
                  {mode.description}
                </span>
              </button>
            )
          })}
        </CardContent>
      </Card>

      <Card className="gap-0 [--card-spacing:--spacing(4)]">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <FolderOpen className="h-4 w-4 text-muted-foreground" /> 存储位置
          </CardTitle>
        </CardHeader>
        <CardContent className="grid grid-cols-2 gap-x-8 gap-y-2 text-sm">
          {STORAGE_FIELDS.map((item) => (
            <div key={item.key} className="flex min-w-0 items-center gap-1.5">
              <span className="shrink-0 text-muted-foreground">{item.label}：</span>
              <Input
                value={storageDrafts[item.key] ?? ''}
                onChange={(event) => {
                  delete storageAttemptRef.current[item.key]
                  const value = event.target.value
                  storageEditingRef.current[item.key] =
                    value.trim() !== (status.storage[item.infoKey] ?? '').trim()
                  setStorageDrafts((current) => ({ ...current, [item.key]: value }))
                }}
                className="min-w-0 flex-1 font-mono"
                disabled={coreLocked || isBusy(`storage-${item.key}`)}
              />
            </div>
          ))}
        </CardContent>
      </Card>

      <Card className="gap-0 [--card-spacing:--spacing(4)]">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <Globe2 className="h-4 w-4 text-muted-foreground" /> CDN 加速
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="flex flex-wrap items-center gap-2">
            <span className="text-sm text-muted-foreground">CDN 模式：</span>
            {MIRROR_MODES.map((mode) => {
              const selected = config.mirrorMode === mode.value
              return (
                <Button
                  key={mode.value}
                  size="sm"
                  variant={selected ? 'default' : 'outline'}
                  disabled={isBusy(`mirror-mode-${mode.value}`)}
                  onClick={() => {
                    if (selected || mirrorModeBusy) return
                    void run(`mirror-mode-${mode.value}`, () =>
                      api.setMirrorMode(mode.value),
                    )
                  }}
                >
                  {selected && <CheckCircle2 className="h-3.5 w-3.5" />}
                  {mode.label}
                </Button>
              )
            })}
          </div>
          <div className="flex flex-col gap-2 sm:flex-row">
            <div className="relative min-w-0 flex-1">
              <Globe2 className="pointer-events-none absolute left-2.5 top-1/2 h-4 w-4 -translate-y-1/2 text-muted-foreground" />
              <Input
                ref={mirrorInputRef}
                value={mirrorInput}
                onChange={(event) => setMirrorInput(event.target.value)}
                placeholder="https://mirror.example.com/ 或 https://mirror.example.com/{url}"
                className="pl-8 font-mono"
              />
            </div>
            <div className="flex shrink-0 gap-2">
              <Button
                disabled={mirrorAddBusy || mirrorInput.trim().length === 0}
                onClick={addMirror}
              >
                <Plus className="h-3.5 w-3.5" />
                添加
              </Button>
              <Button
                variant="outline"
                disabled={probeBusy}
                onClick={() => void probeMirrors()}
              >
                <Gauge className="h-3.5 w-3.5" />
                {probeBusy ? '探测中…' : '探测'}
              </Button>
            </div>
          </div>
          <div className="overflow-hidden rounded-xl border border-border/60 bg-background/25">
            <Table>
              <TableHeader className="bg-muted">
                <TableRow>
                  <TableHead>下载线路</TableHead>
                  <TableHead className="w-[100px] text-center">类型</TableHead>
                  <TableHead className="w-[160px] text-center">延迟</TableHead>
                  <TableHead className="w-[64px] text-center">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {routes.map((route) => {
                  const probe = probes?.find((item) => item.prefix === route.prefix)
                  return (
                    <TableRow key={route.key}>
                      <TableCell className="font-mono">
                        <span className="block truncate" title={route.mirror || route.label}>
                          {route.label}
                        </span>
                      </TableCell>
                      <TableCell className="text-center text-muted-foreground">
                        {route.kind}
                      </TableCell>
                      <TableCell className="text-center font-mono">
                        {probe ? (
                          <span
                            className={
                              probe.ok
                                ? 'text-emerald-600 dark:text-emerald-400'
                                : 'text-destructive'
                            }
                          >
                            {probe.ok
                              ? `✓ ${probe.millis ?? 0} ms`
                              : `✗ ${probe.error || '不可用'}`}
                          </span>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                      <TableCell className="text-center">
                        {route.index >= 0 ? (
                          <Button
                            size="icon-sm"
                            variant="ghost"
                            className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                            disabled={isBusy(`mirror-remove-${route.index}`)}
                            onClick={() =>
                              setConfirmMirror({
                                mirror: route.mirror,
                                index: route.index,
                              })
                            }
                            aria-label="删除镜像线路"
                            title="删除镜像线路"
                          >
                            <Trash2 className="h-3.5 w-3.5" />
                          </Button>
                        ) : (
                          <span className="text-muted-foreground">—</span>
                        )}
                      </TableCell>
                    </TableRow>
                  )
                })}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>

      <Card className="gap-0 [--card-spacing:--spacing(4)]">
        <CardHeader className="pb-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <CardTitle className="flex items-center gap-2 text-base">
              <Server className="h-4 w-4 text-muted-foreground" /> 核心列表
            </CardTitle>
            <div className="flex flex-wrap items-center gap-2">
              <Button
                size="sm"
                variant="outline"
                disabled={batchBusy || selectedDownloadTargets.length === 0}
                onClick={startSelectedDownloads}
              >
                <CloudDownload className="h-3.5 w-3.5" />
                下载{selectedDownloadTargets.length > 0 ? ` (${selectedDownloadTargets.length})` : ''}
              </Button>
              <Button
                size="sm"
                variant="outline"
                disabled={checkUpdatesBusy}
                onClick={() => void checkUpdates()}
              >
                <RefreshCw className="h-3.5 w-3.5" />
                {checkUpdatesBusy ? '检查中…' : '检查'}
              </Button>
            </div>
          </div>
        </CardHeader>
        <CardContent className="space-y-2">
          <div className="overflow-hidden rounded-xl border border-border/60 bg-background/25">
            <Table className="min-w-[1120px] table-fixed">
              <colgroup>
                <col style={{ width: 40 }} />
                <col style={{ width: 110 }} />
                <col style={{ width: 120 }} />
                <col />
                <col style={{ width: 220 }} />
                <col style={{ width: 128 }} />
              </colgroup>
              <TableHeader className="bg-muted">
                <TableRow>
                  <TableHead className="text-center" aria-label="选择" />
                  <TableHead>软件</TableHead>
                  <TableHead>状态</TableHead>
                  <TableHead>路径</TableHead>
                  <TableHead>进度</TableHead>
                  <TableHead className="text-center">操作</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {coreList.map((core, index) => {
                  const job = runningJobFor(data.jobs, core.kind)
                  const rowStatus = job ? 'downloading' : core.status
                  const rowStatusLabel = job ? '下载中' : core.statusLabel
                  const percent = job?.percent ?? (core.status === 'ready' ? 100 : 0)
                  const downloading = rowStatus === 'downloading'
                  const rowUploadBusy = uploadBusyFor(core.kind)
                  const rowInstallBusy = isBusy(`install-${core.kind}`)
                  const rowRefreshBusy = isBusy(`refresh-${core.kind}`)
                  const rowCancelBusy = isBusy(`cancel-${job?.id ?? core.kind}`)
                  const rowUseBusy = useBusyFor(core.kind)
                  const installActionLabel =
                    core.status === 'not_ready'
                      ? `安装 ${core.label}`
                      : core.status === 'invalid'
                        ? `重新下载 ${core.label}`
                        : core.updateAvailable
                          ? `更新 ${core.label} 至 ${core.latestVersion}`
                          : `重装 ${core.label}`
                  const selectable = !downloading && !(core.active && coreLocked)
                  const selected = selectable && selectedTargets.includes(core.kind)
                  return (
                    <TableRow
                      key={core.kind}
                      ref={index === selectedIndex ? selectedListRowRef : undefined}
                      className={cn(index === selectedIndex && 'bg-muted/60')}
                    >
                      <TableCell className="text-center align-middle">
                        <div className="flex items-center justify-center">
                          <input
                            type="checkbox"
                            className="block size-4 cursor-pointer accent-primary disabled:cursor-not-allowed disabled:opacity-50"
                            aria-label={`选择 ${core.label}`}
                            checked={selected}
                            disabled={!selectable || rowInstallBusy || rowRefreshBusy || rowCancelBusy}
                            onChange={(event) =>
                              toggleTargetSelection(core.kind, event.target.checked)
                            }
                          />
                        </div>
                      </TableCell>
                      <TableCell className="font-medium">{core.label}</TableCell>
                      <TableCell>
                        <Badge variant="outline" className={assetStatusClass(rowStatus)}>
                          <AssetStatusIcon status={rowStatus} />
                          {rowStatusLabel}
                        </Badge>
                      </TableCell>
                      <TableCell>
                        <span className="block truncate font-mono" title={core.path}>
                          {core.path}
                        </span>
                      </TableCell>
                      <TableCell>
                        <div className="flex items-center gap-2">
                          <Progress value={percent} className="h-2 flex-1" />
                          <span className="w-10 shrink-0 text-right font-mono">
                            {percent}%
                          </span>
                        </div>
                        {job?.speed && (
                          <div className="mt-1 text-right text-muted-foreground">
                            {job.speed}
                          </div>
                        )}
                      </TableCell>
                      <TableCell className="text-center">
                        <div className="flex items-center justify-center gap-1">
                          <Button
                            size="icon-sm"
                            variant="ghost"
                            disabled={rowUploadBusy}
                            onClick={() =>
                              openUpload({
                                kind: 'core',
                                key: core.kind,
                                label: core.label,
                              })
                            }
                            aria-label={`上传 ${core.label}`}
                            title={`上传/替换 ${core.label}`}
                          >
                            <Upload className="h-3.5 w-3.5" />
                          </Button>
                          {downloading ? (
                            <>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                disabled={rowRefreshBusy}
                                onClick={() => refreshCoreDownload(core.kind)}
                                aria-label={`刷新下载 ${core.label}`}
                                title={`刷新下载 ${core.label}`}
                              >
                                <RefreshCw className="h-3.5 w-3.5" />
                              </Button>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                                disabled={rowCancelBusy}
                                onClick={() => cancelCoreDownload(core.kind, job)}
                                aria-label={`取消下载 ${core.label}`}
                                title={`取消下载 ${core.label}`}
                              >
                                <X className="h-3.5 w-3.5" />
                              </Button>
                            </>
                          ) : (
                            <>
                              <Button
                                size="icon-sm"
                                variant="ghost"
                                className={cn(
                                  core.active &&
                                    'text-emerald-600 disabled:opacity-100 dark:text-emerald-400',
                                )}
                                disabled={rowUseBusy || coreKindLocked || core.active}
                                onClick={() => {
                                  if (coreSwitchBusy) return
                                  void run(`use-${core.kind}`, () => api.useCore(core.kind))
                                }}
                                aria-label={core.active ? `当前核心 ${core.label}` : `切换到 ${core.label}`}
                                title={core.active ? `当前核心 ${core.label}` : `切换到 ${core.label}`}
                              >
                                {core.active ? (
                                  <Check className="h-3.5 w-3.5" />
                                ) : (
                                  <ArrowRightLeft className="h-3.5 w-3.5" />
                                )}
                              </Button>
                              <Button
                                size="icon-sm"
                                variant={core.updateAvailable ? 'default' : 'ghost'}
                                disabled={rowInstallBusy || (core.active && coreLocked)}
                                onClick={() =>
                                  startCoreInstall(core.kind, core.status !== 'not_ready')
                                }
                                aria-label={installActionLabel}
                                title={installActionLabel}
                              >
                                {core.status === 'not_ready' ||
                                core.status === 'invalid' ||
                                core.updateAvailable ? (
                                  <CloudDownload className="h-3.5 w-3.5" />
                                ) : (
                                  <RotateCcw className="h-3.5 w-3.5" />
                                )}
                              </Button>
                            </>
                          )}
                        </div>
                      </TableCell>
                    </TableRow>
                  )
                })}
                <TableRow
                  ref={coreList.length === selectedIndex ? selectedListRowRef : undefined}
                  className={cn(coreList.length === selectedIndex && 'bg-muted/60')}
                >
                  <TableCell className="text-center align-middle">
                    <div className="flex items-center justify-center">
                      <input
                        type="checkbox"
                        className="block size-4 cursor-pointer accent-primary disabled:cursor-not-allowed disabled:opacity-50"
                        aria-label="选择 Geo 数据"
                        checked={!geoBusy && selectedTargets.includes('geo')}
                        disabled={geoBusy || isBusy('install-geo')}
                        onChange={(event) => toggleTargetSelection('geo', event.target.checked)}
                      />
                    </div>
                  </TableCell>
                  <TableCell className="font-medium">Geo 数据</TableCell>
                  <TableCell>
                    <Badge variant="outline" className={assetStatusClass(displayGeoStatus)}>
                      <AssetStatusIcon status={displayGeoStatus} />
                      {displayGeoStatus === 'downloading' ? '下载中' : status.geo.statusLabel}
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <span className="block truncate font-mono" title={geoPath}>
                      {geoPath}
                    </span>
                  </TableCell>
                  <TableCell>
                    <div className="flex items-center gap-2">
                      <Progress value={geoPercent} className="h-2 flex-1" />
                      <span className="w-10 shrink-0 text-right font-mono">
                        {geoPercent}%
                      </span>
                    </div>
                    {geoJob?.speed && (
                      <div className="mt-1 text-right text-muted-foreground">
                        {geoJob.speed}
                      </div>
                    )}
                  </TableCell>
                  <TableCell className="text-center">
                    <div className="flex items-center justify-center gap-1">
                      <Button
                        size="icon-sm"
                        variant="ghost"
                        disabled={uploadBusyFor('geo')}
                        onClick={() =>
                          openUpload({ kind: 'geo', key: 'geo', label: 'Geo 数据' })
                        }
                        aria-label="上传 Geo 数据"
                        title="上传/替换本地 Geo 数据"
                      >
                        <Upload className="h-3.5 w-3.5" />
                      </Button>
                      {displayGeoStatus === 'downloading' ? (
                        <>
                          <Button
                            size="icon-sm"
                            variant="ghost"
                            disabled={isBusy('refresh-geo')}
                            onClick={() => refreshCoreDownload('geo')}
                            aria-label="刷新下载 Geo 数据"
                            title="刷新下载 Geo 数据"
                          >
                            <RefreshCw className="h-3.5 w-3.5" />
                          </Button>
                          <Button
                            size="icon-sm"
                            variant="ghost"
                            className="text-destructive hover:bg-destructive/10 hover:text-destructive"
                            disabled={isBusy(`cancel-${geoJob?.id ?? 'geo'}`)}
                            onClick={() => cancelCoreDownload('geo', geoJob)}
                            aria-label="取消下载 Geo 数据"
                            title="取消下载 Geo 数据"
                          >
                            <X className="h-3.5 w-3.5" />
                          </Button>
                        </>
                      ) : (
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          disabled={isBusy('install-geo')}
                          onClick={() => startGeoInstall(geoReady)}
                          aria-label={
                            displayGeoStatus === 'not_ready'
                              ? '下载 Geo 数据'
                              : '重新下载 Geo 数据'
                          }
                          title={
                            displayGeoStatus === 'not_ready'
                              ? '下载 Geo 数据'
                              : '重新下载 Geo 数据'
                          }
                        >
                          {displayGeoStatus === 'not_ready' ? (
                            <CloudDownload className="h-3.5 w-3.5" />
                          ) : (
                            <RotateCcw className="h-3.5 w-3.5" />
                          )}
                        </Button>
                      )}
                    </div>
                  </TableCell>
                </TableRow>
              </TableBody>
            </Table>
          </div>
          {status.geo.hint && (
            <p className="text-xs text-amber-600 dark:text-amber-400">{status.geo.hint}</p>
          )}
        </CardContent>
      </Card>

      <Card className="gap-0 [--card-spacing:--spacing(4)]">
        <CardHeader className="pb-2">
          <CardTitle className="flex items-center gap-2 text-base">
            <Wifi className="h-4 w-4 text-muted-foreground" /> 局域共享
          </CardTitle>
        </CardHeader>
        <CardContent className="space-y-3">
          <div className="grid gap-3 text-sm md:grid-cols-3">
            <div className="flex items-center gap-2">
              <span className="text-muted-foreground">共享状态：</span>
              <Switch
                checked={config.lanShare}
                disabled={lanShareBusy}
                onCheckedChange={(checked) =>
                  void run('lan-share', () => api.patchConfig({ lanShare: checked }))
                }
              />
              <span className={config.lanShare ? 'text-primary' : 'text-muted-foreground'}>
                {config.lanShare ? '已开启' : '未开启'}
              </span>
            </div>
            <InfoLine
              label="监听地址"
              value={
                config.lanShare
                  ? `0.0.0.0:${config.mixedPort}`
                  : `127.0.0.1:${config.mixedPort}`
              }
              mono
            />
            <InfoLine label="防火墙" value={status.lan.firewallLabel || '未知'} />
          </div>
          <div className="overflow-hidden rounded-xl border border-border/60 bg-background/25">
            <Table>
              <TableHeader className="bg-muted">
                <TableRow>
                  <TableHead className="w-[80px] text-center">序号</TableHead>
                  <TableHead>代理地址</TableHead>
                  <TableHead className="w-[160px] text-center">代理状态</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {lanEntries.length === 0 ? (
                  <TableRow>
                    <TableCell colSpan={3} className="h-20 text-center text-muted-foreground">
                      暂无代理地址
                    </TableCell>
                  </TableRow>
                ) : (
                  lanEntries.map((entry, index) => (
                    <TableRow key={entry.address}>
                      <TableCell className="text-center font-mono">
                        {index + 1}
                      </TableCell>
                      <TableCell className="font-mono">{entry.address}</TableCell>
                      <TableCell className="text-center">
                        <span
                          className={
                            entry.state === '可用'
                              ? 'text-emerald-600 dark:text-emerald-400'
                              : entry.state === '未放行'
                                ? 'text-amber-600 dark:text-amber-400'
                                : 'text-muted-foreground'
                          }
                        >
                          {entry.state}
                        </span>
                      </TableCell>
                    </TableRow>
                  ))
                )}
              </TableBody>
            </Table>
          </div>
        </CardContent>
      </Card>
      <ConfirmDialog
        open={confirmMirror !== null}
        onOpenChange={(open) => {
          if (!open) setConfirmMirror(null)
        }}
        title="删除镜像线路？"
        description="删除后将从下载线路列表中移除该自定义镜像，此操作不可撤销。"
        confirmLabel="删除镜像"
        destructive
        busy={confirmMirror !== null && isBusy(`mirror-remove-${confirmMirror.index}`)}
        onConfirm={() => void confirmRemoveMirror()}
      />
      <CoreUploadDialog
        open={uploadTarget !== null}
        onOpenChange={(open) => {
          if (open) return
          if (uploadBusyKey && isBusy(uploadBusyKey)) return
          setUploadTarget(null)
        }}
        target={uploadTarget}
        blockedReason={uploadBlockedReason}
        busy={uploadBusyKey !== null && isBusy(uploadBusyKey)}
        onUpload={sendUpload}
      />
    </div>
  )
}
