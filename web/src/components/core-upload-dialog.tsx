import { Dialog as DialogPrimitive } from '@base-ui/react/dialog'
import { CircleAlert, FileArchive, FileUp, FolderUp, Upload, X } from 'lucide-react'
import { useEffect, useRef, useState, type ChangeEvent, type DragEvent } from 'react'

import { Button } from '@/components/ui/button'
import type { UploadFileItem } from '@/lib/api'
import { formatBytes } from '@/lib/format'
import { cn } from '@/lib/utils'

export type UploadTarget = {
  kind: 'core' | 'geo'
  key: string
  label: string
}

type CoreUploadDialogProps = {
  open: boolean
  onOpenChange: (open: boolean) => void
  target: UploadTarget | null
  blockedReason: string | null
  busy: boolean
  onUpload: (items: UploadFileItem[]) => Promise<boolean>
}

type DropEntry = {
  isFile: boolean
  isDirectory: boolean
  name: string
  file?: (callback: (file: File) => void, onError?: (error: unknown) => void) => void
  createReader?: () => {
    readEntries: (
      callback: (entries: DropEntry[]) => void,
      onError?: (error: unknown) => void,
    ) => void
  }
}

const MAX_UPLOAD_FILES = 16

const CORE_SUPPORT: Record<string, string> = {
  mihomo: 'mihomo-<平台>-<架构>-<版本>.gz / .zip 或 mihomo',
  xray: 'Xray-<平台-架构>.zip 或 xray（Windows 需附带 wintun.dll）',
  'sing-box': 'sing-box-<版本>-<平台>-<架构>.tar.gz / .zip 或 sing-box',
}

const GEO_SUPPORT =
  '基础必传：country.mmdb / geoip.dat / geosite.dat；mihomo 可选增强：geoip.metadb + GeoLite2-ASN.mmdb（需同时上传）；支持 zip / gz / tgz / tar.gz 或文件夹'

const GEO_BASE_FILES = ['country.mmdb', 'geoip.dat', 'geosite.dat']

function uploadBaseName(name: string) {
  const parts = name.split(/[\\/]/)
  return (parts[parts.length - 1] ?? name).toLowerCase()
}

function geoUploadValidation(items: UploadFileItem[]): string | null {
  if (items.length === 0) return null
  if (items.some((item) => isArchiveName(item.name))) return null
  const names = new Set(items.map((item) => uploadBaseName(item.name)))
  const missingBase = GEO_BASE_FILES.filter((name) => !names.has(name))
  if (missingBase.length > 0) {
    return `基础文件必须包含 country.mmdb、geoip.dat、geosite.dat（缺少：${missingBase.join('、')}）`
  }
  const hasMetadb = names.has('geoip.metadb')
  const hasAsn = names.has('geolite2-asn.mmdb') || names.has('asn.mmdb')
  if (hasMetadb !== hasAsn) {
    return 'geoip.metadb 与 GeoLite2-ASN.mmdb 需同时上传'
  }
  return null
}

function relativeName(file: File) {
  const path = (file as File & { webkitRelativePath?: string }).webkitRelativePath
  return path && path.length > 0 ? path : file.name
}

function itemKey(item: UploadFileItem) {
  return `${item.name}:${item.file.size}:${item.file.lastModified}`
}

function isArchiveName(name: string) {
  const lower = name.toLowerCase()
  return lower.endsWith('.zip') || lower.endsWith('.gz') || lower.endsWith('.tgz')
}

async function collectDropEntry(
  entry: DropEntry,
  prefix: string,
  out: UploadFileItem[],
) {
  const name = prefix ? `${prefix}/${entry.name}` : entry.name
  if (entry.isFile && entry.file) {
    const file = await new Promise<File>((resolve, reject) => {
      entry.file!(resolve, reject)
    })
    out.push({ file, name })
    return
  }
  if (entry.isDirectory && entry.createReader) {
    const reader = entry.createReader()
    while (true) {
      const batch = await new Promise<DropEntry[]>((resolve) => {
        reader.readEntries(resolve, () => resolve([]))
      })
      if (batch.length === 0) break
      for (const child of batch) {
        await collectDropEntry(child, name, out)
      }
    }
  }
}

async function collectDroppedFiles(dataTransfer: DataTransfer) {
  const out: UploadFileItem[] = []
  const items = Array.from(dataTransfer.items ?? [])
  const entries = items
    .map((item) => {
      const getter = (item as unknown as { webkitGetAsEntry?: () => DropEntry | null })
        .webkitGetAsEntry
      try {
        return getter ? getter.call(item) : null
      } catch {
        return null
      }
    })
    .filter((entry): entry is DropEntry => Boolean(entry))
  for (const entry of entries) {
    await collectDropEntry(entry, '', out)
  }
  if (out.length === 0) {
    for (const file of Array.from(dataTransfer.files ?? [])) {
      out.push({ file, name: file.name })
    }
  }
  return out
}

export function CoreUploadDialog({
  open,
  onOpenChange,
  target,
  blockedReason,
  busy,
  onUpload,
}: CoreUploadDialogProps) {
  const [items, setItems] = useState<UploadFileItem[]>([])
  const [dragging, setDragging] = useState(false)
  const filesInputRef = useRef<HTMLInputElement>(null)
  const folderInputRef = useRef<HTMLInputElement>(null)

  useEffect(() => {
    setItems([])
    setDragging(false)
  }, [target?.key])

  useEffect(() => {
    if (!open) {
      setItems([])
      setDragging(false)
    }
  }, [open])

  const addItems = (incoming: UploadFileItem[]) => {
    if (incoming.length === 0) return
    setItems((current) => {
      const seen = new Set(current.map(itemKey))
      const next = [...current]
      for (const item of incoming) {
        const key = itemKey(item)
        if (seen.has(key)) continue
        seen.add(key)
        next.push(item)
      }
      return next
    })
  }

  const handleInputChange = (event: ChangeEvent<HTMLInputElement>) => {
    const files = event.target.files ? Array.from(event.target.files) : []
    addItems(files.map((file) => ({ file, name: relativeName(file) })))
    event.target.value = ''
  }

  const handleDragOver = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault()
    if (busy) return
    event.dataTransfer.dropEffect = 'copy'
    setDragging(true)
  }

  const handleDragLeave = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault()
    setDragging(false)
  }

  const handleDrop = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault()
    setDragging(false)
    if (busy) return
    void collectDroppedFiles(event.dataTransfer).then(addItems, () => undefined)
  }

  const removeItem = (index: number) => {
    setItems((current) => current.filter((_, itemIndex) => itemIndex !== index))
  }

  const submit = async () => {
    if (!target || busy || blockedReason || items.length === 0) return
    if (target.kind === 'geo' && geoUploadValidation(items)) return
    const ok = await onUpload(items)
    if (ok) {
      setItems([])
      setDragging(false)
    }
  }

  if (!target) return null

  const support =
    target.kind === 'geo' ? GEO_SUPPORT : CORE_SUPPORT[target.key] ?? ''
  const geoUploadError =
    target.kind === 'geo' ? geoUploadValidation(items) : null
  const directoryInputProps = {
    webkitdirectory: '',
    directory: '',
  } as any

  return (
    <DialogPrimitive.Root open={open} onOpenChange={onOpenChange}>
      <DialogPrimitive.Portal>
        <DialogPrimitive.Backdrop className="fixed inset-0 isolate z-50 bg-black/30 duration-100 data-open:animate-in data-open:fade-in-0 data-closed:animate-out data-closed:fade-out-0" />
        <DialogPrimitive.Popup className="fixed top-1/2 left-1/2 z-50 grid w-[calc(100%-2rem)] max-w-2xl -translate-x-1/2 -translate-y-1/2 gap-4 rounded-[min(var(--radius-4xl),24px)] bg-popover p-5 text-sm text-popover-foreground shadow-xl ring-1 ring-foreground/5 duration-100 outline-none sm:p-6 dark:ring-foreground/10 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95">
          <div className="pr-8">
            <DialogPrimitive.Title className="font-heading text-base leading-none font-medium">
              上传 {target.label}
            </DialogPrimitive.Title>
          </div>

          {blockedReason && (
            <div className="flex items-start gap-2 rounded-xl border border-amber-500/30 bg-amber-500/10 px-3 py-2.5 text-xs text-amber-700 dark:text-amber-300">
              <CircleAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{blockedReason}</span>
            </div>
          )}

          {geoUploadError && (
            <div className="flex items-start gap-2 rounded-xl border border-destructive/30 bg-destructive/10 px-3 py-2.5 text-xs text-destructive">
              <CircleAlert className="mt-0.5 h-4 w-4 shrink-0" />
              <span>{geoUploadError}</span>
            </div>
          )}

          <div
            className={cn(
              'flex flex-col items-center gap-4 rounded-xl border border-dashed border-border/80 bg-background/40 px-5 py-6 text-center transition-colors',
              dragging && 'border-primary bg-primary/5',
              busy && 'opacity-60',
            )}
            onDragOver={handleDragOver}
            onDragLeave={handleDragLeave}
            onDrop={handleDrop}
          >
            <div className="flex size-10 shrink-0 items-center justify-center rounded-xl bg-muted text-muted-foreground">
              <Upload className="h-5 w-5" />
            </div>
            <div className="space-y-1">
              <div className="text-sm font-medium">拖拽文件或文件夹到此处</div>
              <div className="text-xs text-muted-foreground">
                或通过按钮选择，最多 {MAX_UPLOAD_FILES} 个文件
              </div>
            </div>
            {support && (
              <p className="max-w-full text-xs leading-relaxed text-muted-foreground">
                {support}
              </p>
            )}
            <div className="flex flex-wrap items-center justify-center gap-2">
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => filesInputRef.current?.click()}
              >
                <FileUp /> 选择文件
              </Button>
              <Button
                variant="outline"
                size="sm"
                disabled={busy}
                onClick={() => folderInputRef.current?.click()}
              >
                <FolderUp /> 选择文件夹
              </Button>
            </div>
            <input
              ref={filesInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={handleInputChange}
            />
            <input
              ref={folderInputRef}
              type="file"
              multiple
              className="hidden"
              onChange={handleInputChange}
              {...directoryInputProps}
            />
          </div>

          {items.length > 0 && (
            <div className="space-y-1.5">
              <div className="flex items-center justify-between px-0.5 text-xs text-muted-foreground">
                <span>已选 {items.length} 个文件</span>
                <button
                  type="button"
                  className="text-primary hover:underline disabled:opacity-50"
                  disabled={busy}
                  onClick={() => setItems([])}
                >
                  清空
                </button>
              </div>
              <div className="max-h-40 space-y-0.5 overflow-y-auto rounded-xl border border-border/60 p-1.5">
                {items.map((item, index) => (
                  <div
                    key={`${itemKey(item)}:${index}`}
                    className="flex items-center gap-2 rounded-lg px-2 py-1.5 text-xs hover:bg-muted/60"
                  >
                    {isArchiveName(item.name) ? (
                      <FileArchive className="h-4 w-4 shrink-0 text-primary" />
                    ) : (
                      <FileUp className="h-4 w-4 shrink-0 text-primary" />
                    )}
                    <span className="min-w-0 flex-1 truncate" title={item.name}>
                      {item.name}
                    </span>
                    <span className="shrink-0 font-mono text-muted-foreground">
                      {formatBytes(item.file.size)}
                    </span>
                    <button
                      type="button"
                      className="shrink-0 rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground disabled:opacity-50"
                      disabled={busy}
                      aria-label={`移除 ${item.name}`}
                      onClick={() => removeItem(index)}
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          <div className="flex items-center justify-end gap-2">
            <Button
              variant="outline"
              disabled={busy}
              onClick={() => onOpenChange(false)}
            >
              取消
            </Button>
            <Button
              disabled={
                busy ||
                items.length === 0 ||
                Boolean(blockedReason) ||
                Boolean(geoUploadError)
              }
              onClick={() => void submit()}
            >
              {busy ? '上传中…' : '上传'}
            </Button>
          </div>

          <Button
            variant="ghost"
            className="absolute top-3.5 right-3.5 size-8 bg-secondary"
            size="icon-sm"
            disabled={busy}
            aria-label="关闭上传窗口"
            onClick={() => onOpenChange(false)}
          >
            <X />
          </Button>
        </DialogPrimitive.Popup>
      </DialogPrimitive.Portal>
    </DialogPrimitive.Root>
  )
}
