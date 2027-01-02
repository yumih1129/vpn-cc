import { useEffect, useRef } from 'react'
import { toast } from '@/lib/toast'
import type { GeoInfo, ViewKey } from '@/lib/types'

const GEO_TOAST_ID = 'geo-status'

type GeoToastCopy = {
  level: 'info' | 'warning' | 'error'
  title: string
  description: string
}

function geoToastCopy(status: GeoInfo['status']): GeoToastCopy | null {
  switch (status) {
    case 'downloading':
      return {
        level: 'info',
        title: 'Geo 数据下载中',
        description: '完成后将自动恢复规则',
      }
    case 'invalid':
      return {
        level: 'error',
        title: 'Geo 数据校验失败',
        description: '请重新下载 Geo 数据',
      }
    case 'not_ready':
      return {
        level: 'warning',
        title: 'Geo 数据未就绪',
        description: '请下载 Geo 数据后重启核心',
      }
    case 'ready':
      return null
  }
}

type GeoStatusToastProps = {
  geo: GeoInfo
  view: ViewKey
}

export function GeoStatusToast({ geo, view }: GeoStatusToastProps) {
  const dismissedStatus = useRef<GeoInfo['status'] | null>(null)
  const suppressCloseRef = useRef(false)
  const status = geo.status
  const dismissToast = () => {
    suppressCloseRef.current = true
    toast.dismiss(GEO_TOAST_ID)
    suppressCloseRef.current = false
  }

  useEffect(() => {
    if (status === 'ready' || view === 'core') {
      dismissToast()
      return
    }
    if (dismissedStatus.current === status) return
    const copy = geoToastCopy(status)
    if (!copy) return
    toast[copy.level](copy.title, {
      id: GEO_TOAST_ID,
      description: copy.description,
      timeout: 0,
      onClose: () => {
        if (suppressCloseRef.current) return
        dismissedStatus.current = status
      },
    })
  }, [status, view])

  useEffect(
    () => () => {
      dismissToast()
    },
    [],
  )

  return null
}
