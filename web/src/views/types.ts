import type { DashboardSnapshot, ViewKey } from '@/lib/types'

export interface ViewProps {
  data: DashboardSnapshot
  connected: boolean
  refresh: () => Promise<void>
  onNavigate: (view: ViewKey) => void
}

export function stateBadge(state: string): {
  label: string
  variant: 'success' | 'warning' | 'muted' | 'info'
} {
  switch (state) {
    case 'running':
      return { label: '运行中', variant: 'success' }
    case 'starting':
      return { label: '启动中', variant: 'warning' }
    case 'stopping':
      return { label: '停止中', variant: 'warning' }
    default:
      return { label: '未运行', variant: 'muted' }
  }
}
