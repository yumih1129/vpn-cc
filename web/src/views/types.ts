import type { DashboardSnapshot, ViewKey } from '@/lib/types'

export interface ViewProps {
  data: DashboardSnapshot
  connected: boolean
  refresh: (options?: { silent?: boolean }) => Promise<void>
  onNavigate: (view: ViewKey) => void
}

export function stateBadge(state: string): {
  label: string
  variant: 'default' | 'secondary' | 'outline'
} {
  switch (state) {
    case 'running':
      return { label: '运行中', variant: 'default' }
    case 'starting':
      return { label: '启动中', variant: 'secondary' }
    case 'stopping':
      return { label: '停止中', variant: 'secondary' }
    default:
      return { label: '未运行', variant: 'outline' }
  }
}
