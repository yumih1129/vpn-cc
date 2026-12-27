import type { ReactNode } from 'react'
import { NodesEmptyIllustration } from '@/components/table-empty-illustrations'

interface TableEmptyStateProps {
  title: string
  description: string
  illustration?: ReactNode
}

export function TableEmptyState({ title, description, illustration }: TableEmptyStateProps) {
  return (
    <div className="flex h-full min-h-[280px] flex-col items-center justify-center gap-5 px-6 py-10 text-center">
      {illustration ?? <NodesEmptyIllustration />}
      <div className="space-y-1.5">
        <div className="text-sm font-medium text-foreground">{title}</div>
        <div className="text-xs text-muted-foreground">{description}</div>
      </div>
    </div>
  )
}
