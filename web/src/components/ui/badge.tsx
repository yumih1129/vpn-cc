import * as React from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'

const badgeVariants = cva(
  'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] font-medium leading-none tracking-normal transition-colors',
  {
    variants: {
      variant: {
        default: 'border-transparent bg-primary text-primary-foreground',
        secondary:
          'border-transparent bg-secondary/90 text-secondary-foreground dark:bg-secondary/80',
        outline: 'border-border/70 bg-background/40 text-foreground',
        success:
          'border-emerald-500/25 bg-emerald-500/[0.12] text-emerald-700 dark:border-emerald-400/20 dark:bg-emerald-400/[0.12] dark:text-emerald-300',
        warning:
          'border-amber-500/25 bg-amber-500/[0.12] text-amber-700 dark:border-amber-400/20 dark:bg-amber-400/[0.12] dark:text-amber-300',
        destructive: 'border-transparent bg-destructive text-destructive-foreground',
        danger:
          'border-rose-500/25 bg-rose-500/[0.12] text-rose-700 dark:border-rose-400/20 dark:bg-rose-400/[0.12] dark:text-rose-300',
        info: 'border-sky-500/25 bg-sky-500/[0.12] text-sky-700 dark:border-sky-400/20 dark:bg-sky-400/[0.12] dark:text-sky-300',
        muted: 'border-transparent bg-secondary/70 text-muted-foreground',
      },
    },
    defaultVariants: {
      variant: 'default',
    },
  },
)

export interface BadgeProps
  extends React.HTMLAttributes<HTMLDivElement>,
    VariantProps<typeof badgeVariants> {}

function Badge({ className, variant, ...props }: BadgeProps) {
  return <div className={cn(badgeVariants({ variant }), className)} {...props} />
}

export { Badge, badgeVariants }
