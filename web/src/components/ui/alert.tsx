import * as React from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/utils'

const alertVariants = cva(
  'relative w-full rounded-xl border px-4 py-3 text-[13px] leading-relaxed [&>svg+div]:translate-y-[-2px] [&>svg]:absolute [&>svg]:left-4 [&>svg]:top-3.5 [&>svg~*]:pl-7 [&>svg]:h-4 [&>svg]:w-4',
  {
    variants: {
      variant: {
        default: 'border-border/70 bg-card/80 text-foreground backdrop-blur-xl',
        warning:
          'border-amber-500/30 bg-amber-500/[0.09] text-amber-800 dark:border-amber-400/20 dark:bg-amber-400/[0.09] dark:text-amber-200 [&>svg]:text-amber-500',
        destructive:
          'border-destructive/30 bg-destructive/[0.08] text-rose-700 dark:border-destructive/30 dark:bg-destructive/[0.12] dark:text-rose-200 [&>svg]:text-destructive',
        info: 'border-sky-500/30 bg-sky-500/[0.08] text-sky-800 dark:border-sky-400/20 dark:bg-sky-400/[0.09] dark:text-sky-200 [&>svg]:text-sky-500',
      },
    },
    defaultVariants: {
      variant: 'default',
    },
  },
)

const Alert = React.forwardRef<
  HTMLDivElement,
  React.HTMLAttributes<HTMLDivElement> & VariantProps<typeof alertVariants>
>(({ className, variant, ...props }, ref) => (
  <div
    ref={ref}
    role="alert"
    className={cn(alertVariants({ variant }), className)}
    {...props}
  />
))
Alert.displayName = 'Alert'

const AlertTitle = React.forwardRef<HTMLParagraphElement, React.HTMLAttributes<HTMLHeadingElement>>(
  ({ className, ...props }, ref) => (
    <h5
      ref={ref}
      className={cn('mb-1 text-[13px] font-semibold leading-tight tracking-[-0.005em]', className)}
      {...props}
    />
  ),
)
AlertTitle.displayName = 'AlertTitle'

const AlertDescription = React.forwardRef<
  HTMLParagraphElement,
  React.HTMLAttributes<HTMLParagraphElement>
>(({ className, ...props }, ref) => (
  <div ref={ref} className={cn('text-[13px] leading-relaxed [&_p]:leading-relaxed', className)} {...props} />
))
AlertDescription.displayName = 'AlertDescription'

export { Alert, AlertTitle, AlertDescription }
