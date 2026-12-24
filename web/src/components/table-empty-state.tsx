interface TableEmptyStateProps {
  title: string
  description: string
}

export function TableEmptyState({ title, description }: TableEmptyStateProps) {
  return (
    <div className="flex h-full min-h-[280px] flex-col items-center justify-center gap-5 px-6 py-10 text-center">
      <svg
        width="144"
        height="100"
        viewBox="0 0 144 100"
        fill="none"
        aria-hidden="true"
        className="text-muted-foreground/30"
      >
        <ellipse cx="72" cy="88" rx="46" ry="6" fill="currentColor" opacity="0.1" />
        <circle cx="72" cy="46" r="38" fill="var(--color-muted)" opacity="0.5" />
        <circle cx="72" cy="46" r="38" stroke="currentColor" strokeWidth="1" strokeDasharray="3 5" opacity="0.5" />
        <rect
          x="24"
          y="24"
          width="34"
          height="24"
          rx="6"
          fill="var(--color-card)"
          stroke="currentColor"
          strokeWidth="1.5"
        />
        <rect
          x="86"
          y="24"
          width="34"
          height="24"
          rx="6"
          fill="var(--color-card)"
          stroke="currentColor"
          strokeWidth="1.5"
        />
        <rect
          x="55"
          y="56"
          width="34"
          height="24"
          rx="6"
          fill="var(--color-card)"
          stroke="currentColor"
          strokeWidth="1.5"
        />
        <path
          d="M58 36h26M41 48l14 12M103 48L89 60"
          stroke="currentColor"
          strokeWidth="1.5"
          strokeLinecap="round"
          strokeDasharray="3 4"
        />
        <circle cx="41" cy="36" r="3" fill="var(--color-primary)" opacity="0.6" />
        <circle cx="103" cy="36" r="3" fill="var(--color-primary)" opacity="0.6" />
        <circle cx="72" cy="68" r="3" fill="var(--color-primary)" opacity="0.6" />
        <path
          d="M29 30h8M29 35h5M91 30h8M91 35h5M60 62h8M60 67h5"
          stroke="currentColor"
          strokeWidth="2"
          strokeLinecap="round"
          opacity="0.55"
        />
      </svg>
      <div className="space-y-1.5">
        <div className="text-sm font-medium text-foreground">{title}</div>
        <div className="text-xs text-muted-foreground">{description}</div>
      </div>
    </div>
  )
}
