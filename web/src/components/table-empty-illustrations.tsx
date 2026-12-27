import type { ReactNode } from 'react'

function IllustrationFrame({ children }: { children: ReactNode }) {
  return (
    <svg
      width="144"
      height="100"
      viewBox="0 0 144 100"
      fill="none"
      aria-hidden="true"
      className="text-muted-foreground/30"
    >
      <ellipse cx="72" cy="86" rx="44" ry="6" fill="currentColor" opacity="0.1" />
      <circle cx="72" cy="46" r="40" fill="var(--color-muted)" opacity="0.35" />
      <circle
        cx="72"
        cy="46"
        r="40"
        stroke="currentColor"
        strokeWidth="1"
        strokeDasharray="3 5"
        opacity="0.5"
      />
      {children}
    </svg>
  )
}

export function SubscriptionEmptyIllustration() {
  return (
    <IllustrationFrame>
      <rect
        x="10"
        y="40"
        width="18"
        height="12"
        rx="6"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <rect
        x="116"
        y="40"
        width="18"
        height="12"
        rx="6"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <path
        d="M28 46h8M108 46h8"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeDasharray="2 4"
      />
      <rect
        x="36"
        y="22"
        width="72"
        height="48"
        rx="10"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <circle cx="51" cy="56" r="2.5" fill="var(--color-primary)" opacity="0.7" />
      <path
        d="M51 50a6 6 0 0 1 6 6M51 44a12 12 0 0 1 12 12"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        opacity="0.75"
      />
      <path
        d="M70 38h26M70 45h20M70 52h24"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        opacity="0.55"
      />
      <circle
        cx="104"
        cy="24"
        r="9"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <path
        d="M104 20v8M100 24h8"
        stroke="var(--color-primary)"
        strokeWidth="2"
        strokeLinecap="round"
        opacity="0.8"
      />
    </IllustrationFrame>
  )
}

export function NodesEmptyIllustration() {
  return (
    <IllustrationFrame>
      <path
        d="M56 37h32M41 48l14 10M103 48l-14 10"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeDasharray="3 4"
      />
      <rect
        x="22"
        y="26"
        width="34"
        height="22"
        rx="6"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <rect
        x="88"
        y="26"
        width="34"
        height="22"
        rx="6"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <rect
        x="55"
        y="54"
        width="34"
        height="22"
        rx="6"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <circle cx="32" cy="37" r="2.5" fill="var(--color-primary)" opacity="0.65" />
      <circle cx="98" cy="37" r="2.5" fill="var(--color-primary)" opacity="0.65" />
      <circle cx="65" cy="65" r="2.5" fill="var(--color-primary)" opacity="0.65" />
      <path
        d="M39 34h10M39 40h7M105 34h10M105 40h7M72 62h10M72 68h7"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        opacity="0.55"
      />
    </IllustrationFrame>
  )
}

export function ConnectionsEmptyIllustration() {
  return (
    <IllustrationFrame>
      <rect
        x="18"
        y="32"
        width="32"
        height="24"
        rx="7"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <rect
        x="94"
        y="32"
        width="32"
        height="24"
        rx="7"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <circle cx="34" cy="44" r="3" fill="var(--color-primary)" opacity="0.7" />
      <circle cx="110" cy="44" r="3" fill="var(--color-primary)" opacity="0.7" />
      <path
        d="M42 40h4M42 48h4M98 40h4M98 48h4"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        opacity="0.55"
      />
      <path
        d="M50 44h44"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        strokeDasharray="3 5"
        opacity="0.75"
      />
      <circle
        cx="72"
        cy="44"
        r="6"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <circle cx="72" cy="44" r="2" fill="var(--color-primary)" opacity="0.55" />
    </IllustrationFrame>
  )
}

export function ConnectionsHistoryEmptyIllustration() {
  return (
    <IllustrationFrame>
      <rect
        x="38"
        y="22"
        width="68"
        height="48"
        rx="10"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <circle cx="49" cy="34" r="1.8" fill="var(--color-primary)" opacity="0.65" />
      <circle cx="49" cy="43" r="1.8" fill="var(--color-primary)" opacity="0.65" />
      <circle cx="49" cy="52" r="1.8" fill="var(--color-primary)" opacity="0.65" />
      <path
        d="M56 34h32M56 43h26M56 52h20"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        opacity="0.55"
      />
      <circle
        cx="100"
        cy="62"
        r="11"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <path
        d="M100 56v6l4 3"
        stroke="currentColor"
        strokeWidth="1.8"
        strokeLinecap="round"
        strokeLinejoin="round"
        opacity="0.75"
      />
    </IllustrationFrame>
  )
}

export function CoreStoppedIllustration() {
  return (
    <IllustrationFrame>
      <rect
        x="18"
        y="32"
        width="32"
        height="24"
        rx="7"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <rect
        x="94"
        y="32"
        width="32"
        height="24"
        rx="7"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <circle cx="34" cy="44" r="3" fill="currentColor" opacity="0.45" />
      <circle cx="110" cy="44" r="3" fill="currentColor" opacity="0.45" />
      <path
        d="M42 40h4M42 48h4M98 40h4M98 48h4"
        stroke="currentColor"
        strokeWidth="2"
        strokeLinecap="round"
        opacity="0.55"
      />
      <path
        d="M50 44h8M86 44h8"
        stroke="currentColor"
        strokeWidth="1.5"
        strokeLinecap="round"
        opacity="0.55"
      />
      <circle
        cx="72"
        cy="44"
        r="10"
        fill="var(--color-card)"
        stroke="currentColor"
        strokeWidth="1.5"
      />
      <rect
        x="68"
        y="39"
        width="2.5"
        height="10"
        rx="1.25"
        fill="var(--color-primary)"
        opacity="0.7"
      />
      <rect
        x="73.5"
        y="39"
        width="2.5"
        height="10"
        rx="1.25"
        fill="var(--color-primary)"
        opacity="0.7"
      />
    </IllustrationFrame>
  )
}
