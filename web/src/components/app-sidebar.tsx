import type { LucideIcon } from 'lucide-react'
import { Workflow } from 'lucide-react'

import { Badge } from '@/components/ui/badge'
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarMenu,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarSeparator,
} from '@/components/ui/sidebar'
import { cn } from '@/lib/utils'
import type { DashboardSnapshot, ViewKey } from '@/lib/types'
import { stateBadge } from '@/views/types'

type SidebarViewItem = {
  key: ViewKey
  label: string
  icon: LucideIcon
}

type SidebarViewGroup = {
  label: string
  items: SidebarViewItem[]
}

type AppSidebarProps = {
  groups: SidebarViewGroup[]
  view: ViewKey
  onNavigate: (view: ViewKey) => void
  core: DashboardSnapshot['status']['core']
  captureMode: 'system-proxy' | 'tun'
  captureModeLabel: string
  proxyModeLabel: string
}

export function AppSidebar({
  groups,
  view,
  onNavigate,
  core,
  captureMode,
  captureModeLabel,
  proxyModeLabel,
}: AppSidebarProps) {
  const status = stateBadge(core.state)
  const transitioning = core.state === 'starting' || core.state === 'stopping'

  return (
    <Sidebar
      collapsible="none"
      className="sticky top-0 hidden h-svh border-r border-sidebar-border md:flex"
    >
      <SidebarHeader className="h-16 justify-center px-4">
        <div className="flex items-center gap-2.5">
          <Workflow
            className="size-[22px] shrink-0 text-primary"
            strokeWidth={2}
            role="img"
            aria-label="VPN-CC"
          />
          <div className="flex min-w-0 items-center font-semibold tracking-[-0.025em]">
            <span className="text-[17px]">VPN-CC</span>
            <span aria-hidden="true" className="mx-2.5 h-3.5 w-px bg-border" />
            <span className="text-sm font-medium text-muted-foreground">操作台</span>
          </div>
        </div>
      </SidebarHeader>
      <SidebarSeparator />

      <SidebarContent>
        {groups.map((group) => (
          <SidebarGroup key={group.label}>
            <SidebarGroupLabel className="pl-2.5">{group.label}</SidebarGroupLabel>
            <SidebarGroupContent>
              <SidebarMenu>
                {group.items.map((item) => {
                  const Icon = item.icon
                  const active = item.key === view
                  return (
                    <SidebarMenuItem key={item.key}>
                      <SidebarMenuButton
                        isActive={active}
                        onClick={() => onNavigate(item.key)}
                        aria-current={active ? 'page' : undefined}
                      >
                        <Icon />
                        <span>{item.label}</span>
                      </SidebarMenuButton>
                    </SidebarMenuItem>
                  )
                })}
              </SidebarMenu>
            </SidebarGroupContent>
          </SidebarGroup>
        ))}
      </SidebarContent>

      <SidebarFooter>
        <div className="rounded-xl border border-sidebar-border/70 bg-sidebar-accent/30 p-3.5 text-[11px]">
          <div className="flex items-center justify-between gap-3">
            <span className="text-muted-foreground">接管模式</span>
            <Badge
              variant="outline"
              className={cn(
                'h-5 px-2 text-[11px] font-semibold',
                captureMode === 'tun'
                  ? 'border-violet-500/30 bg-violet-500/15 text-violet-800 dark:bg-violet-500/20 dark:text-violet-200'
                  : 'border-slate-500/30 bg-slate-500/15 text-slate-800 dark:bg-slate-500/20 dark:text-slate-200',
              )}
            >
              {captureModeLabel}
            </Badge>
          </div>
          <div className="mt-2 flex items-center justify-between gap-3">
            <span className="text-muted-foreground">路由模式</span>
            <Badge
              variant="outline"
              className={cn(
                'h-5 px-2 text-[11px] font-semibold',
                core.proxyMode === 'rule'
                  ? 'border-sky-500/30 bg-sky-500/15 text-sky-800 dark:bg-sky-500/20 dark:text-sky-200'
                  : 'border-orange-500/30 bg-orange-500/15 text-orange-800 dark:bg-orange-500/20 dark:text-orange-200',
              )}
            >
              {proxyModeLabel}
            </Badge>
          </div>
          <div className="mt-2 flex items-center justify-between gap-3">
            <span className="text-muted-foreground">运行状态</span>
            <Badge
              variant="outline"
              className={cn(
                'h-5 gap-1.5 px-2 text-[11px]',
                core.running
                  ? 'border-emerald-500/20 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                  : transitioning
                    ? 'border-amber-500/20 bg-amber-500/10 text-amber-700 dark:text-amber-400'
                    : 'border-border bg-muted text-muted-foreground',
              )}
            >
              <span
                className={cn(
                  'size-1.5 rounded-full',
                  core.running
                    ? 'bg-emerald-500'
                    : transitioning
                      ? 'bg-amber-500'
                      : 'bg-muted-foreground',
                )}
              />
              {status.label}
            </Badge>
          </div>
          <div className="mt-2 flex items-center justify-between gap-3">
            <span className="text-muted-foreground">本地代理</span>
            <span className="font-mono text-[11px] tabular-nums text-foreground/80">
              {core.proxyAddress}
            </span>
          </div>
        </div>
      </SidebarFooter>
    </Sidebar>
  )
}
