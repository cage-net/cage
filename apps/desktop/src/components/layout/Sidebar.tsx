import React from 'react'
import { useTranslation } from 'react-i18next'
import { isTauri } from '@tauri-apps/api/core'
import { BackendSwitcher } from './BackendSwitcher'
import { ProfileSwitcher } from './ProfileSwitcher'
import {
  Activity,
  ChartNoAxesCombined,
  ChartColumnStacked,
  ArrowLeftRight,
  Globe,
  Info,
  Route,
  ScrollText,
  Stethoscope,
  Server,
  FileCode,
  FileStack,
  Settings2,
  EthernetPort,
  PanelLeftClose,
  PanelLeftOpen,
  Workflow,
} from 'lucide-react'
import { getPhaseConfig, formatSpeed, type ProxyStatus, type TabKey } from '@/types'
import type { LocalProfile, LocalProfiles } from '@/lib/profiles'
import type { RateSample } from '@/lib/traffic'
import { isMacDesktop } from '@/lib/platform'
import { AppIcon } from '@/components/common/AppIcon'
import type { ConnectionApp } from '@/lib/connection-apps'
import type { NodeHealth } from '@/lib/node-health'
import { Switch } from '@/components/ui/switch'
import { Tooltip, TooltipTrigger, TooltipContent, TooltipProvider } from '@/components/ui/tooltip'

interface SidebarProps {
  profiles?: LocalProfiles
  onSwitchProfile?: (profile: LocalProfile) => Promise<string | null>
  routingControl?: React.ReactNode
  currentTab: TabKey
  onSelectTab: (tab: TabKey) => void
  status: ProxyStatus | null
  busy: boolean
  unavailable: boolean
  onToggle: (enabled: boolean) => void
  /** Recent total throughput samples, recorded once per second. */
  rates: RateSample[]
  connectionApps: ConnectionApp[]
  selectedApp: string | null
  onSelectApp: (key: string | null) => void
  unhealthyNodes?: NodeHealth[]
  collapsed?: boolean
  onToggleCollapsed?: () => void
}

// Backend emits this literal when an app name cannot be resolved.
const BACKEND_UNKNOWN_APP = '\u672a\u77e5\u5e94\u7528'

/** Number of bars in the mini traffic sparkline, one sample per bar. */
const MINI_BARS = 24

type NavGroupId = 'runtime' | 'routing' | 'system'
type NavItemKey =
  | 'overview'
  | 'connections'
  | 'http-records'
  | 'topology'
  | 'quality'
  | 'usage'
  | 'logs'
  | 'profiles'
  | 'proxies'
  | 'rules'
  | 'dns'
  | 'inbounds'
  | 'diagnostics'
  | 'settings'
  | 'about'

type NavItem = { key: NavItemKey; icon: React.ElementType }

const NAV_GROUPS: { id: NavGroupId; items: NavItem[] }[] = [
  {
    id: 'runtime',
    items: [
      { key: 'overview', icon: Activity },
      { key: 'connections', icon: ArrowLeftRight },
      { key: 'http-records', icon: FileCode },
      { key: 'topology', icon: Workflow },
      { key: 'quality', icon: ChartNoAxesCombined },
      { key: 'usage', icon: ChartColumnStacked },
      { key: 'logs', icon: ScrollText },
    ],
  },
  {
    id: 'routing',
    items: [
      { key: 'profiles', icon: FileStack },
      { key: 'proxies', icon: Server },
      { key: 'rules', icon: Route },
      { key: 'dns', icon: Globe },
      { key: 'inbounds', icon: EthernetPort },
    ],
  },
  {
    id: 'system',
    items: [
      { key: 'diagnostics', icon: Stethoscope },
      { key: 'settings', icon: Settings2 },
      { key: 'about', icon: Info },
    ],
  },
]

export function Sidebar({
  profiles,
  onSwitchProfile,
  currentTab,
  onSelectTab,
  status,
  busy,
  unavailable,
  onToggle,
  rates,
  connectionApps,
  selectedApp,
  onSelectApp,
  unhealthyNodes = [],
  collapsed = false,
  onToggleCollapsed,
  routingControl,
}: SidebarProps) {
  const { t } = useTranslation(['shell', 'common'])
  const phaseInfo = status ? getPhaseConfig(status.phase) : {
    label: t('common:status.checking'),
    color: 'text-muted-foreground',
    dotClass: 'bg-muted-foreground/30',
  }
  const captureModeLabel = (() => {
    const b = status?.backend
    if (b === 'macos-packet' || b === 'windows-vpn') return t('sidebar.captureMode.vpn')
    if (b === 'listeners') return t('sidebar.captureMode.listeners')
    if (!b) return t('sidebar.proxy')
    return t('sidebar.captureMode.transparent')
  })()
  const desktop = isTauri()
  const abnormal = status?.phase === 'approval_required' || status?.phase === 'error'
  const live = status?.phase === 'connected'
  const recent = rates.slice(-MINI_BARS)
  const bars = [...Array<number>(MINI_BARS - recent.length).fill(0), ...recent.map((sample) => sample.download)]
  const peak = Math.max(...bars)
  const latest = rates.at(-1)
  const canToggle = status?.canToggle && !busy && status.phase !== 'connecting' && status.phase !== 'disconnecting'
  const proxySwitch = (
    <Switch
      render={<button type="button" />}
      nativeButton
      aria-label={t('sidebar.proxy')}
      checked={!!status?.enabled}
      disabled={!canToggle || unavailable}
      onCheckedChange={onToggle}
    />
  )
  const [prevTab, setPrevTab] = React.useState(currentTab)
  const [appsExpanded, setAppsExpanded] = React.useState(false)

  if (prevTab !== currentTab) {
    setPrevTab(currentTab)
    if (currentTab !== 'connections') {
      setAppsExpanded(false)
    }
  }

  return (
    <TooltipProvider delay={100} closeDelay={100} timeout={300}>
      <aside
        className={`flex h-screen shrink-0 flex-col select-none overflow-x-hidden transition-[width] duration-200 ease-in-out ${
          collapsed ? 'w-[68px]' : 'w-52'
        }`}
      >
        {/* Top header and collapse/expand toggle */}
        {collapsed ? (
          <div className="flex shrink-0 flex-col items-center">
            {isMacDesktop ? (
              <div data-tauri-drag-region="deep" className="h-13 w-full shrink-0" />
            ) : null}
            <div data-tauri-drag-region="deep" className={isMacDesktop ? 'pb-2' : 'flex h-13 w-full items-center justify-center'}>
              <Tooltip>
                <TooltipTrigger
                  render={
                    <button
                      type="button"
                      onClick={onToggleCollapsed}
                      aria-label={t('sidebar.expand')}
                      className="flex size-9 cursor-pointer items-center justify-center rounded-lg text-muted-foreground transition-colors hover:bg-foreground/[0.06] hover:text-foreground"
                    >
                      <PanelLeftOpen className="size-4" />
                    </button>
                  }
                />
                <TooltipContent side="right">{t('sidebar.expand')}</TooltipContent>
              </Tooltip>
            </div>
          </div>
        ) : (
          <div data-tauri-drag-region="deep" className="flex h-13 shrink-0 items-center justify-between px-3.5">
            {isMacDesktop ? (
              <div className="w-16 shrink-0" />
            ) : desktop ? (
              <div className="min-w-0 flex-1 pr-1"><BackendSwitcher /></div>
            ) : (
              <span className="pointer-events-none px-2 text-[13px] font-semibold text-foreground">Cage</span>
            )}
            <Tooltip>
              <TooltipTrigger
                render={
                  <button
                    type="button"
                    onClick={onToggleCollapsed}
                    aria-label={t('sidebar.collapse')}
                    className="flex size-7 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-foreground/[0.06] hover:text-foreground"
                  >
                    <PanelLeftClose className="size-4" />
                  </button>
                }
              />
              <TooltipContent side="right">{t('sidebar.collapse')}</TooltipContent>
            </Tooltip>
          </div>
        )}

        {desktop && (collapsed || isMacDesktop) && (
          <div className={collapsed ? 'mb-1.5 flex justify-center' : 'mb-1.5 px-3'}>
            <BackendSwitcher collapsed={collapsed} />
          </div>
        )}

        {profiles && onSwitchProfile && (
          <div className={collapsed ? 'mb-2 flex justify-center' : 'mb-2 px-3'}>
            <ProfileSwitcher
              profiles={profiles}
              disabled={busy}
              collapsed={collapsed}
              onSelect={onSwitchProfile}
              onManage={() => onSelectTab('profiles')}
            />
          </div>
        )}

        <nav
          className={`flex-1 overflow-y-auto ${
            collapsed ? 'flex flex-col items-center space-y-3 px-2 py-1' : 'space-y-5 px-3 py-1'
          }`}
        >
          {NAV_GROUPS.map((group, groupIndex) => {
            const groupTitle = t(`sidebar.groups.${group.id}`)
            return (
            <div
              key={group.id}
              role="group"
              aria-labelledby={`nav-${group.id}`}
              className={collapsed ? 'flex w-full flex-col items-center space-y-1' : 'space-y-0.5'}
            >
              {collapsed ? (
                <>
                  <div id={`nav-${group.id}`} className="sr-only">
                    {groupTitle}
                  </div>
                  {groupIndex > 0 && <div className="my-1.5 h-px w-6 bg-border/60" aria-hidden="true" />}
                </>
              ) : (
                <div id={`nav-${group.id}`} className="px-2.5 pb-1 text-xs font-medium text-muted-foreground">
                  {groupTitle}
                </div>
              )}
              {group.items.map((item) => {
                const itemLabel = t(`sidebar.nav.${item.key}`)
                const Icon = item.icon
                const isActive = currentTab === item.key
                const showApps = isActive && item.key === 'connections' && appsExpanded && connectionApps.length > 0
                const isSelected = isActive && !(showApps && selectedApp !== null)
                const proxyAlert = item.key === 'proxies' && unhealthyNodes.length > 0

                const navButton = (
                  <button
                    type="button"
                    onClick={() => {
                      if (item.key === 'connections') {
                        // First click navigates to the page; subsequent clicks expand or collapse the app list.
                        if (isActive) setAppsExpanded(!appsExpanded)
                        onSelectApp(null)
                      }
                      onSelectTab(item.key)
                    }}
                    aria-current={isSelected ? 'page' : undefined}
                    className={`cursor-pointer transition-colors ${
                      collapsed
                        ? `relative flex size-9 items-center justify-center rounded-lg ${
                            isSelected
                              ? 'bg-foreground/[0.08] font-medium text-foreground'
                              : isActive
                                ? 'font-medium text-foreground hover:bg-foreground/[0.04]'
                                : 'text-foreground/70 hover:bg-foreground/[0.04] hover:text-foreground'
                          }`
                        : `flex h-8 w-full items-center gap-2.5 overflow-hidden rounded-lg px-2.5 text-left text-[13px] whitespace-nowrap ${
                            isSelected
                              ? 'bg-foreground/[0.08] font-medium text-foreground'
                              : isActive
                                ? 'font-medium text-foreground hover:bg-foreground/[0.04]'
                                : 'text-foreground/70 hover:bg-foreground/[0.04] hover:text-foreground'
                          }`
                    }`}
                  >
                    <Icon className="size-4 shrink-0" strokeWidth={1.75} />
                    {!collapsed && <span className="min-w-0 flex-1 truncate">{itemLabel}</span>}
                    {proxyAlert && (
                      <span
                        aria-label={t('sidebar.unhealthyNodes', { count: unhealthyNodes.length })}
                        className={
                          collapsed
                            ? 'absolute top-1.5 right-1.5 size-1.5 rounded-full bg-destructive ring-1 ring-sidebar'
                            : 'size-1.5 shrink-0 rounded-full bg-destructive'
                        }
                      />
                    )}
                  </button>
                )

                const proxyAlertTooltip = proxyAlert ? (
                  <div className="space-y-1">
                    <div className="font-medium text-destructive">
                      {t('sidebar.unhealthyNodes', { count: unhealthyNodes.length })}
                    </div>
                    <ul className="space-y-0.5 text-[11px] text-muted-foreground">
                      {unhealthyNodes.slice(0, 4).map((node) => (
                        <li key={node.key}>
                          <span className="text-popover-foreground">{node.name}</span>
                          {' · '}
                          {node.label}
                        </li>
                      ))}
                      {unhealthyNodes.length > 4 && (
                        <li>{t('sidebar.moreUnhealthyNodes', { count: unhealthyNodes.length - 4 })}</li>
                      )}
                    </ul>
                  </div>
                ) : null

                return (
                  <React.Fragment key={item.key}>
                    {collapsed ? (
                      <Tooltip>
                        <TooltipTrigger render={navButton} />
                        <TooltipContent side="right">
                          {proxyAlertTooltip ? (
                            <div className="space-y-1">
                              <div className="font-medium">{itemLabel}</div>
                              {proxyAlertTooltip}
                            </div>
                          ) : (
                            itemLabel
                          )}
                        </TooltipContent>
                      </Tooltip>
                    ) : proxyAlertTooltip ? (
                      <Tooltip>
                        <TooltipTrigger render={navButton} />
                        <TooltipContent side="right">{proxyAlertTooltip}</TooltipContent>
                      </Tooltip>
                    ) : (
                      navButton
                    )}
                    {showApps && (
                      <div
                        role="group"
                        aria-label={t('sidebar.filterByApp')}
                        className={collapsed ? 'flex w-full flex-col items-center space-y-1 py-1' : 'space-y-0.5'}
                      >
                        {connectionApps.map((app) => {
                          const appSelected = selectedApp === app.key
                          const appDisplayName = app.name && app.name !== BACKEND_UNKNOWN_APP ? app.name : t('common:labels.unknownApp')
                          const appButton = (
                            <button
                              key={app.key}
                              type="button"
                              onClick={() => onSelectApp(app.key)}
                              aria-current={appSelected ? 'page' : undefined}
                              title={collapsed ? undefined : (app.identifier || appDisplayName)}
                              className={`cursor-pointer transition-colors ${
                                collapsed
                                  ? `relative flex size-8 items-center justify-center rounded-lg ${
                                      appSelected
                                        ? 'bg-foreground/[0.07] font-medium text-foreground'
                                        : 'text-foreground/75 hover:bg-foreground/[0.04] hover:text-foreground'
                                    }`
                                  : `flex h-7 w-full items-center gap-2 overflow-hidden rounded-lg pl-[36px] pr-2.5 text-left text-[13px] whitespace-nowrap ${
                                      appSelected
                                        ? 'bg-foreground/[0.07] font-medium text-foreground'
                                        : 'text-foreground/75 hover:bg-foreground/[0.04] hover:text-foreground'
                                    }`
                              }`}
                            >
                              <AppIcon
                                path={app.path}
                                identifier={app.identifier}
                                name={app.name}
                                className="size-4 shrink-0 rounded-[3px]"
                              />
                              {!collapsed && (
                                <>
                                  <span className="min-w-0 flex-1 truncate">{appDisplayName}</span>
                                  {app.activeCount > 0 && (
                                    <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
                                      {app.activeCount}
                                    </span>
                                  )}
                                </>
                              )}
                              {collapsed && app.activeCount > 0 && (
                                <span className="absolute -top-1 -right-1 flex h-3.5 min-w-3.5 items-center justify-center rounded-full bg-muted px-1 text-[10px] font-medium tabular-nums text-foreground ring-1 ring-background">
                                  {app.activeCount}
                                </span>
                              )}
                            </button>
                          )

                          if (collapsed) {
                            return (
                              <Tooltip key={app.key}>
                                <TooltipTrigger render={appButton} />
                                <TooltipContent side="right">
                                  <span>{appDisplayName}</span>
                                  {app.activeCount > 0 && (
                                    <span className="ml-1 text-muted-foreground">({app.activeCount})</span>
                                  )}
                                </TooltipContent>
                              </Tooltip>
                            )
                          }
                          return appButton
                        })}
                      </div>
                    )}
                  </React.Fragment>
                )
              })}
            </div>
            )
          })}
        </nav>

        {collapsed ? (
          <div className="flex flex-col items-center gap-2 px-2 pt-2 pb-2.5">
            <Tooltip>
              <TooltipTrigger render={proxySwitch} />
              <TooltipContent side="right">
                {live ? (
                  <div className="flex flex-col gap-0.5 text-xs tabular-nums">
                    <span className="font-medium text-foreground">{t('sidebar.proxyActive')}</span>
                    <span className="flex items-center gap-1.5 text-muted-foreground">
                      <span className="size-1.5 rounded-[1px] bg-upload" />↑ {formatSpeed(latest?.upload ?? 0)}
                      <span className="ml-1 size-1.5 rounded-[1px] bg-brand" />↓ {formatSpeed(latest?.download ?? 0)}
                    </span>
                  </div>
                ) : (
                  <div className="flex flex-col gap-0.5 text-xs">
                    <span className="font-medium text-foreground">{phaseInfo.label}</span>
                    <span className="text-muted-foreground">{captureModeLabel}</span>
                  </div>
                )}
              </TooltipContent>
            </Tooltip>
          </div>
        ) : (
          <div className="flex flex-col gap-2.5 px-5.5 pt-2 pb-2.5">
            <div className="flex h-5.5 items-end gap-0.5" aria-hidden="true">
              {bars.map((value, index) => (
                <span
                  key={index}
                  className={`flex-1 rounded-[1px] transition-[height] duration-500 motion-reduce:transition-none ${
                    live ? 'bg-brand' : 'bg-border'
                  }`}
                  style={{ height: live && peak > 0 ? `${Math.max(2, (value / peak) * 22)}px` : '2px' }}
                />
              ))}
            </div>
            <div className="flex items-center justify-between gap-2">
              {live ? (
                <div className="flex min-w-0 flex-col gap-0.5 text-xs tabular-nums text-foreground/80">
                  <span className="flex items-center gap-1.5">
                    <span className="size-1.5 shrink-0 rounded-[1px] bg-upload" />
                    {formatSpeed(latest?.upload ?? 0)}
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="size-1.5 shrink-0 rounded-[1px] bg-brand" />
                    {formatSpeed(latest?.download ?? 0)}
                  </span>
                </div>
              ) : (
                <div className="flex min-w-0 flex-col gap-0.5">
                  <span
                    className={`truncate text-[13px] font-semibold ${
                      abnormal ? phaseInfo.color : 'text-foreground'
                    }`}
                  >
                    {phaseInfo.label}
                  </span>
                  <span className="truncate text-[11px] text-muted-foreground">
                    {captureModeLabel}
                  </span>
                </div>
              )}
              {proxySwitch}
            </div>
          </div>
        )}
        <div className={collapsed ? 'px-2 pb-3' : 'px-3 pb-3'}>{routingControl}</div>
      </aside>
    </TooltipProvider>
  )
}
