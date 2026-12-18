import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowRight, ArrowUpRight, Check, ChevronRight, Globe, Laptop, Minus, Plus, Server, Terminal, X } from 'lucide-react'
import type { Connection } from '@/types'
import { formatBytes, formatDuration } from '@/types'
import { formatDateTime } from '@/lib/format'
import { useCopy } from '@/hooks/use-copy'
import { Sheet, SheetContent, SheetTitle, SheetDescription } from '@/components/ui/sheet'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { AppIcon } from '@/components/common/AppIcon'
import { Copyable } from '@/components/common/Copyable'
import { IP } from '@/components/common/IP'
import { IpAttribution } from '@/components/common/IpAttribution'
import { PolicyIcon } from '@/components/common/PolicyIcon'
import { ProxyStatusBars } from '@/components/proxies/ProxyStatusBars'
import type { NodeHealth } from '@/lib/node-health'
import {
  DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator,
  DropdownMenuSub, DropdownMenuSubContent, DropdownMenuSubTrigger, DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import {
  processName, applicationIdentifierCondition, hostCidr, supportsBypass,
  type ConnectionCondition, type QuickOperation,
} from '@/lib/connection-config'
import { localizeConnectionStatus, normalizeAppName } from '@/lib/connection-route'
import {
  computeConnectionJourney,
  computeLinkRail,
  computeProcessLineage,
  computeTrafficSplit,
  type LinkRailModel,
  type LinkRailStatus,
} from '@/lib/connection-details-visual'
import { cn } from '@/lib/utils'
import { ConnectionQuickConfig, type QuickConfigProps } from './ConnectionQuickConfig'
import { ConnectionTiming } from './ConnectionTiming'
import { ConnectionTrafficChart } from './ConnectionTrafficChart'

type ConfigureMenu = {
  ruleSets: string[]
  bypass: (kind: ConnectionCondition['kind']) => boolean
  onSelect: (condition: ConnectionCondition, operation: QuickOperation) => void
}

function ConfigureActions({ label, condition, menu }: { label: string; condition: ConnectionCondition; menu: ConfigureMenu }) {
  const { t } = useTranslation('connections')
  const triggerLabel = t('details.configureItem', { label })
  return (
    <DropdownMenu>
      <DropdownMenuTrigger
        title={triggerLabel}
        aria-label={triggerLabel}
        className="inline-flex size-5 shrink-0 cursor-pointer items-center justify-center rounded text-muted-foreground outline-none hover:bg-muted hover:text-foreground focus-visible:ring-1 focus-visible:ring-brand data-popup-open:bg-muted data-popup-open:text-foreground"
      >
        <Plus className="size-3.5" />
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-auto">
        <DropdownMenuItem onClick={() => menu.onSelect(condition, { kind: 'rule' })}>{t('details.addRule')}</DropdownMenuItem>
        <DropdownMenuSub>
          <DropdownMenuSubTrigger disabled={menu.ruleSets.length === 0} className="data-disabled:pointer-events-none data-disabled:opacity-50">
            {t('details.addToRuleSet')}
          </DropdownMenuSubTrigger>
          <DropdownMenuSubContent className="max-w-64">
            {menu.ruleSets.map((name) => (
              <DropdownMenuItem key={name} onClick={() => menu.onSelect(condition, { kind: 'ruleSet', name })}>
                <span className="truncate">{name}</span>
              </DropdownMenuItem>
            ))}
          </DropdownMenuSubContent>
        </DropdownMenuSub>
        {menu.bypass(condition.kind) && (
          <>
            <DropdownMenuSeparator />
            <DropdownMenuItem onClick={() => menu.onSelect(condition, { kind: 'bypass' })}>{t('details.bypassCapture')}</DropdownMenuItem>
            {condition.kind === 'process' && (
              <>
                <DropdownMenuItem onClick={() => menu.onSelect(condition, { kind: 'applicationFilter', mode: 'exclude' })}>
                  {t('details.addToExcludeList')}
                </DropdownMenuItem>
                <DropdownMenuItem onClick={() => menu.onSelect(condition, { kind: 'applicationFilter', mode: 'include' })}>
                  {t('details.addToIncludeList')}
                </DropdownMenuItem>
              </>
            )}
          </>
        )}
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

function CopyChip({
  value,
  title,
  className,
  children,
}: {
  value: string
  title?: string
  className?: string
  children: ReactNode
}) {
  const { t } = useTranslation(['connections', 'common'])
  const { copied, copy } = useCopy()
  const done = copied !== null
  return (
    <button
      type="button"
      title={done ? t('common:actions.copied') : (title ? t('details.copyWithTitle', { title }) : t('details.clickToCopy', { value }))}
      onClick={() => void copy(value)}
      className={cn(
        'inline-flex max-w-full cursor-pointer items-center gap-1.5 rounded-md border px-2 py-0.5 text-left transition-colors hover:border-foreground/25 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand',
        className,
      )}
    >
      {children}
      {done && <Check className="size-3 shrink-0 text-emerald-500" aria-hidden="true" />}
    </button>
  )
}

function DetailRow({ label, copy, children, condition, menu }: {
  label: string
  copy?: string
  children: ReactNode
  condition?: ConnectionCondition
  menu?: ConfigureMenu
}) {
  const value = copy ?? (typeof children === 'string' || typeof children === 'number' ? String(children) : undefined)
  return (
    <div className="grid grid-cols-[7rem_minmax(0,1fr)] gap-3 py-1.5 text-xs">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-all">
        {children && value ? (
          <Copyable
            persistent
            value={value}
            actions={condition && menu && <ConfigureActions label={label} condition={condition} menu={menu} />}
          >
            {children}
          </Copyable>
        ) : (
          children || '—'
        )}
      </dd>
    </div>
  )
}

const routeToneBadge: Record<'ok' | 'brand' | 'fail' | 'neutral', string> = {
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
  brand: 'border-brand/35 bg-brand/10 text-brand',
  fail: 'border-destructive/35 bg-destructive/10 text-destructive',
  neutral: 'border-border bg-muted/50 text-muted-foreground',
}

function LinkRailBadge({ status }: { status: LinkRailStatus }) {
  if (status === 'ok') {
    return (
      <span className="flex size-4 shrink-0 items-center justify-center rounded-full bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
        <Check className="size-2.5" />
      </span>
    )
  }
  if (status === 'fail') {
    return (
      <span className="flex size-4 shrink-0 items-center justify-center rounded-full bg-destructive/15 text-destructive">
        <X className="size-2.5" />
      </span>
    )
  }
  if (status === 'active') {
    return (
      <span className="relative flex size-4 shrink-0 items-center justify-center">
        <span className="absolute inline-flex size-full rounded-full bg-brand/35 animate-ping motion-reduce:animate-none" />
        <span className="relative size-1.5 rounded-full bg-brand" />
      </span>
    )
  }
  return (
    <span className="flex size-4 shrink-0 items-center justify-center rounded-full bg-muted text-muted-foreground/60">
      <Minus className="size-2.5" />
    </span>
  )
}

function LinkRailCard({
  rail,
  zeroRtt,
  reused,
}: {
  rail: LinkRailModel
  zeroRtt?: boolean
  reused?: boolean
}) {
  const { t } = useTranslation('connections')
  const segClass = (status: LinkRailStatus) =>
    status === 'ok'
      ? 'border-emerald-500/50 text-emerald-700 dark:text-emerald-400'
      : status === 'fail'
        ? 'border-destructive/55 text-destructive'
        : status === 'active'
          ? 'border-dashed border-brand/50 text-brand'
          : 'border-dashed border-border text-muted-foreground'

  return (
    <section className="space-y-3 border-t border-border/70 pt-5 text-xs first:border-t-0 first:pt-0" aria-label={t('linkRail.ariaLabel')}>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <span className="font-medium text-foreground">{t('linkRail.title')}</span>
        <div className="flex flex-wrap items-center gap-1.5">
          {rail.carrier && (
            <span className="rounded bg-muted px-1.5 py-0.5 font-mono text-[10px] text-muted-foreground">
              {rail.carrier}
            </span>
          )}
          {zeroRtt && (
            <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.5 text-[10px] text-emerald-700 dark:text-emerald-400">
              0-RTT
            </span>
          )}
          {reused && (
            <span className="rounded border border-brand/30 bg-brand/10 px-1.5 py-0.5 text-[10px] text-brand">
              {t('linkRail.reused')}
            </span>
          )}
        </div>
      </div>

      {/* Three-node, two-segment status rail */}
      <div className="grid grid-cols-[auto_1fr_auto_1fr_auto] items-start gap-1.5">
        <div className="flex flex-col items-center gap-1">
          <div className="flex size-8 items-center justify-center rounded-lg border border-border/80 bg-muted/35 text-foreground">
            <Laptop className="size-3.5" aria-hidden="true" />
          </div>
          <span className="text-[11px] text-muted-foreground">{rail.clientNode.label}</span>
        </div>

        <div className="flex min-w-0 flex-col items-center gap-1 pt-0.5">
          <div className="flex items-center gap-1 text-[10px]">
            <LinkRailBadge status={rail.clientToServer.status} />
            <span
              className={cn(
                'truncate',
                rail.clientToServer.status === 'fail'
                  ? 'font-medium text-destructive'
                  : rail.clientToServer.status === 'ok'
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-muted-foreground',
              )}
            >
              {rail.clientToServer.label}
            </span>
          </div>
          <div className={cn('w-full border-t-2', segClass(rail.clientToServer.status))} />
        </div>

        <div className="flex max-w-28 flex-col items-center gap-1">
          <div
            className={cn(
              'flex size-8 items-center justify-center rounded-lg border',
              rail.serverNode.status === 'ok'
                ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                : rail.serverNode.status === 'fail'
                  ? 'border-destructive/40 bg-destructive/10 text-destructive'
                  : 'border-border/80 bg-muted/35 text-muted-foreground',
            )}
          >
            <Server className="size-3.5" aria-hidden="true" />
          </div>
          <span className="max-w-full truncate text-[11px] font-medium text-foreground" title={rail.serverNode.label}>
            {rail.serverNode.label}
          </span>
          <span className="text-[10px] leading-none text-muted-foreground">
            {rail.serverNode.subtitle}
          </span>
        </div>

        <div className="flex min-w-0 flex-col items-center gap-1 pt-0.5">
          <div className="flex items-center gap-1 text-[10px]">
            <LinkRailBadge status={rail.serverToTarget.status} />
            <span
              className={cn(
                'truncate',
                rail.serverToTarget.status === 'fail'
                  ? 'font-medium text-destructive'
                  : rail.serverToTarget.status === 'ok'
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-muted-foreground',
              )}
            >
              {rail.serverToTarget.label}
            </span>
          </div>
          <div className={cn('w-full border-t-2', segClass(rail.serverToTarget.status))} />
        </div>

        <div className="flex flex-col items-center gap-1">
          <div
            className={cn(
              'flex size-8 items-center justify-center rounded-lg border',
              rail.targetNode.status === 'ok'
                ? 'border-emerald-500/35 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                : rail.targetNode.status === 'fail'
                  ? 'border-destructive/40 bg-destructive/10 text-destructive'
                  : 'border-border/80 bg-muted/35 text-muted-foreground',
            )}
          >
            <Globe className="size-3.5" aria-hidden="true" />
          </div>
          <span className="text-[11px] text-muted-foreground">{rail.targetNode.label}</span>
        </div>
      </div>

      {(rail.clientToServer.error || rail.serverToTarget.error) && (
        <div
          role="status"
          className="space-y-1 rounded-lg border border-destructive/25 bg-destructive/5 px-3 py-2 text-destructive"
        >
          {rail.clientToServer.error && (
            <p className="break-all leading-relaxed">
              <span className="font-medium">{t('linkRail.clientToServerError')}</span>
              {rail.clientToServer.error}
            </p>
          )}
          {rail.serverToTarget.error && (
            <p className="break-all leading-relaxed">
              <span className="font-medium">{t('linkRail.serverToTargetError')}</span>
              {rail.serverToTarget.error}
            </p>
          )}
        </div>
      )}
    </section>
  )
}

export function ConnectionDetails({
  connection,
  paused,
  retained,
  historical = false,
  nodeHealth,
  onNavigateProxies,
  onClose,
  quickConfig,
  onHttpRecords,
}: {
  onHttpRecords?: (id: string) => void
  connection: Connection | null
  paused: boolean
  retained: boolean
  historical?: boolean
  nodeHealth?: NodeHealth
  onNavigateProxies?: () => void
  onClose: () => void
  quickConfig: QuickConfigProps
}) {
  const { t } = useTranslation(['connections', 'common'])
  const [selected, setSelected] = useState<{
    connectionId: string
    condition: ConnectionCondition
    operation: QuickOperation
  } | null>(null)
  const [notice, setNotice] = useState<{ connectionId: string; message: string } | null>(null)

  const trace = connection?.routeTrace
  const executableName = connection && processName(connection)
  const cidr = connection && hostCidr(connection.targetHost)
  const menu: ConfigureMenu | undefined = connection
    ? {
        ruleSets: (quickConfig.settings.ruleSets ?? []).map((set) => set.name),
        bypass: (kind) => supportsBypass(kind, quickConfig.status?.backend, connection.backend),
        onSelect: (condition, operation) => {
          setNotice(null)
          setSelected({ connectionId: connection.id, condition, operation })
        },
      }
    : undefined

  const recordedRates =
    quickConfig.settings.connectionRateHistory === true &&
    !!quickConfig.status?.capabilities?.includes('connectionRateHistory')

  const journey = connection ? computeConnectionJourney(connection) : null
  const trafficSplit = connection
    ? computeTrafficSplit(connection.uploadBytes, connection.downloadBytes)
    : null
  const lineage = connection ? computeProcessLineage(connection, executableName) : null
  const primaryOutbound = connection?.outboundName ?? trace?.outbounds[0]?.name
  const linkRail = connection
    ? computeLinkRail(connection.timing?.link, primaryOutbound)
    : null

  const isLiveActive =
    connection?.status === 'active' && !connection.error && !paused && !retained && !historical
  const statusTone = connection?.error || journey?.routeKind === 'blocked'
    ? 'border-destructive/35 bg-destructive/10 text-destructive'
    : isLiveActive
      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
      : 'border-border bg-muted/50 text-muted-foreground'

  const targetTitle = connection ? connection.domain || connection.targetHost : ''
  const targetCopy = connection ? `${targetTitle}:${connection.targetPort}` : ''

  return (
    <Sheet
      open={connection !== null}
      onOpenChange={(open) => {
        if (!open) {
          setSelected(null)
          onClose()
        }
      }}
    >
      {connection && journey && trafficSplit && lineage && (
        <SheetContent size="wide">
          {/* Top identity header */}
          <div className="shrink-0 space-y-4 border-b border-border p-5 pr-12">
            <div className="flex items-start gap-3">
              <AppIcon
                path={connection.appPath}
                identifier={connection.appIdentifier}
                name={connection.appName}
                className="mt-0.5 size-9 shrink-0 rounded-lg"
              />
              <div className="min-w-0 flex-1 space-y-1">
                <div className="flex items-start justify-between gap-2">
                  <SheetTitle className="min-w-0 break-all font-mono text-[15px] font-semibold leading-snug text-foreground">
                    <Copyable value={targetCopy}>
                      <span>{targetTitle}</span>
                      <span className="font-normal text-muted-foreground">:{connection.targetPort}</span>
                    </Copyable>
                  </SheetTitle>
                  <Badge variant="outline" className={cn('shrink-0 gap-1.5 font-normal', statusTone)}>
                    {isLiveActive && (
                      <span className="size-1.5 rounded-full bg-emerald-500 animate-pulse motion-reduce:animate-none" />
                    )}
                    {localizeConnectionStatus(connection)}
                  </Badge>
                </div>

                <SheetDescription className="flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted-foreground">
                  {normalizeAppName(connection.appName) && (
                    <span className="font-medium text-foreground/85">{normalizeAppName(connection.appName)}</span>
                  )}
                  <span>{t(`backend.${connection.backend}`)}</span>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono">{connection.transport}</span>
                  {connection.protocol && (
                    <span className="rounded bg-muted px-1.5 py-0.25 font-mono text-[10px] text-foreground/80">
                      {connection.protocol.toUpperCase()}
                    </span>
                  )}
                  {connection.zeroRtt && (
                    <span className="rounded border border-emerald-500/30 bg-emerald-500/10 px-1.5 py-0.25 text-[10px] text-emerald-700 dark:text-emerald-400">
                      0-RTT
                    </span>
                  )}
                  {connection.connectionReused && (
                    <span className="rounded border border-brand/30 bg-brand/10 px-1.5 py-0.25 text-[10px] text-brand">
                      {t('protocol.reused')}
                    </span>
                  )}
                  {paused && <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">{t('details.paused')}</Badge>}
                  {historical && <Badge variant="secondary" className="h-4 px-1.5 text-[10px]">{t('details.history')}</Badge>}
                </SheetDescription>
              </div>
            </div>

            {onHttpRecords &&
              connection.transport === 'TCP' &&
              quickConfig.status?.capabilities?.includes('mitm') && (
                <div>
                  <Button size="sm" variant="outline" onClick={() => onHttpRecords(connection.id)}>
                    {t('details.viewHttpRecords')}
                  </Button>
                </div>
              )}

            {/* Traffic, duration, and upload/download ratio bar */}
            <div className="space-y-2">
              <div className="grid grid-cols-3 gap-3 tabular-nums">
                <div>
                  <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                    <span aria-hidden="true" className="size-1.5 rounded-full bg-sky-500" />
                    {t('common:direction.upload')}
                  </div>
                  <div className="mt-0.5 text-sm font-semibold text-foreground">
                    {connection.capabilities.traffic ? formatBytes(connection.uploadBytes) : '—'}
                  </div>
                </div>
                <div>
                  <div className="flex items-center gap-1.5 text-[11px] text-muted-foreground">
                    <span aria-hidden="true" className="size-1.5 rounded-full bg-emerald-500" />
                    {t('common:direction.download')}
                  </div>
                  <div className="mt-0.5 text-sm font-semibold text-foreground">
                    {connection.capabilities.traffic ? formatBytes(connection.downloadBytes) : '—'}
                  </div>
                </div>
                <div className="text-right">
                  <div className="text-[11px] text-muted-foreground">{t('details.duration')}</div>
                  <div className="mt-0.5 text-sm font-semibold text-foreground">
                    {connection.capabilities.lifecycle ? formatDuration(connection.duration) : '—'}
                  </div>
                </div>
              </div>

              {connection.capabilities.traffic && (
                <div
                  className="flex h-1.5 w-full gap-0.5 overflow-hidden rounded-full bg-muted"
                  role="img"
                  aria-label={t('details.trafficSplitAria', { upload: formatBytes(connection.uploadBytes), download: formatBytes(connection.downloadBytes) })}
                >
                  {trafficSplit.hasTraffic && (
                    <>
                      {trafficSplit.uploadPercent > 0 && (
                        <div
                          className="h-full bg-sky-500/85 transition-[width] duration-300 ease-out first:rounded-l-full last:rounded-r-full motion-reduce:transition-none"
                          style={{ width: `${trafficSplit.uploadPercent}%` }}
                        />
                      )}
                      {trafficSplit.downloadPercent > 0 && (
                        <div
                          className="h-full bg-emerald-500/85 transition-[width] duration-300 ease-out first:rounded-l-full last:rounded-r-full motion-reduce:transition-none"
                          style={{ width: `${trafficSplit.downloadPercent}%` }}
                        />
                      )}
                    </>
                  )}
                </div>
              )}
            </div>
          </div>

          {/* Main scrollable content */}
          <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-5 text-[13px]">
            {/* 60-second mirrored bidirectional rate chart */}
            {connection.capabilities.traffic && (
              <ConnectionTrafficChart
                key={`${connection.instanceId}:${connection.id}:${recordedRates}`}
                connection={connection}
                suspended={paused || retained}
                historical={historical}
                recordedRates={recordedRates}
              />
            )}

            {selected?.connectionId === connection.id && (
              <ConnectionQuickConfig
                key={`${connection.id}:${selected.condition.kind}:${selected.condition.value}:${JSON.stringify(selected.operation)}`}
                {...quickConfig}
                condition={selected.condition}
                operation={selected.operation}
                onCancel={() => setSelected(null)}
                onSaved={(message) => {
                  setSelected(null)
                  setNotice({ connectionId: connection.id, message })
                }}
              />
            )}

            {notice?.connectionId === connection.id && (
              <p role="status" className="rounded-lg bg-muted/45 px-3 py-2 text-xs text-foreground">
                {notice.message}
              </p>
            )}
            {retained && (
              <p className="text-xs text-muted-foreground">{t('details.retainedNotice')}</p>
            )}
            {historical && (
              <p className="text-xs text-muted-foreground">{t('details.historicalNotice')}</p>
            )}

            {connection.error && (
              <section className="rounded-lg bg-destructive/10 px-3 py-2.5 text-xs text-destructive">
                <h3 className="mb-1 font-medium">{t('details.errorDetails')}</h3>
                <Copyable persistent value={connection.error} className="leading-relaxed" />
              </section>
            )}

            {/* End-to-end connection path (Source → Routing & Outbound Chain → Destination) */}
            <section className="space-y-3 border-t border-border/70 pt-5 text-xs first:border-t-0 first:pt-0" aria-label={t('details.connectionPath')}>
              <div className="flex items-center justify-between gap-2">
                <span className="font-medium text-foreground">{t('details.connectionPath')}</span>
                <Badge
                  variant="outline"
                  className={cn('gap-1.5 font-normal', routeToneBadge[journey.routeTone])}
                >
                  <PolicyIcon policy={connection.route} kind={journey.routeKind} />
                  {journey.routeLabel}
                </Badge>
              </div>

              <div className="relative space-y-3 pl-5">
                {/* Vertical connector spine */}
                <span
                  aria-hidden="true"
                  className="pointer-events-none absolute top-2 bottom-2 left-[5px] w-px bg-border"
                />

                {/* 1. Source */}
                <div className="relative space-y-1">
                  <span
                    aria-hidden="true"
                    className="absolute top-1.5 -left-5 size-2.5 rounded-full border-2 border-background bg-foreground/60"
                  />
                  <div className="text-[11px] text-muted-foreground">{t('details.source')}</div>
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    {executableName ? (
                      <Copyable
                        persistent
                        value={executableName}
                        actions={
                          menu && (
                            <ConfigureActions
                              label={t('details.processName')}
                              condition={{ kind: 'process', value: executableName }}
                              menu={menu}
                            />
                          )
                        }
                        className="font-medium text-foreground"
                      >
                        {normalizeAppName(connection.appName) && normalizeAppName(connection.appName) !== executableName
                          ? `${normalizeAppName(connection.appName)} (${executableName})`
                          : executableName}
                      </Copyable>
                    ) : (
                      <span className="font-medium text-foreground">
                        {normalizeAppName(connection.appName) || t('common:labels.unknownApp')}
                      </span>
                    )}
                    {connection.inbound?.name && (
                      <span className="rounded bg-muted px-1.5 py-0.25 text-[10px] text-muted-foreground">
                        {t('details.inboundTag', { name: connection.inbound.name })}
                      </span>
                    )}
                    {connection.source && (
                      <span className="font-mono text-[11px] text-muted-foreground">
                        {connection.source.host}:{connection.source.port}
                      </span>
                    )}
                  </div>
                </div>

                {/* 2. Routing decision & outbound chain */}
                <div className="relative space-y-2">
                  <span
                    aria-hidden="true"
                    className={cn(
                      'absolute top-1.5 -left-5 size-2.5 rounded-full border-2 border-background',
                      journey.routeTone === 'brand'
                        ? 'bg-brand'
                        : journey.routeTone === 'ok'
                          ? 'bg-emerald-500'
                          : journey.routeTone === 'fail'
                            ? 'bg-destructive'
                            : 'bg-muted-foreground',
                    )}
                  />
                  <div className="text-[11px] text-muted-foreground">{t('details.routingAndOutbound')}</div>

                  {/* Matched rule and category tags */}
                  <div className="flex flex-wrap items-center gap-1.5">
                    {journey.matchedRule ? (
                      <CopyChip
                        value={journey.matchedRule}
                        className="border-border/80 bg-muted/35 font-mono text-[11px] text-foreground"
                      >
                        <span className="break-all">{journey.matchedRule}</span>
                      </CopyChip>
                    ) : (
                      <span className="text-muted-foreground">{t('details.defaultPolicy')}</span>
                    )}
                    {journey.tags.map((tag) => (
                      <CopyChip
                        key={tag.key}
                        value={tag.display}
                        className="border-brand/25 bg-brand/8 font-mono text-[10px] text-brand"
                      >
                        <span>{tag.display}</span>
                      </CopyChip>
                    ))}
                  </div>

                  {/* Policy group → relay outbound → final outbound chain */}
                  {(journey.policyName || journey.outbounds.length > 0) && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      {journey.policyName && (
                        <>
                          <span className="inline-flex items-center gap-1 rounded-md bg-muted/60 px-2 py-0.5 text-[11px] text-muted-foreground">
                            <span>{journey.policyName}</span>
                          </span>
                          {journey.outbounds.length > 0 && (
                            <ArrowRight className="size-3 shrink-0 text-muted-foreground/60" aria-hidden="true" />
                          )}
                        </>
                      )}
                      {journey.outbounds.map((hop, idx) => (
                        <div key={`${hop.name}-${idx}`} className="inline-flex items-center gap-1.5">
                          {idx > 0 && (
                            <ArrowRight className="size-3 shrink-0 text-muted-foreground/60" aria-hidden="true" />
                          )}
                          <CopyChip
                            value={hop.name}
                            className={cn(
                              'text-[11px]',
                              hop.isFinal
                                ? nodeHealth?.status === 'down'
                                  ? 'border-destructive/40 bg-destructive/10 font-medium text-foreground'
                                  : nodeHealth?.status === 'degraded'
                                    ? 'border-amber-500/35 bg-amber-500/10 font-medium text-foreground'
                                    : 'border-brand/35 bg-brand/10 font-medium text-foreground'
                                : 'border-border/70 bg-muted/30 text-muted-foreground',
                            )}
                          >
                            {hop.isFinal && nodeHealth && nodeHealth.status !== 'healthy' && (
                              <span
                                aria-hidden="true"
                                className={cn(
                                  'size-1.5 shrink-0 rounded-full',
                                  nodeHealth.status === 'down'
                                    ? 'bg-destructive'
                                    : 'bg-amber-500 dark:bg-amber-400',
                                )}
                              />
                            )}
                            <span>{hop.name}</span>
                            {hop.protocol && (
                              <span className="font-mono text-[10px] opacity-75">
                                {hop.protocol}
                              </span>
                            )}
                          </CopyChip>
                        </div>
                      ))}
                    </div>
                  )}

                  {nodeHealth && nodeHealth.status !== 'healthy' && (
                    <div
                      role="status"
                      className={cn(
                        'space-y-2 rounded-lg border px-3 py-2 text-[11px]',
                        nodeHealth.status === 'down'
                          ? 'border-destructive/30 bg-destructive/[0.06]'
                          : 'border-amber-500/30 bg-amber-500/[0.06]',
                      )}
                    >
                      <div className="flex items-center justify-between gap-2">
                        <div className="min-w-0">
                          <span
                            className={cn(
                              'font-medium',
                              nodeHealth.status === 'down'
                                ? 'text-destructive'
                                : 'text-amber-700 dark:text-amber-400',
                            )}
                          >
                            {t('details.nodeStatus', { label: nodeHealth.label })}
                          </span>
                          <span className="text-muted-foreground"> · {nodeHealth.reason}</span>
                        </div>
                        {onNavigateProxies && (
                          <button
                            type="button"
                            onClick={() => {
                              onClose()
                              onNavigateProxies()
                            }}
                            className="inline-flex shrink-0 cursor-pointer items-center gap-0.5 font-medium text-foreground/80 transition-colors hover:text-foreground"
                          >
                            <span>{t('details.goToProxies')}</span>
                            <ArrowUpRight className="size-3" aria-hidden="true" />
                          </button>
                        )}
                      </div>
                      {nodeHealth.bars.source !== 'none' && (
                        <div className="flex items-center justify-between gap-3">
                          <span className="text-[10px] text-muted-foreground">
                            {t(nodeHealth.bars.source === 'linkCheck' ? 'details.recentLinkChecks' : 'details.recentQuality')}
                          </span>
                          <ProxyStatusBars bars={nodeHealth.bars} />
                        </div>
                      )}
                    </div>
                  )}

                  {journey.traceIncomplete && (
                    <p className="text-[11px] text-muted-foreground">{t('details.traceIncomplete')}</p>
                  )}
                  {journey.traceMissing && (
                    <p className="text-[11px] text-muted-foreground">{t('details.traceMissing')}</p>
                  )}
                </div>

                {/* 3. Destination */}
                <div className="relative space-y-1">
                  <span
                    aria-hidden="true"
                    className="absolute top-1.5 -left-5 size-2.5 rounded-full border-2 border-background bg-emerald-500"
                  />
                  <div className="text-[11px] text-muted-foreground">{t('details.destination')}</div>
                  <div className="space-y-1">
                    {connection.domain && (
                      <div className="flex flex-wrap items-center gap-1.5">
                        <Copyable
                          persistent
                          value={connection.domain}
                          actions={
                            menu && (
                              <ConfigureActions
                                label={t('details.domain')}
                                condition={{ kind: 'domain', value: connection.domain }}
                                menu={menu}
                              />
                            )
                          }
                          className="break-all font-mono font-medium text-foreground"
                        >
                          {connection.domain}
                        </Copyable>
                        {connection.domainSource && (
                          <span className="rounded bg-muted px-1.5 py-0.25 text-[10px] text-muted-foreground">
                            {t(`details.domainSources.${connection.domainSource}`)}
                          </span>
                        )}
                      </div>
                    )}
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <Copyable
                        persistent
                        value={connection.targetHost}
                        actions={
                          cidr &&
                          menu && (
                            <ConfigureActions
                              label={t('details.targetAddress')}
                              condition={{ kind: 'ip', value: cidr }}
                              menu={menu}
                            />
                          )
                        }
                        className="font-mono text-foreground/90"
                      >
                        <IP value={connection.targetHost} />
                        <span className="text-muted-foreground">:{connection.targetPort}</span>
                      </Copyable>
                      <IpAttribution ip={connection.targetHost} />
                    </div>
                  </div>
                </div>
              </div>
            </section>

            {/* End-to-end link feedback rail (shown when timing.link is present) */}
            {linkRail && (
              <LinkRailCard
                rail={linkRail}
                zeroRtt={connection.zeroRtt}
                reused={connection.connectionReused}
              />
            )}

            {/* Connection timing waterfall */}
            {connection.timing &&
              (connection.timing.stages.length > 0 ||
                (connection.timing.remote?.length ?? 0) > 0 ||
                connection.timing.remoteExpected) && (
                <div
                  className={cn(
                    'border-t border-border/70 pt-5 [&>section]:mt-0 [&>section]:border-t-0 [&>section]:pt-0',
                    historical && '[&_.animate-pulse]:animate-none',
                  )}
                >
                  <ConnectionTiming
                    timing={connection.timing}
                    closed={connection.status === 'closed' || connection.status === 'interrupted'}
                    outboundLabel={primaryOutbound}
                    reused={connection.connectionReused}
                  />
                </div>
              )}

            {/* Process lineage call chain */}
            {lineage.hasAncestors && (
              <section className="space-y-2 border-t border-border/70 pt-5 text-xs" aria-label={t('details.processLineage')}>
                <div className="flex items-center gap-1.5 font-medium text-foreground">
                  <Terminal className="size-3.5 text-muted-foreground" aria-hidden="true" />
                  <span>{t('details.processLineage')}</span>
                </div>
                <div className="flex flex-wrap items-center gap-1.5">
                  {lineage.nodes.map((node, index) => (
                    <div key={`${node.fullPath ?? node.name}-${index}`} className="inline-flex items-center gap-1.5">
                      {index > 0 && (
                        <ArrowRight className="size-3 shrink-0 text-muted-foreground/60" aria-hidden="true" />
                      )}
                      {node.fullPath ? (
                        <CopyChip
                          value={node.fullPath}
                          title={node.fullPath}
                          className={cn(
                            'font-mono text-[11px]',
                            node.current
                              ? 'border-brand/35 bg-brand/10 font-medium text-foreground'
                              : 'border-border/70 bg-muted/35 text-muted-foreground',
                          )}
                        >
                          <span>{node.name}</span>
                        </CopyChip>
                      ) : (
                        <span
                          className={cn(
                            'inline-flex items-center rounded-md border px-2 py-0.5 font-mono text-[11px]',
                            node.current
                              ? 'border-brand/35 bg-brand/10 font-medium text-foreground'
                              : 'border-border/70 bg-muted/35 text-muted-foreground',
                          )}
                        >
                          {node.name}
                        </span>
                      )}
                    </div>
                  ))}
                </div>
              </section>
            )}

            {/* Low-frequency troubleshooting metadata (collapsible drawer preserving copy and quick-config actions) */}
            <details className="group border-t border-border/70 pt-4 text-xs">
              <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-muted-foreground transition-colors hover:text-foreground [&::-webkit-details-marker]:hidden">
                <ChevronRight className="size-3.5 transition-transform duration-150 group-open:rotate-90 motion-reduce:transition-none" />
                <span>{t('details.technicalDetails')}</span>
              </summary>

              <div className="mt-3 space-y-4">
                {/* Source application details */}
                <div>
                  <h4 className="mb-1 text-[11px] font-medium text-muted-foreground">{t('details.appAndProcess')}</h4>
                  <dl className="divide-y divide-border/50">
                    <DetailRow label={t('details.appIdentifier')} condition={applicationIdentifierCondition(connection)} menu={menu}>
                      {connection.appIdentifier}
                    </DetailRow>
                    {connection.application?.bundle_id && (
                      <DetailRow label={t('details.bundleId')} condition={{ kind: 'bundle', value: connection.application.bundle_id }} menu={menu}>
                        {connection.application.bundle_id}
                      </DetailRow>
                    )}
                    {connection.application?.signing_id && (
                      <DetailRow label={t('details.signingId')} condition={{ kind: 'signing', value: connection.application.signing_id }} menu={menu}>
                        {connection.application.signing_id}
                      </DetailRow>
                    )}
                    <DetailRow label={t('details.appPath')} condition={connection.appPath ? { kind: 'path', value: connection.appPath } : undefined} menu={menu}>
                      {connection.appPath}
                    </DetailRow>
                    {connection.application?.pid !== undefined && (
                      <DetailRow label={t('details.pid')}>{connection.application.pid}</DetailRow>
                    )}
                  </dl>
                </div>

                {/* Capture, lookup, and classification rules */}
                <div className="border-t border-border/60 pt-3">
                  <h4 className="mb-1 text-[11px] font-medium text-muted-foreground">{t('details.captureAndMetadata')}</h4>
                  <dl className="divide-y divide-border/50">
                    <DetailRow label={t('details.captureMode')}>{t(`backend.${connection.backend}`)}</DetailRow>
                    {connection.inbound?.name && (
                      <DetailRow label={t('details.inboundName')}>{connection.inbound.name}</DetailRow>
                    )}
                    {connection.source && (
                      <DetailRow label={t('details.sourceAddress')}>
                        {`${connection.source.host}:${connection.source.port}`}
                      </DetailRow>
                    )}
                    {connection.sourceMac && (
                      <DetailRow label={t('details.sourceMac')}>{connection.sourceMac}</DetailRow>
                    )}
                    {(connection.network?.service || connection.network?.interface) && (
                      <DetailRow label={t('details.networkInterface')}>
                        {[connection.network.service, connection.network.interface]
                          .filter(Boolean)
                          .join(' · ')}
                      </DetailRow>
                    )}
                    {connection.queryDomain && (
                      <DetailRow label={t('details.queryDomain')}>{connection.queryDomain}</DetailRow>
                    )}
                    {!!trace?.tagRules.length && (
                      <DetailRow label={t('details.classificationRules')}>
                        <ol className="list-decimal space-y-1 pl-4">
                          {trace.tagRules.map((tag, index) => (
                            <li key={index}>
                              <Copyable persistent value={tag.rule}>{tag.rule}</Copyable>
                              <span className="block text-muted-foreground">
                                {tag.key} = {JSON.stringify(tag.value)}
                              </span>
                            </li>
                          ))}
                        </ol>
                      </DetailRow>
                    )}
                    <DetailRow label={t('details.startTime')}>{formatDateTime(connection.startTime)}</DetailRow>
                    {connection.endTime !== undefined && (
                      <DetailRow label={t('details.endTime')}>{formatDateTime(connection.endTime)}</DetailRow>
                    )}
                  </dl>
                </div>
              </div>
            </details>
          </div>
        </SheetContent>
      )}
    </Sheet>
  )
}
