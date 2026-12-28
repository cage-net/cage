import { normalizeNodeLabel } from '@/lib/countries'
import { activeLocale } from '@/lib/i18n'
import {
  LEGACY_UNKNOWN_DOMAIN,
  eventRouteKind,
  localizeLogEventResult,
  localizeLogEventStatus,
  normalizeAppName,
} from '@/lib/connection-route'
import { useState, useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { useRouteTab } from '@/hooks/use-route-tab'
import { IP } from '@/components/common/IP'
import { PolicyIcon } from '@/components/common/PolicyIcon'
import { Copyable } from '@/components/common/Copyable'
import type { ProxyLogEvent, ProxyLogRouteKind, ProxyStatus, RouteKind } from '@/types'
import { Button } from '@/components/ui/button'
import { SearchInput } from '@/components/common/SearchInput'
import { Segmented } from '@/components/ui/segmented'
import { PageTabs } from '@/components/layout/PageTabs'
import { PageActions } from '@/components/layout/PageActions'
import { AppIcon } from '@/components/common/AppIcon'
import { ColumnResizer } from '@/components/common/ColumnResizer'
import { useColumnWidths, type ColumnSpec } from '@/hooks/use-column-widths'
import { popupMenu } from '@/lib/native-menu'
import { addRuleMenu } from '@/lib/quick-rule-menu'
import { useQuickRule } from '@/hooks/use-quick-rule'
import { hostCidr, type ConnectionCondition } from '@/lib/connection-config'
import { ConnectionQuickConfig, type QuickConfigProps } from '../connections/ConnectionQuickConfig'
import { isTauri } from '@tauri-apps/api/core'
import { remoteAddress } from '@/lib/remote-backends'
import { RuntimeLogs } from './RuntimeLogs'
import { RuntimeEvents } from './RuntimeEvents'

interface LogsViewProps {
  events: ProxyLogEvent[]
  onClear: () => void
  logError?: string
  quickConfig: QuickConfigProps
}

type RouteFilter = 'all' | 'proxy' | 'direct' | 'pass' | 'reject'

// Target is the only flexible column; other columns size tightly to content to maximize space for targets.
const COLUMNS: ColumnSpec[] = [
  { key: 'time', width: 96, min: 88 },
  { key: 'app', width: 160, min: 96 },
  { key: 'target', min: 200 },
  { key: 'route', width: 96, min: 72 },
  { key: 'status', width: 112, min: 72 },
  { key: 'result', width: 160, min: 80 },
]

export function LogsView({ status, events, onClear, logError, quickConfig }: LogsViewProps & { status: ProxyStatus | null }) {
  const { t } = useTranslation('observability')
  const [kind, setKind] = useRouteTab<'connections' | 'events' | 'runtime'>('connections')
  const supportsRuntimeLogs = isTauri() && !remoteAddress
  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <PageTabs label={t('logs.tabs.ariaLabel')} value={kind} onChange={setKind} options={[
        { value: 'connections', label: t('logs.tabs.connections') },
        { value: 'events', label: t('logs.tabs.events') },
        ...(supportsRuntimeLogs ? [{ value: 'runtime' as const, label: t('logs.tabs.runtime') }] : []),
      ]} />
      {kind === 'events' ? <div className="min-h-0 flex-1 overflow-y-auto">
        {status?.capabilities?.includes('runtimeEvents') ? <RuntimeEvents /> : <p className="text-sm text-muted-foreground">{t(status ? 'logs.eventsUnsupported.outdated' : 'logs.eventsUnsupported.disconnected')}</p>}
      </div> : kind === 'runtime' ? <RuntimeLogs /> : <ConnectionEvents events={events} onClear={onClear} logError={logError} quickConfig={quickConfig} />}
    </div>
  )
}

function ConnectionEvents({ events, onClear, logError, quickConfig }: LogsViewProps) {
  const { t } = useTranslation(['observability', 'common'])
  const [searchQuery, setSearchQuery] = useState('')
  const [routeFilter, setRouteFilter] = useState<RouteFilter>('all')
  const columns = useColumnWidths('cage-columns-logs-v2', COLUMNS)
  const [contextId, setContextId] = useState<string | null>(null)
  const quick = useQuickRule(quickConfig)

  const formatTarget = (event: ProxyLogEvent) => {
    const rawHost = event.domain ?? event.targetHost
    if (!rawHost || rawHost === LEGACY_UNKNOWN_DOMAIN) {
      if (event.queryType || eventRouteKind(event) === 'dns') {
        return event.statusCode === 'dnsLogEnabled' ? '' : t('logs.unknownDomain')
      }
      return ''
    }
    return `${rawHost}${event.queryType || event.targetPort === 0 ? '' : `:${event.targetPort}`}`
  }

  const openContextMenu = async (event: ProxyLogEvent, at: { x: number; y: number }) => {
    const target = formatTarget(event)
    const cidr = event.queryType ? undefined : hostCidr(event.targetHost)
    const conditions: ConnectionCondition[] = [
      ...(event.domain ? [{ kind: 'domain' as const, value: event.domain }] : []),
      ...(cidr ? [{ kind: 'ip' as const, value: cidr }] : []),
    ]
    const ruleMenu = addRuleMenu({ ...quickConfig, conditions, apply: quick.apply, custom: quick.setCustom })
    const app = normalizeAppName(event.appName) || event.appIdentifier
    const displayResult = localizeLogEventResult(event)
    setContextId(event.id)
    try {
      await popupMenu([
        !!target && { text: t('logs.contextMenu.copyTarget'), action: () => void navigator.clipboard.writeText(target) },
        !!event.domain && event.domain !== event.targetHost && { text: t('logs.contextMenu.copyIp'), action: () => void navigator.clipboard.writeText(event.targetHost) },
        !!displayResult && { text: t('logs.contextMenu.copyResult'), action: () => void navigator.clipboard.writeText(displayResult) },
        'separator',
        !!app && { text: t('logs.contextMenu.searchApp'), action: () => setSearchQuery(app) },
        !!target && { text: t('logs.contextMenu.searchTarget'), action: () => setSearchQuery(event.domain ?? event.targetHost) },
        'separator',
        ruleMenu && { ...ruleMenu, enabled: !quickConfig.busy },
      ], at)
    } finally {
      setContextId(null)
    }
  }

  const filteredEvents = useMemo(() => {
    return events
      .filter((event) => {
        if (routeFilter !== 'all' && eventRouteKind(event) !== routeFilter) {
          return false
        }
        if (!searchQuery.trim()) return true
        const query = searchQuery.toLowerCase()
        const displayResult = localizeLogEventResult(event)
        const displayStatus = localizeLogEventStatus(event)
        return (
          event.targetHost.toLowerCase().includes(query) ||
          (event.domain?.toLowerCase().includes(query) ?? false) ||
          String(event.targetPort).includes(query) ||
          event.appName.toLowerCase().includes(query) ||
          event.appIdentifier.toLowerCase().includes(query) ||
          (event.queryType?.toLowerCase() === query) ||
          displayStatus.toLowerCase().includes(query) ||
          (displayResult && displayResult.toLowerCase().includes(query))
        )
      })
      .reverse()
  }, [events, searchQuery, routeFilter])

  const counts = useMemo(() => {
    let proxyCount = 0
    let blockCount = 0
    let directCount = 0
    let passCount = 0
    for (const e of events) {
      const kind = eventRouteKind(e)
      if (kind === 'proxy') proxyCount++
      else if (kind === 'reject') blockCount++
      else if (kind === 'direct') directCount++
      else if (kind === 'pass') passCount++
    }
    return {
      all: events.length,
      proxy: proxyCount,
      block: blockCount,
      direct: directCount,
      pass: passCount,
    }
  }, [events])

  const routeColor = (kind: ProxyLogRouteKind | null) =>
    kind === 'proxy' ? 'text-brand' : kind === 'reject' ? 'text-destructive' : 'text-foreground'

  const policyIconKind = (kind: ProxyLogRouteKind | null): RouteKind | undefined => {
    if (kind === 'direct') return 'direct'
    if (kind === 'pass') return 'pass'
    if (kind === 'reject') return 'blocked'
    if (kind === 'proxy') return 'proxy'
    return undefined
  }

  const displayRoute = (event: ProxyLogEvent, kind: ProxyLogRouteKind | null) => {
    if (kind === 'proxy') return event.route && eventRouteKind({ route: event.route }) !== 'proxy' ? normalizeNodeLabel(event.route).name : t('common:route.proxy')
    if (kind === 'direct') return t('common:route.direct')
    if (kind === 'pass') return t('common:route.pass')
    if (kind === 'reject') return t('common:route.reject')
    if (kind === 'system') return t('logs.routeSystem')
    if (kind === 'dns') return 'DNS'
    return normalizeNodeLabel(event.route).name
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      {logError && (
        <div className="rounded-lg bg-destructive/10 px-3 py-2 text-[13px] text-destructive">
          {t('logs.readError', { error: logError })}
        </div>
      )}

      <PageActions>
        <div className="flex max-w-full flex-wrap items-center justify-end gap-2">
          <Segmented
            label={t('logs.routeFilterAria')}
            value={routeFilter}
            onChange={setRouteFilter}
            options={[
              { value: 'all', label: t('logs.routeWithCount', { label: t('common:route.all'), count: counts.all }) },
              { value: 'proxy', label: t('logs.routeWithCount', { label: t('common:route.proxy'), count: counts.proxy }) },
              { value: 'direct', label: t('logs.routeWithCount', { label: t('common:route.direct'), count: counts.direct }) },
              { value: 'pass', label: t('logs.routeWithCount', { label: t('common:route.pass'), count: counts.pass }) },
              { value: 'reject', label: t('logs.routeWithCount', { label: t('common:route.reject'), count: counts.block }) },
            ]}
          />
          <SearchInput
            value={searchQuery}
            onValueChange={setSearchQuery}
            placeholder={t('logs.searchPlaceholder')}
          />
          {quick.notice && (
            <span role={quick.notice.error ? 'alert' : 'status'} className={`text-xs ${quick.notice.error ? 'text-destructive' : 'text-muted-foreground'}`}>
              {quick.notice.message}
            </span>
          )}
          <Button variant="outline" size="sm" onClick={onClear} disabled={events.length === 0}>
            {t('common:actions.clear')}
          </Button>
        </div>
      </PageActions>

      {/* Table spans full panel width without an outer border; rows use zebra striping. */}
      <div className="-mx-6 flex min-h-0 flex-1 flex-col overflow-hidden">
        <div className="flex-1 overflow-auto">
          <table
            style={{ minWidth: columns.minWidth }}
            className="w-full table-fixed border-collapse text-left text-[13px] [&_td]:overflow-hidden [&_td]:text-ellipsis [&_td:first-child]:pl-6 [&_td:last-child]:pr-6 [&_th:first-child]:pl-6 [&_th:last-child]:pr-6"
          >
            <colgroup>
              {COLUMNS.map((column) => <col key={column.key} style={{ width: columns.widths[column.key] }} />)}
            </colgroup>
            <thead className="sticky top-0 z-10 bg-background text-[11px] text-muted-foreground shadow-[inset_0_-1px_0_var(--border)]">
              <tr>
                {(['time', 'app', 'target', 'route', 'status', 'result'] as const).map((key, index, keys) => (
                  <th key={key} className="relative px-3 py-1.5 font-medium">
                    {t(`logs.columns.${key}`)}
                    {index < keys.length - 1 && <ColumnResizer {...columns.resizer(index)} />}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {filteredEvents.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-16 text-center text-muted-foreground">
                    {t(searchQuery || routeFilter !== 'all' ? 'logs.empty.noMatch' : 'logs.empty.noEvents')}
                  </td>
                </tr>
              ) : (
                filteredEvents.map((event) => {
                  const target = formatTarget(event)
                  const kind = eventRouteKind(event)
                  const routeLabel = displayRoute(event, kind)
                  const appName = normalizeAppName(event.appName)
                  const appLabel = appName || (event.appIdentifier && event.appIdentifier !== 'unknown' ? event.appIdentifier : '') || (kind === 'system' ? t('logs.systemFallback') : t('common:labels.unknownApp'))
                  const statusLabel = localizeLogEventStatus(event)
                  const resultLabel = localizeLogEventResult(event)
                  return (
                    <tr
                      key={event.id}
                      aria-selected={event.id === contextId}
                      onContextMenu={(mouse) => {
                        if (window.getSelection()?.toString()) return
                        mouse.preventDefault()
                        void openContextMenu(event, { x: mouse.clientX, y: mouse.clientY })
                      }}
                      className="even:bg-foreground/[0.03] hover:bg-foreground/[0.06] aria-selected:bg-brand/15 [&>td]:px-3 [&>td]:py-1 [&>td]:leading-5"
                    >
                      <td className="whitespace-nowrap tabular-nums text-muted-foreground">
                        {new Date(event.timestamp).toLocaleTimeString(activeLocale(), { hour12: false })}
                      </td>

                      <td>
                        <div className="flex min-w-0 items-center gap-2">
                          <AppIcon
                            path={event.appPath}
                            identifier={event.appIdentifier}
                            name={appName}
                            className="size-5 shrink-0 rounded-[4px]"
                          />
                          <span className="truncate" title={event.appIdentifier || appLabel}>
                            {appLabel}
                          </span>
                        </div>
                      </td>

                      <td className="font-mono text-[12px]">
                        {/* Keep every row single-line: show IP after domain and truncate IP first when space is tight. */}
                        <div className="flex min-w-0 items-center gap-1.5">
                          {target ? <Copyable truncate value={target} className="min-w-0" /> : <span className="text-muted-foreground">—</span>}
                          {event.domain && event.domain !== event.targetHost && (
                            <IP value={event.targetHost} className="min-w-0 shrink-[4] truncate text-[11px] text-muted-foreground" />
                          )}
                          {event.queryType && (
                            <span className="shrink-0 font-sans text-[11px] text-muted-foreground">{event.queryType}</span>
                          )}
                        </div>
                      </td>

                      <td>
                        <div className={`flex min-w-0 items-center gap-1.5 ${routeColor(kind)}`}>
                          <PolicyIcon policy={event.route} kind={policyIconKind(kind)} />
                          <span className="min-w-0 truncate" title={routeLabel}>{routeLabel}</span>
                        </div>
                      </td>

                      <td className="text-muted-foreground">
                        <div className="truncate" title={statusLabel}>{statusLabel}</div>
                      </td>

                      <td className="text-muted-foreground">
                        {resultLabel ? <Copyable truncate value={resultLabel} className="flex" /> : '—'}
                      </td>
                    </tr>
                  )
                })
              )}
            </tbody>
          </table>
        </div>
      </div>
      {quick.custom && (
        <ConnectionQuickConfig
          {...quickConfig}
          condition={quick.custom}
          operation={{ kind: 'rule' }}
          onCancel={() => quick.setCustom(null)}
          onSaved={(message) => {
            quick.setCustom(null)
            quick.setNotice({ message, error: false })
          }}
        />
      )}
    </div>
  )
}

// Preserve backward-compatible FlowsView export
export { LogsView as FlowsView }
