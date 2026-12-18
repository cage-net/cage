import { normalizeNodeLabel } from '@/lib/countries'
import { connectionRouteKind, legacyRouteLabels, type RouteFilter } from '@/lib/connection-route'
import { formatNumber, formatTime } from '@/lib/format'
import { resourceName, useProviders } from '@/lib/providers'
import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useRouteTab } from '@/hooks/use-route-tab'
import { IP } from '@/components/common/IP'
import {
  ArrowDown,
  ArrowUp,
  ArrowUpDown,
  Check,
  History,
  MoreHorizontal,
  Pause,
  Play,
  RefreshCw,
  Trash2,
  X,
} from 'lucide-react'
import type { Connection, ConnectionSnapshot, ProxyNode, RouteKind } from '@/types'
import { formatBytes, formatDuration } from '@/types'
import { backend } from '@/lib/backend'
import type { HistoryPage, HistoryRequest } from '@/lib/history'
import { historyConnection } from '@/lib/history'
import type { LinkCheckSnapshot } from '@/lib/link-check'
import type { QualitySnapshot } from '@/lib/quality'
import { mockHistoryPage } from '@/lib/mock/mock-connections'
import { computeNodeHealthMap, listUnhealthyNodes } from '@/lib/node-health'
import {
  computeConnectionsSummary,
  computeProtocolBadges,
  computeRowStatus,
  computeTrafficBar,
  DEFAULT_CONNECTION_SORT,
  formatConnectionTime,
  isConnectionFailed,
  mergeUnifiedConnections,
  nextConnectionSort,
  type ConnectionSort,
  type ConnectionSortKey,
  type ConnectionStatusFilter,
  type ConnectionWindow,
  type PrimaryRouteKind,
  type UnifiedConnectionRow,
} from '@/lib/connections-view-visual'
import { Button } from '@/components/ui/button'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { TooltipProvider } from '@/components/ui/tooltip'
import { SearchInput } from '@/components/common/SearchInput'
import { Segmented } from '@/components/ui/segmented'
import { PageTabs } from '@/components/layout/PageTabs'
import { PageActions } from '@/components/layout/PageActions'
import { AppIcon } from '@/components/common/AppIcon'
import { PolicyIcon } from '@/components/common/PolicyIcon'
import { ColumnResizer } from '@/components/common/ColumnResizer'
import { useColumnWidths, type ColumnSpec } from '@/hooks/use-column-widths'
import { ConnectionDetails } from './ConnectionDetails'
import { NodeHealthDot, NodeOutageStrip } from './NodeHealthPreview'
import { DnsRecords } from '../dns/DnsRecords'
import { ConnectionQuickConfig, type QuickConfigProps } from './ConnectionQuickConfig'
import { connectionAppKey } from '@/lib/connection-apps'
import { popupMenu } from '@/lib/native-menu'
import { addRuleMenu } from '@/lib/quick-rule-menu'
import { useQuickRule } from '@/hooks/use-quick-rule'
import { hostCidr, processName, type ConnectionCondition } from '@/lib/connection-config'
import { cn } from '@/lib/utils'

interface ConnectionsViewProps {
  onHttpRecords?: (id: string) => void
  onNavigateProxies?: () => void
  snapshot: ConnectionSnapshot
  linkCheck?: LinkCheckSnapshot | null
  quality?: QualitySnapshot | null
  onCloseConnection: (id: string) => Promise<void>
  onCloseAllConnections: () => Promise<void>
  onRefresh: () => void
  busy?: boolean
  quickConfig: QuickConfigProps
  appFilter: string | null
  onSelectApp: (key: string | null) => void
  supportsHistoryRouteKind?: boolean
}

const mockPreview =
  !backend &&
  import.meta.env.DEV &&
  typeof window !== 'undefined' &&
  new URLSearchParams(window.location.search).has('mock')

// Target is the only flexible column; other columns size tightly to content to maximize space for targets.
const COLUMNS: ColumnSpec[] = [
  { key: 'app', width: 148, min: 96 },
  { key: 'target', min: 180 },
  { key: 'protocol', width: 100, min: 76 },
  { key: 'route', width: 144, min: 88 },
  { key: 'traffic', width: 108, min: 88 },
  { key: 'duration', width: 86, min: 68 },
  { key: 'status', width: 108, min: 92 },
]

const COLUMN_META: Array<{
  key: 'app' | 'target' | 'protocol' | 'route' | 'traffic' | 'duration' | 'status'
  sortKey?: ConnectionSortKey
  alignRight?: boolean
}> = [
  { key: 'app', sortKey: 'app' },
  { key: 'target', sortKey: 'target' },
  { key: 'protocol' },
  { key: 'route', sortKey: 'route' },
  { key: 'traffic', sortKey: 'traffic' },
  { key: 'duration', sortKey: 'duration' },
  { key: 'status', alignRight: true },
]

const ROUTE_SEGMENT_BAR_COLORS: Record<PrimaryRouteKind, string> = {
  proxy: 'bg-brand',
  direct: 'bg-foreground/35',
  blocked: 'bg-destructive',
  pass: 'bg-amber-500 dark:bg-amber-400',
}

const ROUTE_SEGMENT_DOT_COLORS: Record<PrimaryRouteKind, string> = {
  proxy: 'bg-brand',
  direct: 'bg-foreground/45',
  blocked: 'bg-destructive',
  pass: 'bg-amber-500 dark:bg-amber-400',
}

type PrimaryStatusTab = 'all' | 'active' | 'failed'

export function ConnectionsView({
  snapshot,
  linkCheck,
  quality,
  onCloseConnection,
  onCloseAllConnections,
  onRefresh,
  busy,
  quickConfig,
  appFilter,
  onSelectApp,
  onHttpRecords,
  onNavigateProxies,
  supportsHistoryRouteKind = false,
}: ConnectionsViewProps) {
  const { t, i18n } = useTranslation(['connections', 'common'])
  const language = i18n.language
  const [view, setView] = useRouteTab<'connections' | 'dns'>('connections')
  const [statusFilter, setStatusFilter] = useState<ConnectionStatusFilter>('all')
  const [windowRange, setWindowRange] = useState<ConnectionWindow>('24h')
  const [searchQuery, setSearchQuery] = useState('')
  const [routeFilter, setRouteFilter] = useState<RouteFilter>('all')
  const [nodeFilter, setNodeFilter] = useState<string | null>(null)
  const [sort, setSort] = useState<ConnectionSort>(DEFAULT_CONNECTION_SORT)
  const [closingId, setClosingId] = useState<string | null>(null)
  const [closingAll, setClosingAll] = useState(false)
  const [selectedRow, setSelectedRow] = useState<UnifiedConnectionRow | null>(null)
  const [paused, setPaused] = useState<{ snapshot: ConnectionSnapshot; time: number } | null>(null)
  const [contextId, setContextId] = useState<string | null>(null)
  const columns = useColumnWidths('cage-columns-connections-v3', COLUMNS)
  const quick = useQuickRule(quickConfig)
  const remote = useProviders(quickConfig.settings.providers)

  // Persisted history pagination state (auto-resets by filter key to avoid synchronous setState in an effect)
  const [historyPage, setHistoryPage] = useState<HistoryPage | null>(null)
  const [historyLoading, setHistoryLoading] = useState(false)
  const [historyError, setHistoryError] = useState<string | null>(null)
  const [pagination, setPagination] = useState<{
    filterKey: string
    before?: number
    previous: Array<number | undefined>
    until: number
  }>(() => ({ filterKey: '', before: undefined, previous: [], until: Date.now() }))
  const [historyRevision, setHistoryRevision] = useState(0)
  const [confirmClearHistory, setConfirmClearHistory] = useState(false)
  const detailRequestSeq = useRef(0)

  const allProxies = useMemo(
    () => [...quickConfig.settings.proxies, ...remote.proxies],
    [quickConfig.settings.proxies, remote.proxies],
  )

  const outboundProxies = useMemo(() => {
    const map = new Map<string, ProxyNode>()
    for (const proxy of allProxies) {
      map.set(proxy.name.toLowerCase(), proxy)
    }
    return map
  }, [allProxies])

  const routePolicy = useCallback(
    (conn: Connection): { policy: string; country?: string; label: string } => {
      void language
      const outbound = connectionRouteKind(conn) === 'proxy' ? conn.outboundName?.trim() : undefined
      const proxy = outbound ? outboundProxies.get(outbound.toLowerCase()) : undefined
      const policy = outbound ? (proxy ? resourceName(proxy) : outbound) : conn.route
      return {
        policy,
        country: proxy?.country,
        label: normalizeNodeLabel(policy, proxy?.country).name,
      }
    },
    [outboundProxies, language],
  )

  const resolvePolicyLabel = useCallback((conn: Connection) => routePolicy(conn).label, [routePolicy])

  const selectedNodeProxyId = useMemo(() => {
    if (!nodeFilter) return undefined
    return outboundProxies.get(nodeFilter.toLowerCase())?.id
  }, [nodeFilter, outboundProxies])

  const historyFilterKey = JSON.stringify([
    appFilter,
    routeFilter,
    statusFilter,
    windowRange,
    searchQuery,
    nodeFilter,
  ])
  const cursorMatched = pagination.filterKey === historyFilterKey
  const before = cursorMatched ? pagination.before : undefined
  const previous = cursorMatched ? pagination.previous : []
  const historyUntil = cursorMatched ? pagination.until : undefined

  const refreshHistory = useCallback(() => {
    setPagination({
      filterKey: historyFilterKey,
      before: undefined,
      previous: [],
      until: Date.now(),
    })
    setHistoryRevision((value) => value + 1)
  }, [historyFilterKey])

  // Fetch persisted history (skip SQLite queries in active-only mode; use local mock pagination in ?mock mode)
  useEffect(() => {
    if (view !== 'connections' || statusFilter === 'active' || (!backend && !mockPreview)) {
      return
    }

    let cancelled = false
    const hours = windowRange === '7d' ? 168 : 24
    const delay = searchQuery.trim() ? 220 : 0
    const timer = setTimeout(() => {
      const until = historyUntil ?? Date.now()
      setHistoryLoading(true)
      const query = {
        before,
        limit: 100,
        since: until - hours * 3_600_000,
        until,
        ...(appFilter ? { application: appFilter } : {}),
        ...(searchQuery.trim() ? { search: searchQuery.trim() } : {}),
        ...(routeFilter !== 'all'
          ? supportsHistoryRouteKind
            ? { routeKind: routeFilter }
            : { route: legacyRouteLabels[routeFilter] }
          : {}),
        ...(statusFilter === 'failed'
          ? { failed: true }
          : statusFilter === 'closed' || statusFilter === 'observed' || statusFilter === 'interrupted'
            ? { status: statusFilter }
            : {}),
        ...(selectedNodeProxyId ? { proxyId: selectedNodeProxyId } : {}),
      }

      if (mockPreview) {
        if (!cancelled) {
          setHistoryPage(mockHistoryPage(query, until))
          setHistoryError(null)
          setHistoryLoading(false)
        }
        return
      }

      void backend!
        .history({ kind: 'list', query })
        .then((value) => {
          if (!cancelled) {
            setHistoryPage(value)
            setHistoryError(null)
          }
        })
        .catch((reason: unknown) => {
          if (!cancelled) {
            setHistoryPage(null)
            setHistoryError(String(reason))
          }
        })
        .finally(() => {
          if (!cancelled) setHistoryLoading(false)
        })
    }, delay)

    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [
    view,
    statusFilter,
    windowRange,
    appFilter,
    routeFilter,
    selectedNodeProxyId,
    searchQuery,
    before,
    historyUntil,
    historyRevision,
    supportsHistoryRouteKind,
  ])

  const mutateHistory = async (request: HistoryRequest) => {
    if (!backend || historyLoading) return
    setHistoryLoading(true)
    try {
      await backend.history(request)
      setConfirmClearHistory(false)
      if (request.kind === 'clear') {
        detailRequestSeq.current++
        setSelectedRow((prev) => (prev?.source === 'history' ? null : prev))
      }
      refreshHistory()
    } catch (reason) {
      setHistoryError(String(reason))
      setHistoryLoading(false)
    }
  }

  const displayedSnapshot = paused?.snapshot ?? snapshot
  const displayedActiveCount = displayedSnapshot.active.length
  const pageIndex = previous.length

  const activeIds = useMemo(
    () => new Set(snapshot.active.filter((conn) => conn.capabilities.canClose).map((conn) => conn.id)),
    [snapshot.active],
  )
  const closableCount = activeIds.size

  const historyItems = useMemo(
    () => (statusFilter === 'active' ? [] : (historyPage?.items ?? [])),
    [statusFilter, historyPage],
  )

  const { beforeRouteFilter, rows } = useMemo(
    () =>
      mergeUnifiedConnections({
        snapshot: displayedSnapshot,
        historyItems,
        pageIndex,
        statusFilter,
        routeFilter,
        appFilter,
        nodeFilter,
        searchQuery,
        sort,
        resolvePolicyLabel,
      }),
    [
      displayedSnapshot,
      historyItems,
      pageIndex,
      statusFilter,
      routeFilter,
      appFilter,
      nodeFilter,
      searchQuery,
      sort,
      resolvePolicyLabel,
    ],
  )

  const summary = useMemo(() => {
    void language
    return computeConnectionsSummary(beforeRouteFilter, rows)
  }, [beforeRouteFilter, rows, language])

  // Top "Failed" badge count: deduplicated failed connections across live view and loaded history
  const totalFailedCount = useMemo(() => {
    const seen = new Set<string>()
    let count = 0
    for (const conn of [...displayedSnapshot.active, ...displayedSnapshot.closed]) {
      seen.add(conn.id)
      if (isConnectionFailed(conn)) count++
    }
    for (const raw of historyPage?.items ?? []) {
      const id = `${raw.instanceId}/${raw.id}`
      if (seen.has(id)) continue
      seen.add(id)
      if (isConnectionFailed(raw)) count++
    }
    return count
  }, [displayedSnapshot.active, displayedSnapshot.closed, historyPage])

  // Node health summary (active link checks + 24h quality + real connection failures in the current list)
  const healthConnections = useMemo(
    () => beforeRouteFilter.map((item) => item.connection),
    [beforeRouteFilter],
  )
  const healthByNode = useMemo(() => {
    void language
    return computeNodeHealthMap({
      proxies: allProxies,
      linkCheck,
      quality,
      connections: healthConnections,
    })
  }, [allProxies, linkCheck, quality, healthConnections, language])
  const downNodes = useMemo(
    () => listUnhealthyNodes(healthByNode, { includeDegraded: false }),
    [healthByNode],
  )

  // Resolve the selected app filter label (shown as a one-click clearable pill in the status strip)
  const activeAppInfo = useMemo(() => {
    if (!appFilter) return null
    const allLive = [...displayedSnapshot.active, ...displayedSnapshot.closed, ...historyItems]
    const matched = allLive.find((conn) => connectionAppKey(conn) === appFilter)
    return {
      key: appFilter,
      name: matched?.appName || appFilter,
      path: matched?.appPath ?? '',
      identifier: matched?.appIdentifier ?? appFilter,
    }
  }, [appFilter, displayedSnapshot.active, displayedSnapshot.closed, historyItems])

  // Resolve the selected item for the details drawer (live rows track the latest snapshot; history rows asynchronously backfill timing)
  const resolvedSelection = useMemo(() => {
    if (!selectedRow) return null
    if (selectedRow.source === 'history') {
      return { connection: selectedRow.connection, retained: false, historical: true }
    }
    const live =
      displayedSnapshot.active.find((conn) => conn.id === selectedRow.connection.id) ??
      displayedSnapshot.closed.find((conn) => conn.id === selectedRow.connection.id)
    if (live) {
      return { connection: live, retained: false, historical: false }
    }
    return { connection: selectedRow.connection, retained: true, historical: false }
  }, [selectedRow, displayedSnapshot.active, displayedSnapshot.closed])

  const selectedNodeHealth = useMemo(() => {
    const conn = resolvedSelection?.connection
    if (!conn || connectionRouteKind(conn) !== 'proxy') return undefined
    const outbound = conn.outboundName?.trim() ?? conn.routeTrace?.outbounds[0]?.name?.trim()
    return outbound ? healthByNode.get(outbound.toLowerCase()) : undefined
  }, [resolvedSelection, healthByNode])

  const selectRow = useCallback((row: UnifiedConnectionRow) => {
    const seq = ++detailRequestSeq.current
    setSelectedRow(row)
    if (row.source === 'history' && row.rawHistoryId && backend) {
      void backend
        .history({
          kind: 'detail',
          instanceId: row.connection.instanceId,
          id: row.rawHistoryId,
        })
        .then((detail) => {
          if (detailRequestSeq.current !== seq) return
          if (detail.detail) {
            setSelectedRow({
              connection: historyConnection(detail.detail),
              source: 'history',
              rawHistoryId: row.rawHistoryId,
            })
          }
        })
        .catch(() => {})
    }
  }, [])

  const handleKill = async (id: string) => {
    if (!activeIds.has(id)) return
    try {
      setClosingId(id)
      await onCloseConnection(id)
      onRefresh()
    } finally {
      setClosingId(null)
    }
  }

  const handleKillAll = async () => {
    if (closableCount === 0) return
    try {
      setClosingAll(true)
      await onCloseAllConnections()
      onRefresh()
    } finally {
      setClosingAll(false)
    }
  }

  const openContextMenu = async (row: UnifiedConnectionRow, at: { x: number; y: number }) => {
    const conn = row.connection
    const target = `${conn.domain ?? conn.targetHost}:${conn.targetPort}`
    const executable = processName(conn)
    const cidr = hostCidr(conn.targetHost)
    const conditions: ConnectionCondition[] = [
      ...(conn.domain ? [{ kind: 'domain' as const, value: conn.domain }] : []),
      ...(executable ? [{ kind: 'process' as const, value: executable }] : []),
      ...(cidr ? [{ kind: 'ip' as const, value: cidr }] : []),
    ]
    const ruleMenu = addRuleMenu({
      ...quickConfig,
      conditions,
      apply: quick.apply,
      custom: quick.setCustom,
    })
    const outbound = connectionRouteKind(conn) === 'proxy' ? conn.outboundName?.trim() : undefined

    setContextId(conn.id)
    try {
      await popupMenu(
        [
          { text: t('contextMenu.viewDetails'), action: () => selectRow(row) },
          'separator',
          { text: t('contextMenu.copyTarget'), action: () => void navigator.clipboard.writeText(target) },
          !!conn.domain && {
            text: t('contextMenu.copyIp'),
            action: () => void navigator.clipboard.writeText(conn.targetHost),
          },
          !!conn.appPath && {
            text: t('contextMenu.copyAppPath'),
            action: () => void navigator.clipboard.writeText(conn.appPath),
          },
          'separator',
          {
            text: t('contextMenu.filterByApp'),
            enabled: appFilter !== connectionAppKey(conn),
            action: () => onSelectApp(connectionAppKey(conn)),
          },
          !!outbound && {
            text: t('contextMenu.filterByNode', { name: outbound }),
            enabled: nodeFilter?.toLowerCase() !== outbound.toLowerCase(),
            action: () => setNodeFilter(outbound),
          },
          { text: t('contextMenu.searchTarget'), action: () => setSearchQuery(conn.domain ?? conn.targetHost) },
          'separator',
          ruleMenu && { ...ruleMenu, enabled: !quickConfig.busy },
          row.source === 'live-active' && conn.capabilities.canClose && 'separator',
          row.source === 'live-active' &&
            conn.capabilities.canClose && {
              text: t('contextMenu.closeConnection'),
              enabled: !busy && activeIds.has(conn.id) && closingId !== conn.id,
              action: () => void handleKill(conn.id),
            },
        ],
        at,
      )
    } finally {
      setContextId(null)
    }
  }

  const routeColor = (route: RouteKind) =>
    route === 'proxy' ? 'text-brand' : route === 'blocked' ? 'text-destructive' : 'text-foreground'

  const primaryStatusValue: PrimaryStatusTab | '' =
    statusFilter === 'all' || statusFilter === 'active' || statusFilter === 'failed'
      ? statusFilter
      : ''

  const hasHistoryWarning = Boolean(
    historyError ||
      historyPage?.storageError ||
      historyPage?.interrupted ||
      (historyPage?.dropped ?? 0) > 0 ||
      (historyPage && !historyPage.enabled),
  )

  const showHistoryFooter =
    view === 'connections' &&
    statusFilter !== 'active' &&
    Boolean(historyPage || historyError || historyLoading)

  const hasFacetFilter =
    Boolean(searchQuery.trim()) ||
    routeFilter !== 'all' ||
    appFilter !== null ||
    nodeFilter !== null ||
    (statusFilter !== 'all' && statusFilter !== 'active')

  return (
    <TooltipProvider delay={150}>
      <div className="flex min-h-0 flex-1 flex-col">
        <PageTabs
          label={t('tabs.ariaLabel')}
          value={view}
          onChange={setView}
          options={[
            { value: 'connections', label: t('tabs.connections') },
            { value: 'dns', label: t('tabs.dns') },
          ]}
        />
        <PageActions>
          <div className="flex max-w-full flex-wrap items-center justify-end gap-2">
            {view === 'connections' && (
              <Segmented<PrimaryStatusTab>
                label={t('toolbar.statusLabel')}
                value={primaryStatusValue as PrimaryStatusTab}
                onChange={(next) => setStatusFilter(next)}
                options={[
                  { value: 'all', label: t('common:labels.all') },
                  { value: 'active', label: t('toolbar.activeWithCount', { count: displayedActiveCount }) },
                  { value: 'failed', label: totalFailedCount > 0 ? t('toolbar.failedWithCount', { count: totalFailedCount }) : t('toolbar.failed') },
                ]}
              />
            )}
            <SearchInput
              title={
                view === 'connections'
                  ? t('toolbar.searchHint')
                  : undefined
              }
              value={searchQuery}
              onValueChange={setSearchQuery}
              placeholder={t(view === 'dns' ? 'toolbar.searchDns' : 'toolbar.searchConnections')}
            />
            {view === 'connections' && (
              <>
                <Button
                  variant={paused ? 'secondary' : 'outline'}
                  size="sm"
                  onClick={() => setPaused(paused ? null : { snapshot, time: Date.now() })}
                >
                  {paused ? <Play data-icon="inline-start" /> : <Pause data-icon="inline-start" />}
                  {t(paused ? 'toolbar.resume' : 'toolbar.pause')}
                </Button>
                {closableCount > 0 && (
                  <Button
                    variant="destructive"
                    size="sm"
                    onClick={handleKillAll}
                    disabled={closingAll || busy}
                  >
                    {t(closingAll ? 'toolbar.closingAll' : 'toolbar.closeAll')}
                  </Button>
                )}
                <DropdownMenu>
                  <DropdownMenuTrigger
                    render={
                      <Button
                        variant="outline"
                        size="icon-sm"
                        aria-label={t('toolbar.moreOptions')}
                        title={t('toolbar.moreOptions')}
                        className="relative"
                      />
                    }
                  >
                    <MoreHorizontal className="size-4" />
                    {hasHistoryWarning && (
                      <span
                        aria-hidden="true"
                        className="absolute top-1 right-1 size-1.5 rounded-full bg-amber-500"
                      />
                    )}
                  </DropdownMenuTrigger>
                  <DropdownMenuContent align="end" className="min-w-48">
                    <div className="px-2 py-1 text-[11px] font-medium text-muted-foreground">
                      {t('toolbar.historyWindow')}
                    </div>
                    <DropdownMenuItem
                      onClick={() => {
                        setWindowRange('24h')
                        if (statusFilter === 'active') setStatusFilter('all')
                      }}
                    >
                      <Check
                        className={cn('size-3.5', windowRange === '24h' ? 'opacity-100' : 'opacity-0')}
                      />
                      {t('toolbar.last24Hours')}
                    </DropdownMenuItem>
                    <DropdownMenuItem
                      onClick={() => {
                        setWindowRange('7d')
                        if (statusFilter === 'active') setStatusFilter('all')
                      }}
                    >
                      <Check
                        className={cn('size-3.5', windowRange === '7d' ? 'opacity-100' : 'opacity-0')}
                      />
                      {t('toolbar.last7Days')}
                    </DropdownMenuItem>
                    <DropdownMenuSeparator />
                    <div className="px-2 py-1 text-[11px] font-medium text-muted-foreground">
                      {t('toolbar.moreStatusFilters')}
                    </div>
                    {(['closed', 'observed', 'interrupted'] as const).map((statusKey) => (
                      <DropdownMenuItem
                        key={statusKey}
                        onClick={() =>
                          setStatusFilter((current) => (current === statusKey ? 'all' : statusKey))
                        }
                      >
                        <Check
                          className={cn(
                            'size-3.5',
                            statusFilter === statusKey ? 'opacity-100' : 'opacity-0',
                          )}
                        />
                        {t(`statusFilters.${statusKey}`)}
                      </DropdownMenuItem>
                    ))}
                    {(backend || mockPreview) && (
                      <>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem onClick={refreshHistory} disabled={historyLoading}>
                          <RefreshCw className="size-3.5" />
                          {t('toolbar.refreshHistory')}
                        </DropdownMenuItem>
                        {backend && historyPage && (
                          <>
                            <DropdownMenuItem
                              disabled={historyLoading}
                              onClick={() =>
                                void mutateHistory({
                                  kind: 'settings',
                                  enabled: !historyPage.enabled,
                                })
                              }
                            >
                              <History className="size-3.5" />
                              {t(historyPage.enabled ? 'toolbar.pauseHistory' : 'toolbar.resumeHistory')}
                            </DropdownMenuItem>
                            <DropdownMenuItem
                              variant="destructive"
                              disabled={historyLoading}
                              onClick={() => setConfirmClearHistory(true)}
                            >
                              <Trash2 className="size-3.5" />
                              {t('toolbar.clearAllHistory')}
                            </DropdownMenuItem>
                          </>
                        )}
                      </>
                    )}
                  </DropdownMenuContent>
                </DropdownMenu>
              </>
            )}
          </div>
        </PageActions>

        {view === 'dns' ? (
          <DnsRecords
            key={JSON.stringify([appFilter, searchQuery])}
            application={appFilter}
            search={searchQuery}
          />
        ) : (
          <div className="flex min-h-0 flex-1 flex-col">
            {/* 1. Node outage strip (zero height when all healthy; hover for 24-slot status bar, click to filter affected connections) */}
            <NodeOutageStrip
              nodes={downNodes}
              selectedNodeKey={nodeFilter ? nodeFilter.toLowerCase() : null}
              onToggleNode={(name) =>
                setNodeFilter((current) =>
                  current?.toLowerCase() === name.toLowerCase() ? null : name,
                )
              }
              onNavigateProxies={onNavigateProxies}
            />

            {/* 2. Lightly bordered status and policy filter bar */}
            <div
              className={cn(
                '-mx-6 flex flex-wrap items-center justify-between gap-x-4 gap-y-2 border-b border-border/70 px-6 py-2 text-xs',
                downNodes.length === 0 && 'border-t border-border/70',
              )}
            >
              {/* Left: live route share micro-bar + clickable policy filters */}
              <div className="flex min-w-0 flex-wrap items-center gap-2.5">
                <div
                  role="img"
                  aria-label={t('summary.routeDistributionAria')}
                  className="flex h-1.5 w-20 shrink-0 overflow-hidden rounded-full bg-muted/80"
                >
                  {summary.routeSegments.map((seg) =>
                    seg.count > 0 ? (
                      <span
                        key={seg.kind}
                        style={{ width: `${seg.percent}%` }}
                        className={cn(
                          'h-full transition-[width,opacity] duration-300 motion-reduce:transition-none',
                          ROUTE_SEGMENT_BAR_COLORS[seg.kind],
                          routeFilter !== 'all' && routeFilter !== seg.kind && 'opacity-25',
                        )}
                      />
                    ) : null,
                  )}
                </div>
                <div role="group" aria-label={t('summary.filterByRouteAria')} className="flex flex-wrap items-center gap-1">
                  {summary.routeSegments.map((seg) => {
                    const active = routeFilter === seg.kind
                    const dimmed = routeFilter !== 'all' && !active
                    if (seg.count === 0 && !active) return null
                    return (
                      <button
                        key={seg.kind}
                        type="button"
                        aria-pressed={active}
                        onClick={() =>
                          setRouteFilter((current) => (current === seg.kind ? 'all' : seg.kind))
                        }
                        className={cn(
                          'inline-flex cursor-pointer items-center gap-1.5 rounded-full px-2 py-0.5 text-[11px] tabular-nums transition-colors',
                          active
                            ? 'bg-foreground/[0.09] font-medium text-foreground ring-1 ring-border'
                            : dimmed
                              ? 'text-muted-foreground/55 hover:bg-foreground/[0.04] hover:text-foreground'
                              : 'text-muted-foreground hover:bg-foreground/[0.05] hover:text-foreground',
                        )}
                      >
                        <span
                          aria-hidden="true"
                          className={cn('size-1.5 rounded-full', ROUTE_SEGMENT_DOT_COLORS[seg.kind])}
                        />
                        <span>{seg.label}</span>
                        <span className={active ? 'text-foreground' : 'text-muted-foreground/80'}>
                          {seg.count}
                        </span>
                      </button>
                    )
                  })}
                  {routeFilter !== 'all' && (
                    <button
                      type="button"
                      onClick={() => setRouteFilter('all')}
                      className="inline-flex cursor-pointer items-center gap-0.5 rounded-full px-1.5 py-0.5 text-[11px] text-muted-foreground hover:text-foreground"
                    >
                      {t('common:actions.reset')}
                    </button>
                  )}
                </div>
              </div>

              {/* Right: active filter pills + paused indicator + total traffic summary */}
              <div className="flex flex-wrap items-center justify-end gap-2 tabular-nums">
                {activeAppInfo && (
                  <button
                    type="button"
                    onClick={() => onSelectApp(null)}
                    title={t('summary.clearAppFilter')}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-border/80 bg-muted/40 px-2 py-0.5 text-[11px] text-foreground transition-colors hover:bg-muted"
                  >
                    <AppIcon
                      path={activeAppInfo.path}
                      identifier={activeAppInfo.identifier}
                      name={activeAppInfo.name}
                      className="size-3.5 shrink-0 rounded-[3px]"
                    />
                    <span className="max-w-28 truncate">{activeAppInfo.name}</span>
                    <X className="size-3 text-muted-foreground" aria-hidden="true" />
                  </button>
                )}

                {nodeFilter && (
                  <button
                    type="button"
                    onClick={() => setNodeFilter(null)}
                    title={t('summary.clearNodeFilter')}
                    className="inline-flex cursor-pointer items-center gap-1 rounded-full border border-brand/30 bg-brand/10 px-2 py-0.5 text-[11px] text-foreground transition-colors hover:bg-brand/15"
                  >
                    <span>{t('summary.nodeChip', { name: nodeFilter })}</span>
                    <X className="size-3 text-muted-foreground" aria-hidden="true" />
                  </button>
                )}

                {statusFilter !== 'all' && statusFilter !== 'active' && statusFilter !== 'failed' && (
                  <button
                    type="button"
                    onClick={() => setStatusFilter('all')}
                    className="inline-flex cursor-pointer items-center gap-1 rounded-full border border-border/80 bg-muted/40 px-2 py-0.5 text-[11px] text-foreground hover:bg-muted"
                  >
                    <span>{t(`statusFilters.${statusFilter}`)}</span>
                    <X className="size-3 text-muted-foreground" aria-hidden="true" />
                  </button>
                )}

                {windowRange === '7d' && statusFilter !== 'active' && (
                  <button
                    type="button"
                    onClick={() => setWindowRange('24h')}
                    title={t('summary.switchBack24h')}
                    className="inline-flex cursor-pointer items-center gap-1 rounded-full border border-border/80 bg-muted/40 px-2 py-0.5 text-[11px] text-muted-foreground hover:text-foreground"
                  >
                    <span>{t('toolbar.last7Days')}</span>
                    <X className="size-3" aria-hidden="true" />
                  </button>
                )}

                {sort.key !== DEFAULT_CONNECTION_SORT.key || sort.direction !== DEFAULT_CONNECTION_SORT.direction ? (
                  <button
                    type="button"
                    onClick={() => setSort(DEFAULT_CONNECTION_SORT)}
                    title={t('summary.resetSort')}
                    className="inline-flex cursor-pointer items-center gap-1 rounded-full border border-border/70 px-2 py-0.5 text-[11px] text-muted-foreground hover:text-foreground"
                  >
                    <span>
                      {t('summary.sortedBy', {
                        column: t(`table.columns.${COLUMN_META.find((c) => c.sortKey === sort.key)?.key ?? 'time'}`),
                        direction: t(sort.direction === 'desc' ? 'summary.sortDesc' : 'summary.sortAsc'),
                      })}
                    </span>
                    <X className="size-3" aria-hidden="true" />
                  </button>
                ) : null}

                {paused && (
                  <button
                    type="button"
                    role="status"
                    onClick={() => setPaused(null)}
                    className="inline-flex cursor-pointer items-center gap-1.5 rounded-full border border-amber-500/35 bg-amber-500/10 px-2 py-0.5 text-[11px] font-medium text-amber-700 transition-colors hover:bg-amber-500/15 dark:text-amber-400"
                  >
                    <span className="size-1.5 rounded-full bg-amber-500" aria-hidden="true" />
                    <span>
                      {t('summary.pausedAt', { time: formatTime(paused.time, { hour12: false }) })}
                    </span>
                    <span className="underline underline-offset-2">{t('toolbar.resume')}</span>
                  </button>
                )}

                {quick.notice && (
                  <span
                    role={quick.notice.error ? 'alert' : 'status'}
                    className={cn(
                      'text-[11px]',
                      quick.notice.error ? 'text-destructive' : 'text-muted-foreground',
                    )}
                  >
                    {quick.notice.message}
                  </span>
                )}

                <span className="inline-flex items-center gap-2.5 text-[11px] text-muted-foreground">
                  <span>{t('summary.count', { count: summary.visibleCount, formatted: formatNumber(summary.visibleCount) })}</span>
                  <span className="inline-flex items-center gap-1">
                    <span className="size-1.5 rounded-full bg-sky-500" aria-hidden="true" />
                    <span className="text-foreground/85">{formatBytes(summary.totalUploadBytes)}</span>
                  </span>
                  <span className="inline-flex items-center gap-1">
                    <span className="size-1.5 rounded-full bg-emerald-500" aria-hidden="true" />
                    <span className="text-foreground/85">{formatBytes(summary.totalDownloadBytes)}</span>
                  </span>
                </span>
              </div>
            </div>

            {/* Inline clear-history confirmation bar (shown only when triggered) */}
            {confirmClearHistory && (
              <div
                role="alertdialog"
                aria-label={t('clearHistory.ariaLabel')}
                className="-mx-6 flex flex-wrap items-center justify-between gap-2 border-b border-destructive/25 bg-destructive/[0.05] px-6 py-2 text-xs"
              >
                <span className="text-foreground">
                  {t('clearHistory.message')}
                </span>
                <div className="flex items-center gap-1.5">
                  <Button
                    size="xs"
                    variant="destructive"
                    disabled={historyLoading}
                    onClick={() => void mutateHistory({ kind: 'clear' })}
                  >
                    {t('clearHistory.confirm')}
                  </Button>
                  <Button
                    size="xs"
                    variant="ghost"
                    onClick={() => setConfirmClearHistory(false)}
                  >
                    {t('common:actions.cancel')}
                  </Button>
                </div>
              </div>
            )}

            {/* 3. Full-width resizable connections table */}
            <div className="-mx-6 flex min-h-0 flex-1 flex-col overflow-hidden">
              <div className="flex-1 overflow-auto">
                <table
                  style={{ minWidth: columns.minWidth }}
                  className="w-full table-fixed border-collapse text-left text-[13px] [&_td]:overflow-hidden [&_td]:text-ellipsis [&_td:first-child]:pl-6 [&_td:last-child]:pr-6 [&_th:first-child]:pl-6 [&_th:last-child]:pr-6"
                >
                  <colgroup>
                    {COLUMNS.map((column) => (
                      <col key={column.key} style={{ width: columns.widths[column.key] }} />
                    ))}
                  </colgroup>
                  <thead className="sticky top-0 z-10 bg-background text-[11px] text-muted-foreground shadow-[inset_0_-1px_0_var(--border)]">
                    <tr>
                      {COLUMN_META.map((col, index) => {
                        const isSorted = col.sortKey !== undefined && sort.key === col.sortKey
                        return (
                          <th
                            key={col.key}
                            aria-sort={
                              isSorted
                                ? sort.direction === 'asc'
                                  ? 'ascending'
                                  : 'descending'
                                : undefined
                            }
                            className={cn(
                              'relative px-3 py-1.5 font-medium select-none',
                              col.alignRight && 'text-right',
                            )}
                          >
                            {col.sortKey ? (
                              <button
                                type="button"
                                onClick={() => setSort((current) => nextConnectionSort(current, col.sortKey!))}
                                className={cn(
                                  'group/sort inline-flex cursor-pointer items-center gap-1 transition-colors hover:text-foreground',
                                  isSorted && 'text-foreground',
                                )}
                              >
                                <span>{t(`table.columns.${col.key}`)}</span>
                                {isSorted ? (
                                  sort.direction === 'desc' ? (
                                    <ArrowDown className="size-3 text-brand" aria-hidden="true" />
                                  ) : (
                                    <ArrowUp className="size-3 text-brand" aria-hidden="true" />
                                  )
                                ) : (
                                  <ArrowUpDown
                                    className="size-3 opacity-0 transition-opacity group-hover/sort:opacity-60"
                                    aria-hidden="true"
                                  />
                                )}
                              </button>
                            ) : (
                              t(`table.columns.${col.key}`)
                            )}
                            {index < COLUMN_META.length - 1 && (
                              <ColumnResizer {...columns.resizer(index)} />
                            )}
                          </th>
                        )
                      })}
                    </tr>
                  </thead>
                  <tbody>
                    {rows.length === 0 ? (
                      <tr>
                        <td colSpan={7} className="py-16 text-center text-muted-foreground">
                          {t(
                            historyLoading && pageIndex > 0
                              ? 'table.empty.loadingHistory'
                              : hasFacetFilter
                                ? 'table.empty.noMatch'
                                : statusFilter === 'active'
                                  ? 'table.empty.noActive'
                                  : 'table.empty.noRecords',
                          )}
                        </td>
                      </tr>
                    ) : (
                      rows.map((row) => {
                        const conn = row.connection
                        const isLiveActive = row.source === 'live-active' && conn.status === 'active'
                        const isKilling = closingId === conn.id
                        const routeKind = connectionRouteKind(conn)
                        const { policy, country, label: policyLabel } = routePolicy(conn)
                        const outboundKey =
                          routeKind === 'proxy'
                            ? (conn.outboundName?.trim() ?? conn.routeTrace?.outbounds[0]?.name?.trim())?.toLowerCase()
                            : undefined
                        const nodeHealth = outboundKey ? healthByNode.get(outboundKey) : undefined
                        const hopCount = conn.routeTrace?.outbounds.length ?? 0
                        const protocol = computeProtocolBadges(conn)
                        const rowStatus = computeRowStatus(conn, row.source)
                        const trafficBar = conn.capabilities.traffic
                          ? computeTrafficBar(
                              conn.uploadBytes,
                              conn.downloadBytes,
                              summary.maxTrafficBytes,
                            )
                          : null

                        return (
                          <tr
                            key={conn.id}
                            tabIndex={0}
                            aria-selected={
                              conn.id === resolvedSelection?.connection.id || conn.id === contextId
                            }
                            aria-label={t('table.rowAria', { target: `${conn.domain || conn.targetHost}:${conn.targetPort}` })}
                            onClick={(event) => {
                              if (
                                (event.target as HTMLElement).closest('button, a') ||
                                window.getSelection()?.toString()
                              ) {
                                return
                              }
                              selectRow(row)
                            }}
                            onContextMenu={(event) => {
                              if (window.getSelection()?.toString()) return
                              event.preventDefault()
                              void openContextMenu(row, { x: event.clientX, y: event.clientY })
                            }}
                            onKeyDown={(event) => {
                              if (
                                event.target === event.currentTarget &&
                                (event.key === 'Enter' || event.key === ' ')
                              ) {
                                event.preventDefault()
                                selectRow(row)
                              }
                            }}
                            className={cn(
                              'group/row border-b border-border/40 hover:bg-foreground/[0.05] aria-selected:bg-brand/15 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand [&>td]:px-3 [&>td]:py-1.5 [&>td]:align-middle [&>td]:leading-5',
                              rowStatus.tone === 'failed'
                                ? 'bg-destructive/[0.03] hover:bg-destructive/[0.06]'
                                : 'even:bg-foreground/[0.02]',
                            )}
                          >
                            {/* App */}
                            <td>
                              <div className="flex min-w-0 items-center gap-2">
                                <AppIcon
                                  path={conn.appPath}
                                  identifier={conn.appIdentifier}
                                  name={conn.appName}
                                  className="size-5 shrink-0 rounded-[4px]"
                                />
                                <span
                                  className="truncate text-foreground"
                                  title={conn.appIdentifier || conn.appName}
                                >
                                  {conn.appName || t('common:labels.unknownApp')}
                                </span>
                              </div>
                            </td>

                            {/* Target */}
                            <td className="font-mono text-[12px]">
                              <div
                                className="flex min-w-0 items-center gap-1.5"
                                title={`${conn.domain ?? conn.targetHost}:${conn.targetPort}`}
                              >
                                <span className="min-w-0 truncate">
                                  <IP value={conn.domain ?? conn.targetHost} />
                                  <span className="text-muted-foreground">:{conn.targetPort}</span>
                                </span>
                                {conn.domainSource === 'fakeIp' && (
                                  <span className="shrink-0 rounded bg-muted px-1 py-0.25 font-sans text-[10px] leading-none text-muted-foreground">
                                    {t('details.domainSources.fakeIp')}
                                  </span>
                                )}
                              </div>
                              {(conn.queryDomain || (conn.domain && conn.domain !== conn.targetHost)) && (
                                <div className="truncate text-[11px] leading-4 text-muted-foreground">
                                  <IP value={conn.queryDomain ?? conn.targetHost} />
                                </div>
                              )}
                            </td>

                            {/* Protocol */}
                            <td className="whitespace-nowrap">
                              <div className="flex items-center gap-1">
                                {protocol.chips.map((chip) => (
                                  <span
                                    key={chip}
                                    className="rounded bg-muted/75 px-1.25 py-0.25 font-mono text-[10px] leading-4 text-foreground/80"
                                  >
                                    {chip}
                                  </span>
                                ))}
                              </div>
                              {protocol.signals.length > 0 && (
                                <div className="mt-0.5 flex items-center gap-1">
                                  {protocol.signals.map((sig) => (
                                    <span
                                      key={sig}
                                      className="font-mono text-[10px] leading-3.5 text-emerald-700/90 dark:text-emerald-400/90"
                                    >
                                      {sig}
                                    </span>
                                  ))}
                                </div>
                              )}
                            </td>

                            {/* Policy (with red/amber node health dot + hover 24-slot status bar + multi-hop badge) */}
                            <td>
                              <div
                                className={cn(
                                  'flex min-w-0 items-center gap-1.5',
                                  routeColor(routeKind),
                                )}
                              >
                                <PolicyIcon policy={policy} country={country} kind={routeKind} />
                                <span className="min-w-0 truncate" title={policyLabel}>
                                  {policyLabel}
                                </span>
                                <NodeHealthDot health={nodeHealth} side="top" />
                                {hopCount > 1 && (
                                  <span
                                    title={t('table.upstreamChainTitle', { count: hopCount })}
                                    className="shrink-0 rounded bg-muted/80 px-1 py-0.25 text-[10px] leading-none text-muted-foreground"
                                  >
                                    {t('table.hopsCount', { count: hopCount })}
                                  </span>
                                )}
                              </div>
                              {conn.matchedRule && (
                                <div
                                  className="truncate text-[11px] leading-4 text-muted-foreground"
                                  title={conn.matchedRule}
                                >
                                  {conn.matchedRule}
                                </div>
                              )}
                            </td>

                            {/* Traffic (sky-500 upload / emerald-500 download + relative traffic proportion micro-bar) */}
                            <td className="whitespace-nowrap text-[11px] !leading-4 tabular-nums">
                              {conn.capabilities.traffic ? (
                                <div className="space-y-0.5">
                                  <div className="flex items-center justify-between gap-2 text-muted-foreground">
                                    <span className="inline-flex items-center gap-1">
                                      <span className="text-sky-500" aria-hidden="true">↑</span>
                                      <span className={conn.uploadBytes > 0 ? 'text-foreground/85' : undefined}>
                                        {formatBytes(conn.uploadBytes)}
                                      </span>
                                    </span>
                                  </div>
                                  <div className="flex items-center justify-between gap-2 text-muted-foreground">
                                    <span className="inline-flex items-center gap-1">
                                      <span className="text-emerald-500" aria-hidden="true">↓</span>
                                      <span className={conn.downloadBytes > 0 ? 'text-foreground/90' : undefined}>
                                        {formatBytes(conn.downloadBytes)}
                                      </span>
                                    </span>
                                  </div>
                                  {trafficBar && trafficBar.fillPct > 0 && (
                                    <div
                                      aria-hidden="true"
                                      className="flex h-[2px] w-full overflow-hidden rounded-full bg-muted/70"
                                    >
                                      {trafficBar.uploadPct > 0 && (
                                        <span
                                          style={{ width: `${trafficBar.uploadPct}%` }}
                                          className="h-full bg-sky-500/85 transition-[width] duration-300 motion-reduce:transition-none"
                                        />
                                      )}
                                      {trafficBar.downloadPct > 0 && (
                                        <span
                                          style={{ width: `${trafficBar.downloadPct}%` }}
                                          className="h-full bg-emerald-500/85 transition-[width] duration-300 motion-reduce:transition-none"
                                        />
                                      )}
                                    </div>
                                  )}
                                </div>
                              ) : (
                                <span className="text-muted-foreground">—</span>
                              )}
                            </td>

                            {/* Duration and start time */}
                            <td className="whitespace-nowrap tabular-nums">
                              <div className="text-[12px] text-foreground/90">
                                {conn.capabilities.lifecycle ? formatDuration(conn.duration) : '—'}
                              </div>
                              <div className="text-[11px] leading-4 text-muted-foreground">
                                {formatConnectionTime(conn.startTime)}
                              </div>
                            </td>

                            {/* Status / hover to close */}
                            <td className="whitespace-nowrap text-right">
                              {isLiveActive && conn.capabilities.canClose ? (
                                <>
                                  <span
                                    className={cn(
                                      'inline-flex items-center justify-end gap-1.5 text-[12px] text-emerald-700 group-hover/row:hidden group-focus-within/row:hidden dark:text-emerald-400',
                                      isKilling && 'hidden',
                                    )}
                                  >
                                    <span
                                      aria-hidden="true"
                                      className="size-1.5 rounded-full bg-emerald-500"
                                    />
                                    <span>{rowStatus.label}</span>
                                  </span>
                                  <Button
                                    variant="ghost"
                                    size="xs"
                                    onClick={() => handleKill(conn.id)}
                                    disabled={isKilling || busy || !activeIds.has(conn.id)}
                                    className={cn(
                                      '-mr-2 text-destructive hover:bg-destructive/10 hover:text-destructive group-hover/row:inline-flex group-focus-within/row:inline-flex',
                                      !isKilling && 'hidden',
                                    )}
                                  >
                                    {t(isKilling ? 'table.closing' : 'table.close')}
                                  </Button>
                                </>
                              ) : (
                                <span
                                  title={rowStatus.detail}
                                  className={cn(
                                    'inline-flex items-center justify-end gap-1.5 text-[12px]',
                                    rowStatus.tone === 'failed'
                                      ? 'font-medium text-destructive'
                                      : rowStatus.tone === 'blocked'
                                        ? 'text-destructive/80'
                                        : rowStatus.tone === 'interrupted'
                                          ? 'text-amber-700 dark:text-amber-400'
                                          : rowStatus.tone === 'active'
                                            ? 'text-emerald-700 dark:text-emerald-400'
                                            : 'text-muted-foreground',
                                  )}
                                >
                                  {(rowStatus.tone === 'active' ||
                                    rowStatus.tone === 'failed' ||
                                    rowStatus.tone === 'blocked' ||
                                    rowStatus.tone === 'interrupted') && (
                                    <span
                                      aria-hidden="true"
                                      className={cn(
                                        'size-1.5 rounded-full',
                                        rowStatus.tone === 'active'
                                          ? 'bg-emerald-500'
                                          : rowStatus.tone === 'failed'
                                            ? 'bg-destructive'
                                            : rowStatus.tone === 'blocked'
                                              ? 'bg-destructive/75'
                                              : 'bg-amber-500',
                                      )}
                                    />
                                  )}
                                  <span>{rowStatus.label}</span>
                                </span>
                              )}
                            </td>
                          </tr>
                        )
                      })
                    )}
                  </tbody>
                </table>
              </div>

              {/* 4. Lightly bordered history pagination and storage footer */}
              {showHistoryFooter && (
                <div className="flex flex-wrap items-center justify-between gap-x-4 gap-y-1.5 border-t border-border/70 px-6 py-2 text-[11px] text-muted-foreground">
                  <div className="flex items-center gap-2">
                    {(pageIndex > 0 || historyPage?.next) && (
                      <>
                        <Button
                          size="xs"
                          variant="outline"
                          disabled={historyLoading || pageIndex === 0}
                          onClick={() => {
                            setPagination({
                              filterKey: historyFilterKey,
                              before: previous.at(-1),
                              previous: previous.slice(0, -1),
                              until: historyUntil ?? Date.now(),
                            })
                          }}
                        >
                          {t('history.previous')}
                        </Button>
                        <span className="tabular-nums">{t('history.page', { page: pageIndex + 1 })}</span>
                        <Button
                          size="xs"
                          variant="outline"
                          disabled={historyLoading || !historyPage?.next}
                          onClick={() => {
                            setPagination({
                              filterKey: historyFilterKey,
                              before: historyPage?.next ?? undefined,
                              previous: [...previous, before],
                              until: historyUntil ?? Date.now(),
                            })
                          }}
                        >
                          {t('history.older')}
                        </Button>
                        {pageIndex > 0 && (
                          <Button size="xs" variant="ghost" onClick={refreshHistory}>
                            {t('history.backToLatest')}
                          </Button>
                        )}
                      </>
                    )}
                    {pageIndex === 0 && !historyPage?.next && (
                      <span>
                        {t('history.mergedNotice', { range: t(windowRange === '7d' ? 'history.range7d' : 'history.range24h') })}
                      </span>
                    )}
                  </div>
                  <div role="status" className="flex flex-wrap items-center gap-1.5">
                    {historyError ? (
                      <span className="text-destructive">{historyError}</span>
                    ) : historyPage ? (
                      <>
                        <span>{t(historyPage.enabled ? 'history.recording' : 'history.paused')}</span>
                        <span>{t('history.retention')}</span>
                        {historyPage.dropped > 0 && (
                          <span className="text-amber-700 dark:text-amber-400">
                            {t('history.dropped', { count: historyPage.dropped })}
                          </span>
                        )}
                        {historyPage.interrupted && (
                          <span className="text-amber-700 dark:text-amber-400">
                            {t('history.interrupted')}
                          </span>
                        )}
                        {historyPage.storageError && (
                          <span className="text-destructive">{t('history.storageError')}</span>
                        )}
                      </>
                    ) : historyLoading ? (
                      <span>{t('history.loading')}</span>
                    ) : null}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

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

        <ConnectionDetails
          onHttpRecords={onHttpRecords}
          onNavigateProxies={onNavigateProxies}
          quickConfig={quickConfig}
          connection={view === 'dns' ? null : (resolvedSelection?.connection ?? null)}
          nodeHealth={selectedNodeHealth}
          paused={paused !== null}
          retained={resolvedSelection?.retained ?? false}
          historical={resolvedSelection?.historical ?? false}
          onClose={() => {
            detailRequestSeq.current++
            setSelectedRow(null)
          }}
        />
      </div>
    </TooltipProvider>
  )
}
