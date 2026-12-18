import { connectionAppKey } from './connection-apps'
import { classificationFilters } from './connection-config'
import { connectionRouteKind, localizeConnectionStatus, type RouteFilter } from './connection-route'
import { historyConnection } from './history'
import { activeLocale, i18n } from './i18n'
import type { Connection, ConnectionSnapshot } from '@/types'

export type ConnectionStatusFilter = 'all' | 'active' | 'failed' | 'closed' | 'observed' | 'interrupted'
export type ConnectionWindow = '24h' | '7d'
export type ConnectionSortKey = 'time' | 'traffic' | 'duration' | 'app' | 'target' | 'route'
export type SortDirection = 'asc' | 'desc'

export interface ConnectionSort {
  key: ConnectionSortKey
  direction: SortDirection
}

export const DEFAULT_CONNECTION_SORT: ConnectionSort = {
  key: 'time',
  direction: 'desc',
}

export interface UnifiedConnectionRow {
  /** Normalized connection object (history IDs are formatted as `${instanceId}/${id}` with canClose=false) */
  connection: Connection
  /** Data source */
  source: 'live-active' | 'live-closed' | 'history'
  /** Original ID kept only on history rows to fetch the full timeline when opening details */
  rawHistoryId?: string
}

export type PrimaryRouteKind = Exclude<RouteFilter, 'all'>

export interface RouteBreakdownSegment {
  kind: PrimaryRouteKind
  label: string
  count: number
  percent: number
}

export interface ConnectionsSummary {
  /** Total connections before route filtering (baseline for breakdown bar) */
  unfilteredByRouteTotal: number
  /** Per-route counts and percentages (keeps counts of other routes visible after selecting one for quick switching) */
  routeSegments: RouteBreakdownSegment[]
  /** Final number of displayed rows */
  visibleCount: number
  /** Number of active connections in the displayed rows */
  activeCount: number
  /** Number of failed connections in the displayed rows */
  failedCount: number
  /** Total uploaded bytes across displayed rows */
  totalUploadBytes: number
  /** Total downloaded bytes across displayed rows */
  totalDownloadBytes: number
  /** Maximum total traffic of a single connection in the list (used to normalize inline relative traffic bars) */
  maxTrafficBytes: number
}

export interface TrafficBarModel {
  /** Total bar length as a percentage of track width (0-100, power-scaled so both large and small flows remain legible) */
  fillPct: number
  /** Upload share as a percentage of total track width */
  uploadPct: number
  /** Download share as a percentage of total track width */
  downloadPct: number
}

export interface ProtocolBadgeModel {
  /** Primary protocol chips, e.g. ['UDP', 'QUIC'] or ['DNS'] */
  chips: string[]
  /** Lightweight transport signals, e.g. ['0-RTT', 'Reused'] */
  signals: string[]
}

export interface RowStatusModel {
  tone: 'active' | 'failed' | 'blocked' | 'interrupted' | 'closed'
  label: string
  detail?: string
}

// Legacy failure status label from older backends, retained for backward compatibility.
const LEGACY_CONNECT_FAILED = '\u8fde\u63a5\u5931\u8d25'

export function isConnectionFailed(conn: Connection): boolean {
  return (
    Boolean(conn.error) ||
    conn.statusCode === 'connectFailed' ||
    conn.statusText === LEGACY_CONNECT_FAILED ||
    conn.statusText === 'Connect failed'
  )
}

export function matchesStatusFilter(
  conn: Connection,
  source: UnifiedConnectionRow['source'],
  statusFilter: ConnectionStatusFilter,
): boolean {
  switch (statusFilter) {
    case 'all':
      return true
    case 'active':
      return source === 'live-active' && conn.status === 'active'
    case 'failed':
      return isConnectionFailed(conn)
    case 'closed':
      return conn.status !== 'active' && conn.status !== 'interrupted' && !isConnectionFailed(conn)
    case 'observed':
      return connectionRouteKind(conn) === 'pass' || conn.status === 'observed'
    case 'interrupted':
      return conn.status === 'interrupted'
  }
}

export function matchesSearchQuery(
  conn: Connection,
  searchQuery: string,
  policyLabel: string,
): boolean {
  const query = searchQuery.trim().toLowerCase()
  const classifications = classificationFilters(searchQuery)
  if (classifications) {
    return classifications.every(([key, value]) => conn.tags?.[key] === value)
  }
  if (!query) return true
  return (
    conn.targetHost.toLowerCase().includes(query) ||
    (conn.domain?.toLowerCase().includes(query) ?? false) ||
    (conn.queryDomain?.toLowerCase().includes(query) ?? false) ||
    String(conn.targetPort).includes(query) ||
    conn.appName.toLowerCase().includes(query) ||
    conn.appIdentifier.toLowerCase().includes(query) ||
    conn.route.toLowerCase().includes(query) ||
    (conn.outboundName?.toLowerCase().includes(query) ?? false) ||
    policyLabel.toLowerCase().includes(query) ||
    (conn.matchedRule?.toLowerCase().includes(query) ?? false) ||
    (conn.inbound?.name.toLowerCase().includes(query) ?? false) ||
    conn.runtimeName.toLowerCase().includes(query) ||
    i18n.t(`connections:backend.${conn.backend}`).toLowerCase().includes(query) ||
    conn.statusText.toLowerCase().includes(query) ||
    conn.transport.toLowerCase().includes(query) ||
    (conn.protocol?.toLowerCase().includes(query) ?? false) ||
    (conn.error?.toLowerCase().includes(query) ?? false) ||
    Object.entries(conn.tags ?? {}).some(([key, value]) => `${key}=${value}`.toLowerCase().includes(query))
  )
}

/**
 * Merges live connection snapshots with persisted history records:
 * - "Active only" view strictly uses snapshot.active;
 * - History pagination (pageIndex > 0) strictly displays that history page so live churn at the top does not disrupt paging;
 * - First-page unified feed (pageIndex === 0): live connections take precedence over history rows with the same ID before sorting.
 */
export function mergeUnifiedConnections({
  snapshot,
  historyItems,
  pageIndex,
  statusFilter,
  routeFilter,
  appFilter,
  nodeFilter,
  searchQuery,
  sort,
  resolvePolicyLabel,
}: {
  snapshot: ConnectionSnapshot
  historyItems: Connection[]
  pageIndex: number
  statusFilter: ConnectionStatusFilter
  routeFilter: RouteFilter
  appFilter: string | null
  nodeFilter: string | null
  searchQuery: string
  sort: ConnectionSort
  resolvePolicyLabel: (conn: Connection) => string
}): { beforeRouteFilter: UnifiedConnectionRow[]; rows: UnifiedConnectionRow[] } {
  const merged: UnifiedConnectionRow[] = []

  if (statusFilter === 'active') {
    for (const conn of snapshot.active) {
      merged.push({ connection: conn, source: 'live-active' })
    }
  } else if (pageIndex > 0) {
    for (const raw of historyItems) {
      merged.push({
        connection: historyConnection(raw),
        source: 'history',
        rawHistoryId: raw.id,
      })
    }
  } else {
    const seenIds = new Set<string>()
    for (const conn of snapshot.active) {
      seenIds.add(conn.id)
      merged.push({ connection: conn, source: 'live-active' })
    }
    for (const conn of snapshot.closed) {
      if (seenIds.has(conn.id)) continue
      seenIds.add(conn.id)
      merged.push({ connection: conn, source: 'live-closed' })
    }
    for (const raw of historyItems) {
      const normalized = historyConnection(raw)
      if (seenIds.has(normalized.id)) continue
      seenIds.add(normalized.id)
      merged.push({
        connection: normalized,
        source: 'history',
        rawHistoryId: raw.id,
      })
    }
  }

  const normalizedNodeFilter = nodeFilter?.trim().toLowerCase() || null

  const beforeRouteFilter = merged.filter(({ connection: conn, source }) => {
    if (!matchesStatusFilter(conn, source, statusFilter)) return false
    if (appFilter !== null && connectionAppKey(conn) !== appFilter) return false
    if (normalizedNodeFilter !== null) {
      if (connectionRouteKind(conn) !== 'proxy') return false
      const outbound = conn.outboundName?.trim().toLowerCase() ?? ''
      if (outbound !== normalizedNodeFilter) return false
    }
    if (!matchesSearchQuery(conn, searchQuery, resolvePolicyLabel(conn))) return false
    return true
  })

  const filtered = routeFilter === 'all'
    ? beforeRouteFilter
    : beforeRouteFilter.filter(({ connection: conn }) => connectionRouteKind(conn) === routeFilter)

  const sorted = sortUnifiedRows(filtered, sort, resolvePolicyLabel)
  return { beforeRouteFilter, rows: sorted }
}

function compareRows(
  a: UnifiedConnectionRow,
  b: UnifiedConnectionRow,
  sort: ConnectionSort,
  resolvePolicyLabel: (conn: Connection) => string,
): number {
  const ca = a.connection
  const cb = b.connection
  const factor = sort.direction === 'asc' ? 1 : -1

  let diff = 0
  switch (sort.key) {
    case 'time':
      diff = ca.startTime - cb.startTime
      break
    case 'traffic': {
      const ta = ca.capabilities.traffic ? ca.uploadBytes + ca.downloadBytes : -1
      const tb = cb.capabilities.traffic ? cb.uploadBytes + cb.downloadBytes : -1
      diff = ta - tb
      break
    }
    case 'duration': {
      const da = ca.capabilities.lifecycle ? ca.duration : -1
      const db = cb.capabilities.lifecycle ? cb.duration : -1
      diff = da - db
      break
    }
    case 'app':
      diff = (ca.appName || '').localeCompare(cb.appName || '', activeLocale())
      break
    case 'target':
      diff = (ca.domain ?? ca.targetHost).localeCompare(cb.domain ?? cb.targetHost, 'en')
      break
    case 'route':
      diff = resolvePolicyLabel(ca).localeCompare(resolvePolicyLabel(cb), activeLocale())
      break
  }

  if (diff !== 0) return diff * factor
  // Tie-break by startTime (newest first), then by ID for stable ordering without live-refresh jitter
  if (cb.startTime !== ca.startTime) return cb.startTime - ca.startTime
  return ca.id.localeCompare(cb.id)
}

export function sortUnifiedRows(
  rows: UnifiedConnectionRow[],
  sort: ConnectionSort,
  resolvePolicyLabel: (conn: Connection) => string,
): UnifiedConnectionRow[] {
  return [...rows].sort((a, b) => compareRows(a, b, sort, resolvePolicyLabel))
}

/** Cycles column header sorting: clicking a new column defaults to desc (asc for text columns), clicking again flips direction, and a third click resets to reverse chronological order. */
export function nextConnectionSort(current: ConnectionSort, key: ConnectionSortKey): ConnectionSort {
  const defaultDir: SortDirection = key === 'app' || key === 'target' || key === 'route' ? 'asc' : 'desc'
  if (current.key !== key) {
    return { key, direction: defaultDir }
  }
  if (current.direction === defaultDir) {
    return { key, direction: defaultDir === 'desc' ? 'asc' : 'desc' }
  }
  return DEFAULT_CONNECTION_SORT
}

const ROUTE_ORDER: Array<{ kind: PrimaryRouteKind; labelKey: 'common:route.proxy' | 'common:route.direct' | 'common:route.reject' | 'common:route.pass' }> = [
  { kind: 'proxy', labelKey: 'common:route.proxy' },
  { kind: 'direct', labelKey: 'common:route.direct' },
  { kind: 'blocked', labelKey: 'common:route.reject' },
  { kind: 'pass', labelKey: 'common:route.pass' },
]

export function computeConnectionsSummary(
  beforeRouteFilter: UnifiedConnectionRow[],
  visibleRows: UnifiedConnectionRow[],
): ConnectionsSummary {
  const counts: Record<PrimaryRouteKind, number> = {
    proxy: 0,
    direct: 0,
    blocked: 0,
    pass: 0,
  }
  for (const { connection } of beforeRouteFilter) {
    const kind = connectionRouteKind(connection)
    if (kind === 'proxy' || kind === 'direct' || kind === 'blocked' || kind === 'pass') {
      counts[kind]++
    }
  }

  const totalUnfiltered = beforeRouteFilter.length
  const routeSegments: RouteBreakdownSegment[] = ROUTE_ORDER.map(({ kind, labelKey }) => ({
    kind,
    label: i18n.t(labelKey),
    count: counts[kind],
    percent: totalUnfiltered > 0 ? (counts[kind] / totalUnfiltered) * 100 : 0,
  }))

  let activeCount = 0
  let failedCount = 0
  let totalUploadBytes = 0
  let totalDownloadBytes = 0
  let maxTrafficBytes = 0

  for (const { connection, source } of visibleRows) {
    if (source === 'live-active' && connection.status === 'active') activeCount++
    if (isConnectionFailed(connection)) failedCount++
    if (connection.capabilities.traffic) {
      totalUploadBytes += connection.uploadBytes
      totalDownloadBytes += connection.downloadBytes
      const rowTotal = connection.uploadBytes + connection.downloadBytes
      if (rowTotal > maxTrafficBytes) maxTrafficBytes = rowTotal
    }
  }

  return {
    unfilteredByRouteTotal: totalUnfiltered,
    routeSegments,
    visibleCount: visibleRows.length,
    activeCount,
    failedCount,
    totalUploadBytes,
    totalDownloadBytes,
    maxTrafficBytes,
  }
}

/** Power-scaled inline relative traffic bar (p=0.35 keeps both MB-scale heavy flows and KB-scale normal connections distinguishable). */
export function computeTrafficBar(
  uploadBytes: number,
  downloadBytes: number,
  maxTrafficBytes: number,
): TrafficBarModel {
  const total = Math.max(0, uploadBytes) + Math.max(0, downloadBytes)
  if (total <= 0 || maxTrafficBytes <= 0) {
    return { fillPct: 0, uploadPct: 0, downloadPct: 0 }
  }
  const ratio = Math.min(1, total / maxTrafficBytes)
  const fillPct = Math.max(3, Math.round(Math.pow(ratio, 0.35) * 1000) / 10)
  const uploadShare = Math.max(0, uploadBytes) / total
  const uploadPct = Math.round(fillPct * uploadShare * 10) / 10
  const downloadPct = Math.max(0, Math.round((fillPct - uploadPct) * 10) / 10)
  return { fillPct, uploadPct, downloadPct }
}

export function computeProtocolBadges(conn: Connection): ProtocolBadgeModel {
  const chips: string[] = []
  if (conn.protocol === 'dns') {
    chips.push('DNS')
  } else {
    if (conn.transport) chips.push(conn.transport.toUpperCase())
    if (conn.protocol) chips.push(conn.protocol.toUpperCase())
  }

  const signals: string[] = []
  if (conn.zeroRtt) signals.push('0-RTT')
  if (conn.connectionReused) signals.push(i18n.t('connections:protocol.reused'))
  return { chips, signals }
}

export function computeRowStatus(
  conn: Connection,
  source: UnifiedConnectionRow['source'],
): RowStatusModel {
  const localized = localizeConnectionStatus(conn)
  if (isConnectionFailed(conn)) {
    return {
      tone: 'failed',
      label: localized || i18n.t('connections:status.failed'),
      detail: conn.error || undefined,
    }
  }
  if (connectionRouteKind(conn) === 'blocked') {
    return {
      tone: 'blocked',
      label: localized || i18n.t('connections:status.blocked'),
    }
  }
  if (conn.status === 'interrupted') {
    return {
      tone: 'interrupted',
      label: localized || i18n.t('connections:status.interrupted'),
    }
  }
  if (conn.status === 'active') {
    if (source === 'live-active') {
      return {
        tone: 'active',
        label: localized || i18n.t('connections:status.active'),
      }
    }
    return {
      tone: 'closed',
      label: i18n.t('connections:status.activeSnapshot'),
    }
  }
  return {
    tone: 'closed',
    label: localized || i18n.t('connections:status.closed'),
  }
}

/** Formats connection start time: HH:MM:SS for today, MM-DD HH:MM for earlier dates. */
export function formatConnectionTime(timestamp: number, now = Date.now()): string {
  const date = new Date(timestamp)
  const current = new Date(now)
  const sameDay =
    date.getFullYear() === current.getFullYear() &&
    date.getMonth() === current.getMonth() &&
    date.getDate() === current.getDate()
  if (sameDay) {
    return date.toLocaleTimeString(activeLocale(), { hour12: false })
  }
  const month = String(date.getMonth() + 1).padStart(2, '0')
  const day = String(date.getDate()).padStart(2, '0')
  const hour = String(date.getHours()).padStart(2, '0')
  const minute = String(date.getMinutes()).padStart(2, '0')
  return `${month}-${day} ${hour}:${minute}`
}
