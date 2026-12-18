import { activeLocale, i18n } from './i18n'

export type UsageStats = { connections: number; uploadBytes: number; downloadBytes: number; connected: number; connectFailed: number; cancelled: number; transferErrors: number }
export type UsageRoute = 'proxy' | 'direct' | 'blocked' | 'observed'
export type UsageRow = UsageStats & { application: string; name: string; identifier: string; route: UsageRoute }
export type UsageSnapshot = {
  enabled: boolean; since: number; until: number; resolutionMs: number
  startedAt: number | null; availableSince: number | null; persistedAt: number | null
  storageError: string | null; dropped: number; interrupted: boolean; evicted: number; truncated: boolean
  rows: UsageRow[]; totals: UsageRow[]; history: (UsageStats & { time: number })[]; routes: (UsageStats & { time: number; route: UsageRoute })[]
}
export type UsageRequest = { operation: 'read'; query?: { since?: number; until?: number; application?: string; breakdown?: boolean; resolutionMs?: number } } | { operation: 'configure'; enabled: boolean } | { operation: 'clear' }
export type UsagePeriod = 'today' | 'week' | 'month'
export function getUsagePeriods(): { value: UsagePeriod; label: string }[] {
  return [
    { value: 'today', label: i18n.t('common:time.today') },
    { value: 'week', label: i18n.t('common:time.last7Days') },
    { value: 'month', label: i18n.t('common:time.last30Days') },
  ]
}
const ROUTE_KEYS = {
  proxy: 'common:route.proxy',
  direct: 'common:route.direct',
  blocked: 'common:route.reject',
  observed: 'common:route.observed',
} as const satisfies Record<UsageRoute, string>
export function getRouteLabel(route: UsageRoute): string {
  return i18n.t(ROUTE_KEYS[route])
}
export const usageTime = (time: number) => new Date(time).toLocaleString(activeLocale(), { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit' })
export function usageRange(period: UsagePeriod, time = Date.now()) {
  const date = new Date(time)
  date.setHours(0, 0, 0, 0)
  return { since: period === 'today' ? date.getTime() : time - (period === 'week' ? 7 : 30) * 86_400_000, until: time }
}
/** Today's trend spans the full local calendar day while stats queries still end at the actual sample time. */
export function usageTrendSnapshot<T extends { since: number; until: number }>(snapshot: T, period: UsagePeriod): T {
  if (period !== 'today') return snapshot
  const start = new Date(snapshot.since)
  start.setHours(0, 0, 0, 0)
  const end = new Date(start)
  end.setDate(end.getDate() + 1)
  return { ...snapshot, since: start.getTime(), until: end.getTime() }
}
export const USAGE_HOUR = 3_600_000
export const USAGE_QUARTER_HOUR = 15 * 60_000
const DAY = 86_400_000
const OUTBOUND_PREFIX = 'outbound:'
const REGION_PREFIX = 'region:'
const traffic = (row: { route: UsageRoute }) => row.route === 'proxy' || row.route === 'direct'
export const totalBytes = (stats: Pick<UsageStats, 'uploadBytes' | 'downloadBytes'>) => stats.uploadBytes + stats.downloadBytes
export function usageSummary(rows: UsageRow[]) {
  return rows.reduce((total, row) => ({
    connections: total.connections + row.connections,
    uploadBytes: total.uploadBytes + (traffic(row) ? row.uploadBytes : 0),
    downloadBytes: total.downloadBytes + (traffic(row) ? row.downloadBytes : 0),
    connected: total.connected + row.connected,
    connectFailed: total.connectFailed + row.connectFailed,
    cancelled: total.cancelled + row.cancelled,
    transferErrors: total.transferErrors + row.transferErrors,
    observed: total.observed + (row.route === 'observed' ? row.connections : 0),
    blocked: total.blocked + (row.route === 'blocked' ? row.connections : 0),
  }), { connections: 0, uploadBytes: 0, downloadBytes: 0, connected: 0, connectFailed: 0, cancelled: 0, transferErrors: 0, observed: 0, blocked: 0 })
}
/** Connection failure rate: failed connects divided by decided connects (succeeded + failed); null if none decided. */
export function failureRate(stats: Pick<UsageStats, 'connected' | 'connectFailed'>) {
  const decided = stats.connected + stats.connectFailed
  return decided ? stats.connectFailed / decided : null
}
/** Splits usage rows into applications, outbounds, and regions by identity prefix. */
export function usageBreakdown(rows: UsageRow[]) {
  const pick = (prefix: string) => rows.filter((row) => row.application.startsWith(prefix))
  return {
    applications: rows.filter((row) => !row.application.startsWith(OUTBOUND_PREFIX) && !row.application.startsWith(REGION_PREFIX)),
    outbounds: usageGroups(pick(OUTBOUND_PREFIX), OUTBOUND_PREFIX),
    regions: usageGroups(pick(REGION_PREFIX), REGION_PREFIX),
  }
}
function usageGroups(rows: UsageRow[], prefix: string) {
  const groups = new Map<string, UsageRow[]>()
  for (const row of rows) groups.set(row.application.slice(prefix.length), [...groups.get(row.application.slice(prefix.length)) ?? [], row])
  return [...groups].map(([key, rows]) => ({ key, rows, ...usageSummary(rows), trafficObserved: rows.some(traffic) }))
    .sort((a, b) => totalBytes(b) - totalBytes(a) || b.connections - a.connections || a.key.localeCompare(b.key))
}
export type UsageSort = 'traffic' | 'connections' | 'failure'
export function getUsageSorts(): { value: UsageSort; label: string }[] {
  return [
    { value: 'traffic', label: i18n.t('observability:usage.sorts.traffic') },
    { value: 'connections', label: i18n.t('observability:usage.sorts.connections') },
    { value: 'failure', label: i18n.t('observability:usage.sorts.failure') },
  ]
}
/** Computes each item's rank share for the active sort: traffic and connections use share of total; failure rate is used directly. */
export function usageMetric<T extends ReturnType<typeof usageSummary>>(items: T[], sort: UsageSort) {
  const value = (item: T) => sort === 'traffic' ? totalBytes(item) : sort === 'connections' ? item.connections : failureRate(item) ?? -1
  const total = sort === 'failure' ? 1 : items.reduce((sum, item) => sum + Math.max(0, value(item)), 0)
  return [...items].sort((a, b) => value(b) - value(a) || b.connectFailed - a.connectFailed || totalBytes(b) - totalBytes(a))
    .map((item) => ({ item, share: total > 0 ? Math.max(0, value(item)) / total : 0 }))
}
export function usageApplications(rows: UsageRow[]) {
  const apps = new Map<string, { application: string; name: string; identifier: string; path: string; rows: UsageRow[] }>()
  for (const row of rows) {
    const app = apps.get(row.application) ?? { application: row.application, name: row.name || row.identifier || i18n.t('common:labels.unknownApp'), identifier: row.identifier, path: row.application.startsWith('path:') ? row.application.slice(5) : '', rows: [] }
    app.rows.push(row)
    apps.set(row.application, app)
  }
  return [...apps.values()].map((app) => ({ ...app, ...usageSummary(app.rows), trafficObserved: app.rows.some(traffic) }))
    .sort((a, b) => (b.uploadBytes + b.downloadBytes) - (a.uploadBytes + a.downloadBytes) || b.connections - a.connections || a.application.localeCompare(b.application))
}
export function usageBars(snapshot: Pick<UsageSnapshot, 'since' | 'until' | 'resolutionMs' | 'history'>) {
  const points = new Map(snapshot.history.map((point) => [point.time, point]))
  const first = Math.floor(snapshot.since / snapshot.resolutionMs) * snapshot.resolutionMs
  return Array.from({ length: Math.ceil((snapshot.until - first) / snapshot.resolutionMs) }, (_, i) => {
    const time = first + i * snapshot.resolutionMs
    return { time, point: points.get(time) ?? null }
  })
}

const localDay = (time: number) => new Date(time).setHours(0, 0, 0, 0)
type UsageTraffic = Pick<UsageStats, 'uploadBytes' | 'downloadBytes'>

/** Usage overview preserves backend resolution for spans up to two days and aggregates by local date for longer spans. */
export function overviewUsageBars(snapshot: Pick<UsageSnapshot, 'since' | 'until' | 'resolutionMs' | 'routes'>) {
  const daily = snapshot.until - snapshot.since > 2 * DAY
  const { resolutionMs } = snapshot
  const bucket = (time: number) => daily ? localDay(time) : Math.floor(time / resolutionMs) * resolutionMs
  const bars = new Map<number, UsageTraffic | null>()
  for (let time = bucket(snapshot.since); time < snapshot.until; time = daily ? new Date(time).setDate(new Date(time).getDate() + 1) : time + resolutionMs) bars.set(time, null)
  for (const row of snapshot.routes) {
    const time = bucket(row.time)
    const existing = bars.get(time)
    if (existing === undefined) continue
    const point = existing ?? { uploadBytes: 0, downloadBytes: 0 }
    if (traffic(row)) {
      point.uploadBytes += row.uploadBytes
      point.downloadBytes += row.downloadBytes
    }
    bars.set(time, point)
  }
  return { daily, bars: [...bars].map(([time, point]) => ({ time, point })) }
}
/** Weekly usage by hour: 7 rows (Monday–Sunday) × 24 columns (local time). */
export function usageHeatmap(history: UsageSnapshot['history']) {
  const cells = Array.from({ length: 7 }, () => Array<number>(24).fill(0))
  for (const point of history) {
    const date = new Date(point.time)
    cells[(date.getDay() + 6) % 7][date.getHours()] += totalBytes(point)
  }
  return cells
}
