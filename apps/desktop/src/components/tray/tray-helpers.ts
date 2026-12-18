import { connectionRouteKind, isBuiltinRouteLabel, normalizeAppName } from '@/lib/connection-route'
import { i18n } from '@/lib/i18n'
import { phaseLabel, type Connection, type GroupStatus, type GroupType, type ProxyStatus, type RouteKind } from '@/types'
import type { TrayGroup } from '@/lib/tray-bridge'
import type { RoutingView } from '@/lib/routing'
import { applicationIdentifierCondition, processName, type ConnectionCondition } from '@/lib/connection-config'
import type { LatencyRecord } from '@/lib/measurements'

export type TrayView = {
  status: ProxyStatus | null
  upload: number | null
  download: number | null
  history: [number, number][]
  busy: boolean
  canToggle: boolean
  error: string | null
}

export type MemberRuntime = GroupStatus['members'][number]

export type AggregatedConnection = {
  key: string
  host: string
  kind: 'domain' | 'ip'
  route: string
  routeKind: RouteKind
  appName: string
  appPath: string
  appIdentifier: string
  appCondition?: ConnectionCondition
  count: number
  bytes: number
  latest: number
}

export type RuleScope = 'suffix' | 'exact' | 'app'

export type Page =
  | { kind: 'main' }
  | { kind: 'profiles' }
  | { kind: 'groups' }
  | { kind: 'group'; name: string; from: 'main' | 'groups' }
  | { kind: 'outbound' }
  | { kind: 'connections' }
  | { kind: 'connection'; item: AggregatedConnection }
  | { kind: 'ruleSets'; item: AggregatedConnection; scope: RuleScope }

export type PageDirection = 'forward' | 'back'

export type NavState = {
  page: Page
  direction: PageDirection | null
  leaving: { id: number; page: Page; direction: PageDirection } | null
  seq: number
}

const pageDepth = (page: Page) => page.kind === 'main' ? 0
  : page.kind === 'profiles' || page.kind === 'groups' || page.kind === 'outbound' || page.kind === 'connections' ? 1
    : page.kind === 'ruleSets' ? 3 : 2

export function stepNav(current: NavState, next: Page): NavState {
  const reduced = typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches
  const seq = current.seq + 1
  const direction: PageDirection = pageDepth(next) >= pageDepth(current.page) ? 'forward' : 'back'
  return {
    page: next,
    direction: reduced ? null : direction,
    leaving: reduced ? null : { id: seq, page: current.page, direction },
    seq,
  }
}

/** In rule mode, show at most 3 proxy groups inline on the home view; extra groups move behind a "More" entry. */
export const MAX_INLINE_GROUPS = 3
export const MAX_TRAY_CONNECTIONS = 30

function formatConnectionRoute(conn: Connection, routeKind: RouteKind): string {
  const raw = conn.route || conn.outboundName || ''
  if (!raw) return i18n.t('common:labels.unknown')
  if (!isBuiltinRouteLabel(raw)) return raw
  switch (routeKind) {
    case 'direct': return i18n.t('common:route.direct')
    case 'proxy': return conn.outboundName || i18n.t('common:route.proxy')
    case 'blocked': return i18n.t('common:route.reject')
    case 'pass': return i18n.t('common:route.pass')
    case 'pending': return i18n.t('tray:route.pending')
    case 'unforwarded': return i18n.t('tray:route.unforwarded')
    default: return raw
  }
}

function resolveAppCondition(conn: Connection): ConnectionCondition | undefined {
  const idCond = applicationIdentifierCondition(conn)
  if (idCond) return idCond
  const proc = processName(conn)
  if (proc) return { kind: 'process', value: proc }
  const appName = normalizeAppName(conn.appName)
  if (appName) return { kind: 'process', value: appName }
  return undefined
}

export function aggregateConnections(active: Connection[]): AggregatedConnection[] {
  const byKey = new Map<string, AggregatedConnection>()
  for (const conn of active) {
    const host = (conn.domain || conn.targetHost || '').trim()
    if (!host) continue
    const routeKind = connectionRouteKind(conn)
    const route = formatConnectionRoute(conn, routeKind)
    const appName = normalizeAppName(conn.appName)
    const key = `${host.toLowerCase()}::${routeKind}`
    const bytes = (conn.uploadBytes || 0) + (conn.downloadBytes || 0)
    const appCondition = resolveAppCondition(conn)
    const prev = byKey.get(key)
    if (prev) {
      prev.count += 1
      prev.bytes += bytes
      if (conn.startTime > prev.latest) {
        prev.latest = conn.startTime
        if (appName) {
          prev.appName = appName
          prev.appPath = conn.appPath
          prev.appIdentifier = conn.appIdentifier
        }
        if (appCondition) prev.appCondition = appCondition
      }
    } else {
      byKey.set(key, {
        key,
        host,
        kind: conn.domain ? 'domain' : 'ip',
        route,
        routeKind,
        appName,
        appPath: conn.appPath,
        appIdentifier: conn.appIdentifier,
        appCondition,
        count: 1,
        bytes,
        latest: conn.startTime || 0,
      })
    }
  }
  return [...byKey.values()]
    .sort((a, b) => (b.bytes - a.bytes) || (b.latest - a.latest))
    .slice(0, MAX_TRAY_CONNECTIONS)
}

export const sameName = (a: string, b: string) => a.toLowerCase() === b.toLowerCase()

const GROUP_TYPE_KEYS = {
  select: 'tray:groupType.select',
  latency: 'tray:groupType.latency',
  fallback: 'tray:groupType.fallback',
  'load-balance': 'tray:groupType.loadBalance',
} as const satisfies Record<GroupType, string>

export function groupTypeLabel(group: TrayGroup): string {
  if (group.type) return i18n.t(GROUP_TYPE_KEYS[group.type])
  if (group.balancing) return i18n.t(GROUP_TYPE_KEYS['load-balance'])
  return i18n.t(group.automatic ? 'tray:groupType.auto' : GROUP_TYPE_KEYS.select)
}

export function memberLatency(member?: MemberRuntime): { text: string; compact: string; className: string } | null {
  if (!member) return null
  if (member.state === 'unhealthy') {
    return {
      text: i18n.t('tray:latency.unhealthy'),
      compact: i18n.t('tray:latency.unhealthyCompact'),
      className: 'text-destructive',
    }
  }
  if (member.state === 'healthy' && member.latencyMs != null && member.latencyMs > 0) {
    const className = member.latencyMs < 300
      ? 'text-success'
      : member.latencyMs < 1000
        ? 'text-amber-600 dark:text-amber-400'
        : 'text-orange-600 dark:text-orange-400'
    return { text: `${member.latencyMs} ms`, compact: `${member.latencyMs}ms`, className }
  }
  return null
}

export function memberDotClass(state?: MemberRuntime['state'], active?: boolean) {
  if (state === 'healthy') return 'bg-success'
  if (state === 'unhealthy') return 'bg-destructive'
  if (active) return 'bg-brand'
  return 'bg-muted-foreground/40'
}

export function measurementToRuntime(name: string, record?: LatencyRecord): MemberRuntime | undefined {
  if (!record) return undefined
  const { latencyMs, error } = record.result
  if (error || latencyMs == null) return { name, state: 'unhealthy' }
  return { name, state: 'healthy', latencyMs: Math.round(latencyMs) }
}

export function resolvedGroupMember(group: TrayGroup, status: GroupStatus | undefined, enabled: boolean): string | null {
  if (group.balancing) return null
  if (!group.automatic) return group.selected ?? group.members[0] ?? null
  if (status?.current) {
    return group.members.find((member) => sameName(member, status.current!)) ?? status.current
  }
  return enabled ? (group.members[0] ?? null) : null
}

export function outboundLabel(routing: RoutingView) {
  const selected = routing.mode === 'direct' ? routing.directOutbound : routing.globalOutbound
  if (!selected) return i18n.t('common:labels.unselected')
  return routing.mode === 'direct' && selected === 'DIRECT' ? i18n.t('common:labels.systemDefault') : selected
}

export function statusLabel(view: TrayView | null, failed: boolean, changing: boolean) {
  const status = view?.status
  if (!view) return failed ? i18n.t('common:status.unavailable') : i18n.t('tray:status.loading')
  if (!status) return i18n.t('common:status.unavailable')
  if (
    status.phase === 'connecting' ||
    status.phase === 'disconnecting' ||
    status.phase === 'error' ||
    status.phase === 'unavailable' ||
    status.phase === 'approval_required'
  ) {
    return phaseLabel(status.phase)
  }
  if (changing) return i18n.t('tray:status.switching')
  return phaseLabel(status.enabled ? 'connected' : 'disconnected')
}
