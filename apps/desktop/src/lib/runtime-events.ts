import { activeLocale, i18n } from './i18n'

export const EVENT_KIND_VALUES = [
  'backendStarted', 'backendStopped', 'backendInterrupted',
  'proxyEnabled', 'proxyDisabled', 'proxyStopped',
  'configChanged', 'groupChanged', 'checksEnabled', 'checksDisabled', 'checksPaused', 'checksResumed',
  'networkChanged', 'networkContextLost', 'networkContextRestored', 'observationGap', 'clockChanged',
  'storageFailed', 'storageRecovered', 'recordsLost',
] as const
export const EVENT_SOURCE_VALUES = [
  'backend', 'network', 'quality', 'applicationUsage', 'ruleUsage',
  'dnsQuality', 'dnsCache', 'dnsRecords', 'history', 'linkChecks', 'events',
] as const
export type EventKind = (typeof EVENT_KIND_VALUES)[number]
export type EventSource = (typeof EVENT_SOURCE_VALUES)[number]
const EVENT_KIND_SET = new Set<string>(EVENT_KIND_VALUES)
const EVENT_SOURCE_SET = new Set<string>(EVENT_SOURCE_VALUES)
export const getEventKindLabel = (kind: string) =>
  EVENT_KIND_SET.has(kind) ? i18n.t(`observability:events.kinds.${kind as EventKind}`) : i18n.t('observability:events.fallbackLabel')
export const getEventSourceLabel = (source: string) =>
  EVENT_SOURCE_SET.has(source) ? i18n.t(`observability:events.sources.${source as EventSource}`) : i18n.t('observability:events.sources.backend')
export type RuntimeEvent = { id: number; time: number; kind: EventKind; source: EventSource; instanceId: string; sequence: number; since: number | null; revision: number | null; subject: string | null; previous: string | null; current: string | null; count: number | null }
export type EventQuery = { since?: number; until?: number; kind?: EventKind; source?: EventSource; before?: number; limit?: number }
export type EventRequest = { operation: 'read'; query?: EventQuery } | { operation: 'clear' }
export type EventPage = { items: RuntimeEvent[]; next: number | null; since: number; until: number; availableSince: number | null; persistedAt: number | null; dropped: number; storageError: string | null }
export const eventTime = (value: number) => new Date(value).toLocaleString(activeLocale(), { month: 'numeric', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' })
export const eventLabel = (event: RuntimeEvent) => getEventKindLabel(event.kind)
export function eventDetail(event: RuntimeEvent) {
  if (event.kind === 'groupChanged') {
    const empty = i18n.t('observability:events.details.noAvailableMember')
    return i18n.t('observability:events.details.groupChanged', {
      subject: event.subject ?? i18n.t('observability:events.details.proxyGroupFallback'),
      previous: event.previous ?? empty,
      current: event.current ?? empty,
    })
  }
  if (event.kind === 'recordsLost') return i18n.t('observability:events.details.recordsLost', { count: event.count ?? 0 })
  if (event.kind === 'backendInterrupted') return event.since === null ? i18n.t('observability:events.details.backendInterruptedUnknown') : i18n.t('observability:events.details.backendInterruptedSince', { time: eventTime(event.since) })
  if (event.kind === 'observationGap') return event.since === null ? i18n.t('observability:events.details.observationGapUnknown') : i18n.t('observability:events.details.observationGapSince', { time: eventTime(event.since) })
  if (event.kind === 'clockChanged') return i18n.t('observability:events.details.clockChanged')
  if (event.kind === 'networkContextLost') return i18n.t('observability:events.details.networkContextLost')
  if (event.kind === 'configChanged' && event.revision !== null) return i18n.t('observability:events.details.configChanged', { revision: event.revision })
  return ''
}
/** Maps visible events and confirmed observation gaps to chart coordinates without extrapolating missing data; closely spaced events merge into a single marker. */
export function eventMarkers(events: RuntimeEvent[], since: number, until: number, spacing = 4) {
  if (until <= since) return { markers: [], gaps: [] }
  const position = (time: number) => (time - since) / (until - since) * 500
  const visible = events.filter((event) => event.time >= since && event.time <= until).sort((a, b) => a.time - b.time)
  const markers: Array<{ events: RuntimeEvent[]; x: number }> = []
  for (const event of visible) {
    const x = position(event.time)
    const last = markers[markers.length - 1]
    if (last && x - last.x < spacing) last.events.push(event)
    else markers.push({ events: [event], x })
  }
  const gaps = visible.filter((event) => (event.kind === 'observationGap' || event.kind === 'backendInterrupted') && event.since !== null && event.since < event.time)
    .map((event) => ({ id: event.id, start: Math.max(0, position(event.since!)), end: position(event.time) }))
  return { markers, gaps }
}
