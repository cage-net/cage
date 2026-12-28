import { GeoDownload } from '@/components/shared/GeoDownload'
import { useMemo, useState, type ReactNode } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { isBuiltinRouteLabel, outboundRouteKind, ruleTargetKind } from '@/lib/connection-route'
import { ArrowRight } from 'lucide-react'
import { useRuntimeEvents } from '@/hooks/use-runtime-events'
import { RuntimeEventMarkers } from '@/components/common/RuntimeEventMarkers'
import type { ProxyStatus, ConnectionSnapshot, OutboundTraffic, RuleHits, Settings } from '@/types'
import { formatBytes, formatSpeed } from '@/types'
import { countryFromCode, normalizeNodeLabel } from '@/lib/countries'
import { formatNumber } from '@/lib/format'
import { activeLocale, i18n, type Locale } from '@/lib/i18n'
import {
  countryCenter,
  localCountry,
  useRouteMap,
  type LngLat,
  type RouteApp,
  type RouteLookup,
  type RouteOutbound,
  type RouteRegion,
} from '@/lib/route-map'
import { pickEgressCountry } from '@/lib/direct-egress'
import type { EgressReport } from '@/lib/network-diagnostics'
import { Button } from '@/components/ui/button'
import { Segmented } from '@/components/ui/segmented'
import { AppIcon } from '@/components/common/AppIcon'
import { CountryFlag } from '@/components/common/CountryFlag'
import { Metric } from '@/components/common/Metric'
import { TweenedNumber } from '@/components/common/TweenedNumber'
import { RATE_HISTORY, rateBars, type AppRate, type RateSample, type TrafficHistory } from '@/lib/traffic'
import {
  FLAT_ASPECT,
  RouteCanvas,
  type RouteCanvasFocus,
  type RouteCanvasHover,
  type RouteCanvasView,
  type RouteLine,
  type RoutePoint,
} from '@/components/routes/RouteCanvas'
import { FlatMapZoomControls, MapFocusBadge, MapTooltip } from '@/components/routes/FlatMapControls'

interface OverviewViewProps {
  status: ProxyStatus | null
  busy: boolean
  snapshot: ConnectionSnapshot
  traffic: TrafficHistory
  settings: Settings
  /** Configured outbound names; colors are assigned in this order. */
  outboundNames: string[]
  localEgress?: EgressReport | null
  /** Region lookup data used in dev preview mode. */
  lookup?: RouteLookup
  onRefresh: () => void
  error?: string
}

type RouteSelection =
  | { kind: 'outbound'; key: string }
  | { kind: 'country'; code: string }
  | { kind: 'app'; key: string }

const MAP_VIEW_STORAGE_KEY = 'cage-overview-map-view'

/** Number of samples aggregated into each bar. */
const SAMPLES_PER_BAR = 3
const BAR_COUNT = RATE_HISTORY / SAMPLES_PER_BAR
const OUTBOUND_COLORS = ['bg-chart-1', 'bg-chart-2', 'bg-chart-3', 'bg-chart-4', 'bg-chart-5']
const MAX_OUTBOUNDS = 5
const MAX_RULES = 5
const MAX_APPS = 5
const MAX_SUMMARY = 3
const NODE_SPREAD = 2.5
const SECTION_LIMIT = 5
const OUTBOUND_LIMIT = 6

const formatCount = (value: number) => formatNumber(Math.round(value))
const formatPercent = (value: number) => `${Math.round(value)}%`

/** Size transition synchronized with numeric value transitions. */
const EASE = 'duration-700 ease-out motion-reduce:transition-none'

const countryName = (code: string, locale: Locale = activeLocale()) => countryFromCode(code, locale)?.name ?? code
const outboundGroup = (name: string) => `outbound:${name}`
const countryGroup = (code: string) => `country:${code}`
const appGroup = (key: string) => `app:${key}`
const weight = (item: { speed: number; connections: number }) => Math.log10(1 + item.speed / 1024) + item.connections * 0.15
const pulseRate = (item: { speed: number; connections: number }) => Math.min(2, 0.15 + item.connections * 0.05 + Math.log10(1 + item.speed / 1e4) * 0.25)

function selectionGroup(selection: RouteSelection): string {
  if (selection.kind === 'outbound') return outboundGroup(selection.key)
  if (selection.kind === 'country') return countryGroup(selection.code)
  return appGroup(selection.key)
}

function sameSelection(a: RouteSelection | null, b: RouteSelection | null): boolean {
  if (!a || !b || a.kind !== b.kind) return false
  if (a.kind === 'outbound' && b.kind === 'outbound') return a.key === b.key
  if (a.kind === 'country' && b.kind === 'country') return a.code === b.code
  if (a.kind === 'app' && b.kind === 'app') return a.key === b.key
  return false
}

function summarizeRegions(names: string[]): string {
  const shown = names.slice(0, MAX_SUMMARY).join(i18n.t('shell:overview.listSeparator'))
  return names.length > MAX_SUMMARY ? i18n.t('shell:overview.regionListMore', { items: shown, count: names.length }) : shown
}

function summarizeNodes(names: string[]): string {
  const shown = names.slice(0, MAX_SUMMARY).join(i18n.t('shell:overview.listSeparator'))
  return names.length > MAX_SUMMARY ? i18n.t('shell:overview.nodeListMore', { items: shown, count: names.length }) : shown
}

const regionSummary = (outbound: RouteOutbound, locale: Locale) =>
  summarizeRegions(outbound.flows.map((flow) => countryName(flow.country, locale)))

const regionOutboundsSummary = (region: RouteRegion) =>
  summarizeNodes(region.outbounds.map((item) => item.name))

function appSummary(app: RouteApp, locale: Locale): string {
  const routes = summarizeNodes(app.outbounds)
  if (app.countries.length === 0) return routes || i18n.t('shell:overview.unknownRegion')
  const regions = summarizeRegions(app.countries.map((code) => countryName(code, locale)))
  return routes ? `${routes} · ${regions}` : regions
}

/** Spread nodes in the same region around a small circle to avoid overlap. */
function placeNodes(outbounds: RouteOutbound[]) {
  const byCountry = new Map<string, RouteOutbound[]>()
  for (const outbound of outbounds) {
    if (!outbound.country || !countryCenter(outbound.country)) continue
    byCountry.set(outbound.country, [...(byCountry.get(outbound.country) ?? []), outbound])
  }
  const placed = new Map<string, LngLat>()
  for (const [country, items] of byCountry) {
    const [lng, lat] = countryCenter(country)!
    const sorted = [...items].sort((a, b) => a.name.localeCompare(b.name))
    sorted.forEach((item, index) => {
      if (sorted.length === 1) return placed.set(item.key, [lng, lat])
      const angle = (index / sorted.length) * Math.PI * 2
      placed.set(item.key, [lng + (NODE_SPREAD * Math.cos(angle)) / Math.max(0.3, Math.cos((lat * Math.PI) / 180)), lat + NODE_SPREAD * Math.sin(angle)])
    })
  }
  return placed
}

function readInitialMapView(): RouteCanvasView {
  try {
    const saved = localStorage.getItem(MAP_VIEW_STORAGE_KEY)
    if (saved === 'flat' || saved === 'globe') return saved
  } catch {
    /* ignored */
  }
  return 'flat'
}

function Panel({ title, note, children }: { title: string; note?: ReactNode; children: ReactNode }) {
  return (
    <section className="min-w-0 py-2">
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="text-[13px] font-semibold text-foreground">{title}</h3>
        {note && <span className="truncate text-xs tabular-nums text-muted-foreground">{note}</span>}
      </div>
      {children}
    </section>
  )
}

function Empty({ children }: { children: ReactNode }) {
  return <div className="py-6 text-center text-[13px] text-muted-foreground">{children}</div>
}

function ShareRow({
  leading,
  title,
  value,
  detail,
  share,
  barClass = 'bg-brand',
  active,
  selected,
  onEnter,
  onLeave,
  onClick,
}: {
  leading: ReactNode
  title: string
  value: ReactNode
  detail: ReactNode
  share: number
  barClass?: string
  active: boolean
  selected: boolean
  onEnter: () => void
  onLeave: () => void
  onClick: () => void
}) {
  return (
    <button
      type="button"
      onMouseEnter={onEnter}
      onMouseLeave={onLeave}
      onFocus={onEnter}
      onBlur={onLeave}
      onClick={onClick}
      className={`w-full cursor-pointer rounded-md px-2 py-2 text-left transition-colors ${
        selected ? 'bg-muted ring-1 ring-border' : active ? 'bg-muted/65' : 'hover:bg-muted/45'
      }`}
    >
      <div className="flex items-center gap-2 text-[13px]">
        {leading}
        <span className="min-w-0 flex-1 truncate text-foreground">{title}</span>
        <span className="shrink-0 text-xs tabular-nums text-muted-foreground">{value}</span>
      </div>
      <div className="mt-1.5 pl-7">
        <div className="h-1 overflow-hidden rounded-full bg-muted" aria-hidden="true">
          <div
            className={`h-full rounded-full transition-[width] duration-300 ${barClass}`}
            style={{ width: `${Math.min(100, Math.max(share > 0 ? 4 : 0, share * 100))}%` }}
          />
        </div>
      </div>
      <div className="mt-1 truncate pl-7 text-xs text-muted-foreground">{detail}</div>
    </button>
  )
}

const barStyle = (value: number, peak: number) => ({ height: `${peak > 0 ? (value / peak) * 100 : 0}%`, minHeight: value > 0 ? 1 : 0 })
const BAR_TRANSITION = `w-full transition-[height] ${EASE}`

function RateChart({ rates, samples, eventsSupported }: { rates: RateSample[]; samples: number; eventsSupported: boolean }) {
  const { t } = useTranslation(['shell', 'common'])
  const [hovered, setHovered] = useState<number | null>(null)
  const bars = rateBars(rates, samples)
  const until = rates.at(-1)?.time === undefined ? undefined : (bars.at(-1)!.key + 1) * SAMPLES_PER_BAR * 1000
  const since = until === undefined ? undefined : until - RATE_HISTORY * 1000
  const runtimeEvents = useRuntimeEvents(eventsSupported ? since : undefined, eventsSupported ? until : undefined)
  const peakUpload = Math.max(0, ...bars.map((bar) => bar.sample?.upload ?? 0))
  const peakDownload = Math.max(0, ...bars.map((bar) => bar.sample?.download ?? 0))
  const focus = hovered === null ? null : bars[hovered].sample
  const ago = hovered === null ? 0 : (BAR_COUNT - 1 - hovered) * SAMPLES_PER_BAR

  return (
    <section className="pt-1 pb-2" aria-label={t('overview.rateChart.ariaLabel')}>
      <div className="mb-2 flex items-center justify-between gap-4 text-xs tabular-nums text-muted-foreground">
        <span>{focus ? (ago === 0 ? t('overview.rateChart.now') : t('overview.rateChart.secondsAgo', { count: ago })) : t('overview.rateChart.last5m')}</span>
        <span className="truncate">
          {focus ? (
            t('overview.rateChart.focusSpeed', { upload: formatSpeed(focus.upload), download: formatSpeed(focus.download) })
          ) : (
            <>
              {t('overview.rateChart.peak')} · {t('common:direction.upload')} <TweenedNumber value={peakUpload} format={formatSpeed} /> · {t('common:direction.download')}{' '}
              <TweenedNumber value={peakDownload} format={formatSpeed} />
            </>
          )}
        </span>
      </div>
      <div className="relative flex h-24 gap-px" onMouseLeave={() => setHovered(null)}>
        {since !== undefined && until !== undefined && (
          <svg viewBox="0 0 500 100" preserveAspectRatio="none" className="pointer-events-none absolute inset-0 z-10 size-full" role="img" aria-label={t('overview.rateChart.runtimeMarkersAria')}>
            <RuntimeEventMarkers events={runtimeEvents?.page?.items ?? []} since={since} until={until} />
          </svg>
        )}
        <div className="pointer-events-none absolute inset-x-0 top-1/2 h-px -translate-y-1/2 bg-border" />
        {bars.map(({ key, sample }, index) => (
          <div
            key={key}
            className={`flex flex-1 flex-col rounded-[2px] ${hovered === index && sample ? 'bg-muted' : ''}`}
            onMouseEnter={() => setHovered(sample ? index : null)}
          >
            <div className="flex flex-1 items-end pb-px">
              <div className={`${BAR_TRANSITION} rounded-t-[2px] bg-upload`} style={barStyle(sample?.upload ?? 0, peakUpload)} />
            </div>
            <div className="flex flex-1 items-start pt-px">
              <div className={`${BAR_TRANSITION} rounded-b-[2px] bg-brand`} style={barStyle(sample?.download ?? 0, peakDownload)} />
            </div>
          </div>
        ))}
      </div>
    </section>
  )
}

function OutboundFallbackPanel({ outbounds, names }: { outbounds: OutboundTraffic[]; names: string[] }) {
  const { t } = useTranslation(['shell', 'common'])
  const displayOutbound = (name: string, kind: ReturnType<typeof outboundRouteKind>) => {
    if (kind === 'direct' && isBuiltinRouteLabel(name)) return t('common:route.direct')
    if (kind === 'blocked' && isBuiltinRouteLabel(name)) return t('common:route.reject')
    return name
  }
  const items = outbounds
    .map((item) => {
      const kind = outboundRouteKind(item)
      return { key: `${kind}:${item.name}`, rawName: item.name, name: displayOutbound(item.name, kind), bytes: item.uploadBytes + item.downloadBytes, neutral: kind !== 'proxy' }
    })
    .filter((item) => item.bytes > 0)
  const shown = items.slice(0, MAX_OUTBOUNDS)
  const rest = items.slice(MAX_OUTBOUNDS).reduce((sum, item) => sum + item.bytes, 0)
  const rows = rest > 0 ? [...shown, { key: 'other', rawName: 'other', name: t('overview.other'), bytes: rest, neutral: true }] : shown
  const total = items.reduce((sum, item) => sum + item.bytes, 0)
  const color = (row: (typeof rows)[number]) => {
    if (row.neutral) return 'bg-chart-neutral'
    const index = names.indexOf(row.rawName)
    return index < 0 ? 'bg-chart-neutral' : OUTBOUND_COLORS[index % OUTBOUND_COLORS.length]
  }

  return (
    <Panel title={t('overview.panels.proxies')} note={t('overview.panels.totalTraffic')}>
      {total === 0 ? (
        <Empty>{t('overview.panels.noTraffic')}</Empty>
      ) : (
        <>
          <div className="my-3 flex h-2 gap-0.5 overflow-hidden rounded-[3px]">
            {rows.map((row) => (
              <div key={row.key} className={`transition-[flex-grow] ${EASE} ${color(row)}`} style={{ flexGrow: row.bytes, flexBasis: 0 }} />
            ))}
          </div>
          <div className="space-y-2">
            {rows.map((row) => (
              <div key={row.key} className="flex items-center gap-2.5 text-[13px]">
                <span className={`size-2 shrink-0 rounded-[2px] ${color(row)}`} />
                <span className="min-w-0 flex-1 truncate text-foreground">{row.name}</span>
                <span className="text-xs tabular-nums text-muted-foreground">
                  <TweenedNumber value={row.bytes} format={formatBytes} />
                </span>
                <span className="w-10 text-right tabular-nums text-foreground">
                  <TweenedNumber value={(row.bytes / total) * 100} format={formatPercent} />
                </span>
              </div>
            ))}
          </div>
        </>
      )}
    </Panel>
  )
}

function AppFallbackRow({ app, peak }: { app?: AppRate; peak: number }) {
  return (
    <div className={`flex items-center gap-2.5 ${app ? '' : 'invisible'}`}>
      {app ? (
        <AppIcon path={app.path} identifier={app.identifier} name={app.name} className="size-[22px] shrink-0 rounded" />
      ) : (
        <span className="size-[22px] shrink-0" />
      )}
      <div className="min-w-0 flex-1">
        <div className="flex justify-between gap-3 text-[13px]">
          <span className="truncate text-foreground">{app?.name ?? '\u00a0'}</span>
          {app && (
            <span className="shrink-0 text-xs tabular-nums text-muted-foreground">
              <TweenedNumber value={app.speed} format={formatSpeed} />
            </span>
          )}
        </div>
        <div className="mt-1 h-1">
          <div
            className={`h-1 rounded-full bg-brand transition-[width] ${EASE}`}
            style={{ width: `${app && peak > 0 ? (app.speed / peak) * 100 : 0}%` }}
          />
        </div>
      </div>
    </div>
  )
}

/** Strip the trailing policy from a rule line, as the policy is shown by the destination badge. */
const ruleCondition = (rule: string) => rule.replace(/,\s*[^,()]+(?:\s*,\s*no-resolve)?\s*$/i, '')

/** Pin fallback rules to the bottom and exclude them from sorting. */
const isFallback = (item: RuleHits) => item.rule === undefined || /^MATCH\s*,/i.test(item.rule)

function RulePanel({ rules }: { rules: RuleHits[] }) {
  const { t } = useTranslation(['shell', 'common'])
  const ranked = rules.filter((item) => !isFallback(item)).slice(0, MAX_RULES)
  const rows = [...ranked, ...rules.filter(isFallback)]
  const total = rules.reduce((sum, item) => sum + item.hits, 0)
  const peak = Math.max(0, ...rows.map((item) => item.hits))
  const displayTarget = (item: RuleHits) => {
    const kind = ruleTargetKind(item)
    if (kind === 'direct' && isBuiltinRouteLabel(item.target)) return t('common:route.direct')
    if (kind === 'blocked' && isBuiltinRouteLabel(item.target)) return t('common:route.reject')
    return item.target
  }

  return (
    <Panel
      title={t('overview.panels.ruleHits')}
      note={total > 0 ? <Trans ns="shell" i18nKey="overview.panels.totalHits" components={{ count: <TweenedNumber value={total} format={formatCount} /> }} /> : undefined}
    >
      {rows.length === 0 ? (
        <Empty>{t('overview.panels.noRecords')}</Empty>
      ) : (
        <div className="mt-3 grid grid-cols-[minmax(0,1fr)_auto_5.5rem_3.5rem] items-center gap-x-2.5 gap-y-2.5">
          {rows.map((item) => {
            const targetText = displayTarget(item)
            return (
            <div key={`${item.rule ?? ''}\n${ruleTargetKind(item)}:${item.target}`} className="contents">
              <span className="truncate font-mono text-xs text-foreground" title={item.rule}>
                {item.rule === undefined ? t('overview.defaultPolicy') : ruleCondition(item.rule)}
              </span>
              <span className="min-w-0">
                <span
                  className={`inline-block max-w-36 truncate rounded border border-border bg-muted/50 px-1.5 align-middle text-[11px] ${ruleTargetKind(item) === 'blocked' ? 'text-destructive' : 'text-muted-foreground'}`}
                  title={targetText}
                >
                  {targetText}
                </span>
              </span>
              <div className="h-1">
                <div className={`h-1 rounded-full bg-brand transition-[width] ${EASE}`} style={{ width: `${(item.hits / peak) * 100}%` }} />
              </div>
              <span className="text-right text-xs tabular-nums text-muted-foreground">
                <TweenedNumber value={item.hits} format={formatCount} />
              </span>
            </div>
            )
          })}
        </div>
      )}
    </Panel>
  )
}

export function OverviewView({
  status,
  busy,
  snapshot,
  traffic,
  settings,
  outboundNames,
  localEgress,
  lookup,
  onRefresh,
  error,
}: OverviewViewProps) {
  const { t } = useTranslation(['shell', 'common'])
  const locale = activeLocale()
  const views: { value: RouteCanvasView; label: string }[] = [
    { value: 'flat', label: t('overview.mapView.flat') },
    { value: 'globe', label: t('overview.mapView.globe') },
  ]
  const { stats } = snapshot
  const { map, arrivals, serial, missingIp } = useRouteMap(snapshot, settings, lookup)
  const [view, setView] = useState<RouteCanvasView>(readInitialMapView)
  const [hoveredList, setHoveredList] = useState<RouteSelection | null>(null)
  const [selection, setSelection] = useState<RouteSelection | null>(null)
  const [hoveredCanvas, setHoveredCanvas] = useState<RouteCanvasHover | null>(null)
  const [zoom, setZoom] = useState(1)
  const [focus, setFocus] = useState<RouteCanvasFocus | null>(null)
  const [expanded, setExpanded] = useState<{ outbounds: boolean; regions: boolean; apps: boolean }>({
    outbounds: false,
    regions: false,
    apps: false,
  })

  const measuredCountry = pickEgressCountry(localEgress)
  const effectiveLocalCountry = measuredCountry ?? localCountry()
  const local = useMemo(() => countryCenter(effectiveLocalCountry), [effectiveLocalCountry])
  const primaryLocalStack = localEgress?.ipv4?.status === 'ok' ? localEgress.ipv4 : localEgress?.ipv6?.status === 'ok' ? localEgress.ipv6 : null

  const scene = useMemo(() => {
    const nodeAt = placeNodes(map.outbounds)
    const rows = map.direct ? [...map.outbounds, map.direct] : map.outbounds
    const peak = Math.max(1e-6, ...rows.flatMap((outbound) => [weight(outbound), ...outbound.flows.map(weight)]))
    const width = (item: { speed: number; connections: number }, base: number) => base + (2.4 * weight(item)) / peak
    const nodes: RoutePoint[] = []
    const trunks: RouteLine[] = []
    const flows: RouteLine[] = []
    const targets = new Map<string, RoutePoint & { connections: number; groupSet: Set<string> }>()

    for (const outbound of rows) {
      const direct = outbound.direct
      const at = direct ? local : nodeAt.get(outbound.key)
      const outGroup = outboundGroup(outbound.key)
      if (!direct && at) {
        const groups = [outGroup, ...outbound.flows.map((flow) => countryGroup(flow.country)), ...outbound.apps.map(appGroup)]
        nodes.push({ key: outbound.key, at, label: outbound.name, groups })
        if (local) {
          trunks.push({
            key: `trunk|${outbound.key}`,
            from: local,
            to: at,
            width: width(outbound, 0.8),
            direct: false,
            groups,
            rate: 0,
          })
        }
      }
      const from = at ?? local
      for (const flow of outbound.flows) {
        const to = countryCenter(flow.country)!
        const cGroup = countryGroup(flow.country)
        const flowGroups = [outGroup, cGroup, ...flow.apps.map(appGroup)]
        if (from) {
          flows.push({
            key: flow.key,
            from,
            to,
            width: width(flow, 0.55),
            direct,
            groups: flowGroups,
            rate: pulseRate(flow),
            via: !direct && at && local ? `trunk|${outbound.key}` : undefined,
          })
        }
        let target = targets.get(flow.country)
        if (!target) {
          target = {
            key: flow.country,
            at: to,
            label: countryName(flow.country, locale),
            groups: [],
            connections: 0,
            groupSet: new Set([cGroup]),
          }
          targets.set(flow.country, target)
        }
        target.connections += flow.connections
        target.groupSet.add(outGroup)
        for (const app of flow.apps) target.groupSet.add(appGroup(app))
      }
    }
    const points = [...targets.values()]
      .sort((a, b) => b.connections - a.connections)
      .map((target) => ({
        key: target.key,
        at: target.at,
        label: target.label,
        groups: [...target.groupSet],
        size: Math.min(6, 2 + Math.sqrt(target.connections) * 0.6),
      }))
    return { nodes, trunks, flows, targets: points, nodeAt }
  }, [map, local, locale])

  const rows = useMemo(() => (map.direct ? [...map.outbounds, map.direct] : map.outbounds), [map.outbounds, map.direct])
  const locatedConnections = rows.reduce((sum, item) => sum + item.connections, 0)

  const activeSelection = useMemo(() => {
    if (!selection) return null
    if (selection.kind === 'outbound') return rows.some((item) => item.key === selection.key) ? selection : null
    if (selection.kind === 'country') return map.regions.some((item) => item.country === selection.code) ? selection : null
    return map.apps.some((item) => item.key === selection.key) ? selection : null
  }, [selection, rows, map.regions, map.apps])

  const flyTo = (at?: LngLat) => {
    if (!at) return
    setFocus((current) => ({ at, id: (current?.id ?? 0) + 1 }))
  }

  const toggleSelect = (next: RouteSelection, focusCoord?: LngLat) => {
    setSelection((current) => {
      if (sameSelection(current, next)) return null
      if (focusCoord) flyTo(focusCoord)
      return next
    })
  }

  const focusForOutbound = (outbound: RouteOutbound) =>
    scene.nodeAt.get(outbound.key) ?? (outbound.flows[0] ? countryCenter(outbound.flows[0].country) : local)

  const activeCanvasHover: RouteSelection | null = hoveredCanvas
    ? hoveredCanvas.kind === 'node'
      ? { kind: 'outbound', key: hoveredCanvas.key }
      : hoveredCanvas.kind === 'target'
        ? { kind: 'country', code: hoveredCanvas.key }
        : null
    : null

  const activeItem = hoveredList ?? activeCanvasHover ?? activeSelection
  const highlight = activeItem ? selectionGroup(activeItem) : null

  const selectionLabel = activeSelection
    ? activeSelection.kind === 'outbound'
      ? (() => {
          const found = rows.find((item) => item.key === activeSelection.key)
          return found?.direct ? t('common:route.direct') : found?.name
        })()
      : activeSelection.kind === 'country'
        ? countryName(activeSelection.code, locale)
        : map.apps.find((item) => item.key === activeSelection.key)?.name ?? t('overview.selectedApp')
    : null

  const hoveredOutbound = hoveredCanvas?.kind === 'node' ? rows.find((item) => item.key === hoveredCanvas.key) : undefined
  const hoveredRegion = hoveredCanvas?.kind === 'target' ? map.regions.find((item) => item.country === hoveredCanvas.key) : undefined

  const shownOutbounds = expanded.outbounds ? rows : rows.slice(0, OUTBOUND_LIMIT)
  const shownRegions = expanded.regions ? map.regions : map.regions.slice(0, SECTION_LIMIT)
  const shownApps = expanded.apps ? map.apps : map.apps.slice(0, SECTION_LIMIT)
  const outboundColumnHeader = map.speed > 0 ? t('overview.panels.currentSpeed') : t('overview.panels.activeTraffic')

  const outboundsSection = rows.length > 0 ? (
    <Panel title={t('overview.panels.proxies')} note={outboundColumnHeader}>
      <div className="mt-2 -mx-2 space-y-0.5">
        {shownOutbounds.map((outbound) => {
          const item: RouteSelection = { kind: 'outbound', key: outbound.key }
          const direct = outbound.direct
          const share = locatedConnections > 0 ? outbound.connections / locatedConnections : 0
          const primaryValue = map.speed > 0
            ? <TweenedNumber key="speed" value={outbound.speed} format={formatSpeed} />
            : <TweenedNumber key="bytes" value={outbound.bytes} format={formatBytes} />
          const connText = t('overview.rows.connections', { count: outbound.connections })
          const regionsText = regionSummary(outbound, locale)
          const detail = map.speed > 0
            ? t('overview.rows.outboundDetailSpeed', { connections: connText, bytes: formatBytes(outbound.bytes), regions: regionsText })
            : t('overview.rows.outboundDetail', { connections: connText, regions: regionsText })
          return (
            <ShareRow
              key={outbound.key}
              leading={direct ? <span className="flex w-5 shrink-0 justify-center text-muted-foreground"><ArrowRight aria-hidden="true" className="size-4" /></span> : <CountryFlag name={outbound.name} code={outbound.country} decorative />}
              title={direct ? t('common:route.direct') : normalizeNodeLabel(outbound.name).name}
              value={primaryValue}
              detail={detail}
              share={share}
              barClass={direct ? 'bg-chart-neutral' : 'bg-brand'}
              active={sameSelection(activeItem, item)}
              selected={sameSelection(activeSelection, item)}
              onEnter={() => setHoveredList(item)}
              onLeave={() => setHoveredList(null)}
              onClick={() => toggleSelect(item, focusForOutbound(outbound))}
            />
          )
        })}
      </div>
      {rows.length > OUTBOUND_LIMIT && (
        <button
          type="button"
          onClick={() => setExpanded((current) => ({ ...current, outbounds: !current.outbounds }))}
          className="mt-1.5 cursor-pointer text-xs text-muted-foreground transition-colors hover:text-foreground"
        >
          {expanded.outbounds ? t('overview.rows.collapseNodes') : t('overview.rows.expandNodes', { count: rows.length - OUTBOUND_LIMIT })}
        </button>
      )}
    </Panel>
  ) : (
    <OutboundFallbackPanel outbounds={stats.outbounds ?? []} names={outboundNames} />
  )

  const regionsSection = (
    <Panel title={t('overview.panels.targetRegions')} note={map.regions.length > 0 ? t('overview.panels.regionCount', { count: map.regions.length }) : undefined}>
      {missingIp ? <GeoDownload placement="overview" /> : map.regions.length === 0 ? (
        <Empty>{map.unlocated > 0 ? t('overview.panels.unlocatedDetail', { count: map.unlocated }) : t('overview.panels.noLocatedRegions')}</Empty>
      ) : (
        <div className="mt-2 -mx-2 space-y-0.5">
          {shownRegions.map((region) => {
            const item: RouteSelection = { kind: 'country', code: region.country }
            const share = locatedConnections > 0 ? region.connections / locatedConnections : 0
            const trafficText = region.speed > 0
              ? <TweenedNumber key="speed" value={region.speed} format={formatSpeed} />
              : <TweenedNumber key="bytes" value={region.bytes} format={formatBytes} />
            return (
              <ShareRow
                key={region.country}
                leading={<CountryFlag code={region.country} decorative />}
                title={countryName(region.country, locale)}
                value={trafficText}
                detail={t('overview.rows.regionDetail', { connections: t('overview.rows.connections', { count: region.connections }), nodes: regionOutboundsSummary(region) })}
                share={share}
                active={sameSelection(activeItem, item)}
                selected={sameSelection(activeSelection, item)}
                onEnter={() => setHoveredList(item)}
                onLeave={() => setHoveredList(null)}
                onClick={() => toggleSelect(item, countryCenter(region.country))}
              />
            )
          })}
        </div>
      )}
      {map.regions.length > SECTION_LIMIT && (
        <button
          type="button"
          onClick={() => setExpanded((current) => ({ ...current, regions: !current.regions }))}
          className="mt-1.5 cursor-pointer text-xs text-muted-foreground transition-colors hover:text-foreground"
        >
          {expanded.regions ? t('overview.rows.collapseRegions') : t('overview.rows.expandRegions', { count: map.regions.length - SECTION_LIMIT })}
        </button>
      )}
      {map.regions.length > 0 && map.unlocated > 0 && (
        <p className="mt-2 text-xs text-muted-foreground">{t('overview.panels.unlocatedDetail', { count: map.unlocated })}</p>
      )}
    </Panel>
  )

  const fallbackApps = traffic.apps.slice(0, MAX_APPS)
  const fallbackAppPeak = fallbackApps[0]?.speed ?? 0

  const appsSection = map.apps.length > 0 ? (
    <Panel title={t('overview.panels.appTraffic')} note={t('overview.panels.appCount', { count: map.apps.length })}>
      <div className="mt-2 -mx-2 space-y-0.5">
        {shownApps.map((app) => {
          const item: RouteSelection = { kind: 'app', key: app.key }
          const share = map.connections > 0 ? app.connections / map.connections : 0
          const trafficText = app.speed > 0
            ? <TweenedNumber key="speed" value={app.speed} format={formatSpeed} />
            : <TweenedNumber key="bytes" value={app.bytes} format={formatBytes} />
          return (
            <ShareRow
              key={app.key}
              leading={<AppIcon path={app.path} identifier={app.identifier} name={app.name} className="size-5 shrink-0 rounded" />}
              title={app.name}
              value={t('overview.rows.connections', { count: app.connections })}
              detail={<>{trafficText} · {appSummary(app, locale)}</>}
              share={share}
              active={sameSelection(activeItem, item)}
              selected={sameSelection(activeSelection, item)}
              onEnter={() => setHoveredList(item)}
              onLeave={() => setHoveredList(null)}
              onClick={() => toggleSelect(item, app.countries[0] ? countryCenter(app.countries[0]) : undefined)}
            />
          )
        })}
      </div>
      {map.apps.length > SECTION_LIMIT && (
        <button
          type="button"
          onClick={() => setExpanded((current) => ({ ...current, apps: !current.apps }))}
          className="mt-1.5 cursor-pointer text-xs text-muted-foreground transition-colors hover:text-foreground"
        >
          {expanded.apps ? t('overview.rows.collapseApps') : t('overview.rows.expandApps', { count: map.apps.length - SECTION_LIMIT })}
        </button>
      )}
    </Panel>
  ) : (
    <Panel title={t('overview.panels.appTraffic')} note={t('overview.panels.currentSpeed')}>
      <div className="relative mt-3 space-y-2">
        {fallbackApps.map((app) => <AppFallbackRow key={app.key} app={app} peak={fallbackAppPeak} />)}
        {Array.from({ length: MAX_APPS - fallbackApps.length }, (_, index) => <AppFallbackRow key={`empty-${index}`} peak={0} />)}
        {fallbackApps.length === 0 && (
          <div className="absolute inset-0 flex items-center justify-center text-[13px] text-muted-foreground">{t('overview.panels.noTraffic')}</div>
        )}
      </div>
    </Panel>
  )

  const mapArea = (
    <div
      className={`relative min-w-0 ${view === 'globe' ? 'flex-1 h-[clamp(360px,calc(100vh-20rem),540px)]' : 'w-full'}`}
      style={view === 'flat' ? { aspectRatio: FLAT_ASPECT } : undefined}
    >
      <RouteCanvas
        view={view}
        local={local}
        localLabel={t('common:labels.thisDevice')}
        nodes={scene.nodes}
        targets={scene.targets}
        trunks={scene.trunks}
        flows={scene.flows}
        highlight={highlight}
        pulses={arrivals}
        serial={serial}
        zoom={view === 'flat' ? zoom : 1}
        autoSpin={activeSelection === null}
        focus={focus}
        onZoomChange={view === 'flat' ? setZoom : undefined}
        onHover={setHoveredCanvas}
        onSelect={(target) => {
          if (!target) return setSelection(null)
          if (target.kind === 'local') {
            setSelection(null)
            flyTo(local)
            return
          }
          if (target.kind === 'node') {
            const node = rows.find((item) => item.key === target.key)
            toggleSelect({ kind: 'outbound', key: target.key }, node ? focusForOutbound(node) : undefined)
            return
          }
          toggleSelect({ kind: 'country', code: target.key }, countryCenter(target.key))
        }}
      />

      {selectionLabel && <MapFocusBadge label={selectionLabel} onClear={() => setSelection(null)} />}

      <div className="absolute top-3 right-3 z-10">
        <Segmented
          label={t('overview.mapStyleAria')}
          value={view}
          options={views}
          onChange={(next) => {
            setView(next)
            setHoveredCanvas(null)
            setZoom(1)
            try { localStorage.setItem(MAP_VIEW_STORAGE_KEY, next) } catch { /* ignored */ }
          }}
        />
      </div>

      <div className="pointer-events-none absolute bottom-3 left-3 z-10 hidden flex-wrap items-center gap-x-3 gap-y-1 rounded-lg bg-background/75 px-2.5 py-1.5 text-[11px] text-muted-foreground backdrop-blur-sm ring-1 ring-border sm:flex">
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2 rounded-full bg-foreground ring-2 ring-brand/40" />
          {t('common:labels.thisDevice')}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-2 rounded-full border border-brand bg-background" />
          {t('overview.legend.proxyNode')}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="size-1.5 rounded-full bg-foreground/85" />
          {t('overview.legend.targetRegion')}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0.5 w-3 rounded-full bg-brand" />
          {t('common:route.proxy')}
        </span>
        <span className="inline-flex items-center gap-1.5">
          <span className="h-0 w-3 border-t border-dashed border-muted-foreground" />
          {t('common:route.direct')}
        </span>
      </div>

      {view === 'flat' && (
        <FlatMapZoomControls
          zoom={zoom}
          onZoomChange={setZoom}
          onReset={() => {
            setZoom(1)
            setSelection(null)
            flyTo(local ?? [0, 0])
          }}
        />
      )}

      {hoveredCanvas && (
        <MapTooltip hover={hoveredCanvas}>
          {hoveredCanvas.kind === 'local' && (
            <>
              <div className="mb-1 flex items-center gap-1.5 font-medium">
                {measuredCountry && <CountryFlag code={measuredCountry} decorative />}
                <span>{t('common:labels.thisDevice')}</span>
                {measuredCountry && (
                  <span className="text-xs font-normal text-muted-foreground">
                    {countryName(measuredCountry, locale)}
                    {primaryLocalStack?.city ? ` · ${primaryLocalStack.city}` : ''}
                  </span>
                )}
              </div>
              {primaryLocalStack?.publicIp && (
                <div className="whitespace-nowrap font-mono text-muted-foreground">
                  {primaryLocalStack.publicIp}
                  {primaryLocalStack.asn != null ? ` · AS${primaryLocalStack.asn}` : ''}
                  {primaryLocalStack.organization ? ` · ${primaryLocalStack.organization}` : ''}
                </div>
              )}
              <div className="whitespace-nowrap tabular-nums text-muted-foreground">
                {t('overview.tooltip.localSummary', {
                  connections: t('overview.rows.activeConnections', { count: map.connections }),
                  proxied: formatNumber(map.proxiedConnections, undefined, locale),
                  direct: formatNumber(map.directConnections, undefined, locale),
                })}
              </div>
              <div className="whitespace-nowrap tabular-nums text-muted-foreground">
                {t('overview.tooltip.localTraffic', {
                  speed: formatSpeed(map.speed),
                  bytes: formatBytes(map.bytes),
                })}
              </div>
            </>
          )}
          {hoveredCanvas.kind === 'node' && hoveredOutbound && (
            <>
              <div className="mb-1 flex items-center gap-1.5 font-medium">
                <CountryFlag name={hoveredOutbound.name} code={hoveredOutbound.country} decorative />
                <span className="truncate">{normalizeNodeLabel(hoveredOutbound.name).name}</span>
              </div>
              <div className="mb-1 whitespace-nowrap tabular-nums text-muted-foreground">
                {t('overview.tooltip.nodeSummary', {
                  connections: t('overview.rows.connections', { count: hoveredOutbound.connections }),
                  speed: formatSpeed(hoveredOutbound.speed),
                  bytes: formatBytes(hoveredOutbound.bytes),
                })}
              </div>
              {hoveredOutbound.flows.slice(0, 4).map((flow) => (
                <div key={flow.key} className="whitespace-nowrap tabular-nums text-muted-foreground">
                  {t('overview.tooltip.flowSummary', {
                    name: countryName(flow.country, locale),
                    connections: t('overview.rows.connections', { count: flow.connections }),
                    traffic: flow.speed > 0 ? formatSpeed(flow.speed) : formatBytes(flow.bytes),
                  })}
                </div>
              ))}
            </>
          )}
          {hoveredCanvas.kind === 'target' && hoveredRegion && (
            <>
              <div className="mb-1 flex items-center gap-1.5 font-medium">
                <CountryFlag code={hoveredRegion.country} decorative />
                <span>{countryName(hoveredRegion.country, locale)}</span>
              </div>
              {hoveredRegion.outbounds.slice(0, 4).map((item) => (
                <div key={item.key} className="whitespace-nowrap tabular-nums text-muted-foreground">
                  {t('overview.tooltip.flowSummary', {
                    name: item.name,
                    connections: t('overview.rows.connections', { count: item.connections }),
                    traffic: item.speed > 0 ? formatSpeed(item.speed) : formatBytes(item.bytes),
                  })}
                </div>
              ))}
            </>
          )}
        </MapTooltip>
      )}
    </div>
  )

  return (
    <div className="mx-auto flex w-full max-w-5xl flex-col gap-4">
      {error && (
        <div className="rounded-lg bg-destructive/10 px-4 py-2.5 text-[13px] text-destructive">{error}</div>
      )}

      {status?.phase === 'approval_required' && (
        <div className="flex justify-end">
          <Button variant="outline" size="sm" onClick={onRefresh} disabled={busy}>
            {t('overview.recheck')}
          </Button>
        </div>
      )}

      <section className="grid grid-cols-2 gap-4 lg:grid-cols-4 lg:gap-0 lg:divide-x lg:divide-border">
        <div className="min-w-0 lg:pr-5">
          <Metric
            inlineDetail
            label={t('common:direction.upload')}
            dot="bg-upload"
            value={<TweenedNumber value={stats.uploadSpeed} format={formatSpeed} />}
            detail={<Trans ns="shell" i18nKey="overview.metrics.total" components={{ value: <TweenedNumber value={stats.totalUploadBytes} format={formatBytes} /> }} />}
          />
        </div>
        <div className="min-w-0 lg:px-5">
          <Metric
            inlineDetail
            label={t('common:direction.download')}
            dot="bg-brand"
            value={<TweenedNumber value={stats.downloadSpeed} format={formatSpeed} />}
            detail={<Trans ns="shell" i18nKey="overview.metrics.total" components={{ value: <TweenedNumber value={stats.totalDownloadBytes} format={formatBytes} /> }} />}
          />
        </div>
        <div className="min-w-0 lg:px-5">
          <Metric
            inlineDetail
            label={t('overview.metrics.activeConnections')}
            value={formatNumber(map.connections, undefined, locale)}
            detail={
              map.connections > 0
                ? t('overview.metrics.proxyDirect', {
                    proxied: formatNumber(map.proxiedConnections, undefined, locale),
                    direct: formatNumber(map.directConnections, undefined, locale),
                  })
                : <Trans ns="shell" i18nKey="overview.metrics.totalProxied" components={{ count: <TweenedNumber value={stats.totalProxiedRequests} format={formatCount} /> }} />
            }
          />
        </div>
        <div className="min-w-0 lg:pl-5">
          <Metric
            inlineDetail
            label={t('overview.metrics.targetRegions')}
            value={missingIp ? '—' : formatNumber(map.regions.length, undefined, locale)}
            detail={
              missingIp ? t('overview.metrics.missingGeo') : map.regions.length > 0
                ? (() => {
                    const shown = map.regions.slice(0, 3).map((region) => countryName(region.country, locale)).join(t('overview.listSeparator'))
                    return map.regions.length > 3 ? t('overview.metrics.regionListShortMore', { items: shown }) : shown
                  })()
                : map.unlocated > 0
                  ? t('overview.metrics.unlocatedShort', { count: map.unlocated })
                  : t('overview.metrics.noRegions')
            }
          />
        </div>
      </section>

      <RateChart rates={traffic.rates} samples={traffic.samples} eventsSupported={status?.capabilities?.includes('runtimeEvents') ?? false} />

      {view === 'globe' ? (
        <>
          <div className="flex min-h-0 flex-col gap-6 lg:flex-row">
            {mapArea}
            <aside className="flex w-full shrink-0 flex-col gap-5 lg:max-h-[clamp(360px,calc(100vh-20rem),540px)] lg:w-80 lg:overflow-y-auto lg:pr-1">
              {outboundsSection}
              {regionsSection}
            </aside>
          </div>
          <div className="grid grid-cols-1 gap-6 border-t border-border pt-4 md:grid-cols-2">
            {appsSection}
            <RulePanel rules={stats.rules ?? []} />
          </div>
        </>
      ) : (
        <>
          {mapArea}
          <div className="grid grid-cols-1 gap-6 border-t border-border pt-4 md:grid-cols-2">
            {outboundsSection}
            {regionsSection}
            {appsSection}
            <RulePanel rules={stats.rules ?? []} />
          </div>
        </>
      )}
    </div>
  )
}
