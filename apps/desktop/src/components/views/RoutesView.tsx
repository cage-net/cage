import { GeoDownload } from '@/components/shared/GeoDownload'
import { useMemo, useState, type ReactNode } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { ArrowRight } from 'lucide-react'
import type { ConnectionSnapshot, Settings } from '@/types'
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
import { AppIcon } from '@/components/common/AppIcon'
import { CountryFlag } from '@/components/common/CountryFlag'
import { Metric } from '@/components/common/Metric'
import { TweenedNumber } from '@/components/common/TweenedNumber'
import { PageActions } from '@/components/layout/PageActions'
import { Segmented } from '@/components/ui/segmented'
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

interface RoutesViewProps {
  snapshot: ConnectionSnapshot
  settings: Settings
  localEgress?: EgressReport | null
  /** Region lookup data used in dev preview mode. */
  lookup?: RouteLookup
}

type RouteSelection =
  | { kind: 'outbound'; key: string }
  | { kind: 'country'; code: string }
  | { kind: 'app'; key: string }

/** Maximum number of related names shown per list entry. */
const MAX_SUMMARY = 3
/** Spread radius (in degrees) for multiple nodes in the same region. */
const NODE_SPREAD = 2.5
const SECTION_LIMIT = 5
const OUTBOUND_LIMIT = 6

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

export function RoutesView({ snapshot, settings, localEgress, lookup }: RoutesViewProps) {
  const { t } = useTranslation(['shell', 'common'])
  const locale = activeLocale()
  const views: { value: RouteCanvasView; label: string }[] = [
    { value: 'globe', label: t('overview.mapView.globe') },
    { value: 'flat', label: t('overview.mapView.flat') },
  ]
  const { map, arrivals, serial, missingIp } = useRouteMap(snapshot, settings, lookup)
  const [view, setView] = useState<RouteCanvasView>('globe')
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
    // Prefer keeping regions with more connections when labels overlap.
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
  const topOutbound = map.outbounds[0]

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

  const outboundsSection = (
    <section aria-label={t('overview.panels.nodes')}>
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="text-[13px] font-semibold text-foreground">{t('overview.panels.nodes')}</h3>
        <span className="text-xs text-muted-foreground">{outboundColumnHeader}</span>
      </div>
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
    </section>
  )

  const regionsSection = (
    <section aria-label={t('overview.panels.targetRegions')}>
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="text-[13px] font-semibold text-foreground">{t('overview.panels.targetRegions')}</h3>
        <span className="text-xs tabular-nums text-muted-foreground">{t('overview.panels.regionCount', { count: map.regions.length })}</span>
      </div>
      {map.regions.length === 0 ? (
        <p className="py-4 text-xs text-muted-foreground">{t('overview.panels.noLocatedRegions')}</p>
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
                value={t('overview.rows.connections', { count: region.connections })}
                detail={<>{trafficText} · {t('overview.rows.viaNodes', { nodes: regionOutboundsSummary(region) })}</>}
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
      {map.unlocated > 0 && <p className="mt-2.5 text-xs text-muted-foreground">{t('overview.panels.unlocatedDetail', { count: map.unlocated })}</p>}
    </section>
  )

  const appsSection = (
    <section aria-label={t('overview.panels.activeApps')}>
      <div className="flex items-baseline justify-between gap-3">
        <h3 className="text-[13px] font-semibold text-foreground">{t('overview.panels.activeApps')}</h3>
        <span className="text-xs tabular-nums text-muted-foreground">{t('overview.panels.appCount', { count: map.apps.length })}</span>
      </div>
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
    </section>
  )

  const emptyState = (
    <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-border/80 px-4 py-10 text-center">
      <p className="text-[13px] font-medium text-foreground">{t('overview.panels.noActiveConnections')}</p>
      <p className="mt-1 text-xs text-muted-foreground">{t('overview.panels.emptyRoutesHint')}</p>
    </div>
  )

  const mapArea = (
    <div
      className={`relative min-w-0 ${view === 'globe' ? 'flex-1 h-[clamp(380px,calc(100vh-15rem),700px)]' : 'w-full max-h-[460px]'}`}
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
    <div className="flex min-h-0 flex-col">
      <PageActions>
        <Segmented
          label={t('overview.mapStyleAria')}
          value={view}
          options={views}
          onChange={(next) => {
            setView(next)
            setHoveredCanvas(null)
            setZoom(1)
          }}
        />
      </PageActions>

      <div className="grid grid-cols-2 gap-4 border-b border-border pb-4 lg:grid-cols-4 lg:gap-0 lg:divide-x lg:divide-border">
        <div className="min-w-0 lg:pr-5">
          <Metric
            label={t('overview.metrics.activeConnections')}
            value={formatNumber(map.connections, undefined, locale)}
            detail={
              map.connections > 0
                ? t('overview.metrics.proxyDirect', {
                    proxied: formatNumber(map.proxiedConnections, undefined, locale),
                    direct: formatNumber(map.directConnections, undefined, locale),
                  })
                : t('overview.panels.noActiveConnections')
            }
          />
        </div>
        <div className="min-w-0 lg:px-5">
          <Metric
            label={t('overview.metrics.currentSpeed')}
            value={<TweenedNumber value={map.speed} format={formatSpeed} />}
            detail={
              map.speed > 0 ? (
                <>
                  ↑ <TweenedNumber key="upload" value={map.uploadSpeed} format={formatSpeed} /> · ↓{' '}
                  <TweenedNumber key="download" value={map.downloadSpeed} format={formatSpeed} />
                </>
              ) : map.bytes > 0 ? (
                <Trans ns="shell" i18nKey="overview.metrics.activeTraffic" components={{ value: <TweenedNumber key="bytes" value={map.bytes} format={formatBytes} /> }} />
              ) : (
                t('overview.metrics.noLiveTraffic')
              )
            }
          />
        </div>
        <div className="min-w-0 lg:px-5">
          <Metric
            label={t('overview.metrics.nodesInUse')}
            value={formatNumber(map.outbounds.length, undefined, locale)}
            detail={
              topOutbound
                ? map.direct
                  ? t('overview.metrics.primaryNodeWithDirect', { name: topOutbound.name })
                  : t('overview.metrics.primaryNode', { name: topOutbound.name })
                : map.direct
                  ? t('overview.metrics.directOnly')
                  : t('overview.metrics.noNodesInUse')
            }
          />
        </div>
        <div className="min-w-0 lg:pl-5">
          <Metric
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
      </div>

      {missingIp && <GeoDownload placement="routes" />}
      {view === 'globe' ? (
        <div className="flex min-h-0 flex-col gap-6 pt-4 lg:flex-row">
          {mapArea}
          <aside className="flex w-full shrink-0 flex-col gap-5 lg:max-h-[clamp(380px,calc(100vh-15rem),700px)] lg:w-76 lg:overflow-y-auto lg:pr-1 xl:w-80">
            {map.connections === 0 ? (
              emptyState
            ) : (
              <>
                {rows.length > 0 ? outboundsSection : map.unlocated > 0 && <p className="text-xs text-muted-foreground">{t('overview.panels.unlocatedDetail', { count: map.unlocated })}</p>}
                {rows.length > 0 && regionsSection}
                {map.apps.length > 0 && appsSection}
              </>
            )}
          </aside>
        </div>
      ) : (
        <div className="flex flex-col gap-5 pt-4">
          {mapArea}
          {map.connections === 0 ? (
            emptyState
          ) : (
            <div className="grid grid-cols-1 gap-6 border-t border-border pt-4 md:grid-cols-3">
              {rows.length > 0 ? outboundsSection : <section><h3 className="text-[13px] font-semibold text-foreground">{t('overview.panels.nodes')}</h3><p className="py-4 text-xs text-muted-foreground">{t('overview.panels.noLocatedNodes')}</p></section>}
              {regionsSection}
              {map.apps.length > 0 ? appsSection : <section><h3 className="text-[13px] font-semibold text-foreground">{t('overview.panels.activeApps')}</h3><p className="py-4 text-xs text-muted-foreground">{t('overview.panels.noActiveApps')}</p></section>}
            </div>
          )}
        </div>
      )}
    </div>
  )
}
