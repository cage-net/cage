import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { CountryFlag } from '@/components/common/CountryFlag'
import { FlatMapZoomControls, MapFocusBadge, MapTooltip } from '@/components/routes/FlatMapControls'
import {
  FLAT_ASPECT,
  RouteCanvas,
  type RouteCanvasFocus,
  type RouteCanvasHover,
  type RouteLine,
  type RoutePoint,
} from '@/components/routes/RouteCanvas'
import { countryFromCode } from '@/lib/countries'
import type { LngLat } from '@/lib/route-map'
import { formatHopRanges, type TracerouteMapModel, type TracerouteRegionNode } from '@/lib/traceroute-map'

interface TracerouteMapProps {
  map: TracerouteMapModel
  geoSupported: boolean
  running: boolean
  selectedCountry: string | null
  selectedTtl: number | null
  hoveredTtl: number | null
  focus: RouteCanvasFocus | null
  onSelectCountry: (country: string | null, at?: LngLat) => void
  onHoverCountry: (country: string | null) => void
  onClearSelection: () => void
  onResetView: (at: LngLat) => void
}

const countryName = (code: string) => countryFromCode(code)?.name ?? code
const regionGroup = (code: string) => `region:${code}`
const ttlGroup = (ttl: number) => `ttl:${ttl}`

function formatRttRange(rtts: number[], upperBound: boolean): string {
  if (rtts.length === 0) return '—'
  const min = Math.min(...rtts)
  const max = Math.max(...rtts)
  const prefix = upperBound ? '< ' : ''
  if (Math.abs(max - min) < 0.05) return `${prefix}${min.toFixed(1)} ms`
  return `${prefix}${min.toFixed(1)}–${max.toFixed(1)} ms`
}

function nodePriority(region: TracerouteRegionNode): number {
  if (region.reached) return 0
  if (region.order === 1) return 1
  if (!region.candidateOnly) return 2
  return 3
}

function emptyNotice(t: TFunction<'diagnostics'>, map: TracerouteMapModel, geoSupported: boolean, running: boolean): string {
  if (!geoSupported) return t('tracerouteMap.empty.geoUnsupported')
  if (running) return t(map.totalHops === 0 ? 'tracerouteMap.empty.tracingStart' : 'tracerouteMap.empty.tracingNoneYet')
  if (map.pendingLookups > 0) return t('tracerouteMap.empty.locating')
  if (map.unknownHops > 0) return t('tracerouteMap.empty.noCoords')
  return t('tracerouteMap.empty.allLanOrTimeout')
}

function summaryText(t: TFunction<'diagnostics'>, map: TracerouteMapModel, geoSupported: boolean, running: boolean): string {
  const accuracy = t('dnsExitMap.accuracy')
  if (!geoSupported) return t('tracerouteMap.summary.geoUnsupported', { accuracy })
  if (map.locatedHops > 0) {
    const unlocated = map.lanHops + map.unknownHops + map.timeoutHops
    const hops = t('tracerouteMap.summary.hopsCount', { count: map.locatedHops })
    const regions = t('dnsExitMap.summary.regionsCount', { count: map.regions.length })
    return unlocated > 0
      ? t('tracerouteMap.summary.locatedWithUnlocated', { accuracy, hops, regions, unlocated })
      : t('tracerouteMap.summary.located', { accuracy, hops, regions })
  }
  if (map.pendingLookups > 0) return t('tracerouteMap.summary.locating', { accuracy })
  if (map.totalHops > 0) return t('tracerouteMap.summary.noLocatable', { accuracy })
  return t(running ? 'tracerouteMap.summary.waiting' : 'tracerouteMap.summary.noRecords', { accuracy })
}

export function TracerouteMap({
  map,
  geoSupported,
  running,
  selectedCountry,
  selectedTtl,
  hoveredTtl,
  focus,
  onSelectCountry,
  onHoverCountry,
  onClearSelection,
  onResetView,
}: TracerouteMapProps) {
  const { t, i18n } = useTranslation('diagnostics')
  const [zoom, setZoom] = useState(1)
  const [follow, setFollow] = useState(true)
  const [hoveredCanvas, setHoveredCanvas] = useState<RouteCanvasHover | null>(null)
  const [initialCenter] = useState<LngLat | undefined>(() => map.focusCenter ?? undefined)

  const scene = useMemo(() => {
    const orderedRegions = [...map.regions].sort((a, b) => nodePriority(a) - nodePriority(b) || a.order - b.order)
    const nodes: RoutePoint[] = orderedRegions.map((region) => {
      const range = formatHopRanges(region.ttls)
      const name = countryName(region.country)
      const label = region.candidateOnly
        ? t('tracerouteMap.nodeCandidate', { name, range })
        : `${name} ${range}`
      return {
        key: region.country,
        at: region.at,
        label,
        variant: region.reached ? 'reached' : region.candidateOnly ? 'candidate' : 'node',
        groups: [regionGroup(region.country), ...region.ttls.map(ttlGroup)],
      }
    })
    const flows: RouteLine[] = map.segments.map((segment) => ({
      key: segment.key,
      from: segment.fromAt,
      to: segment.toAt,
      width: 1.5,
      direct: segment.dashed,
      dashed: segment.dashed,
      muted: segment.dashed,
      arrow: true,
      curveSign: segment.curveSign,
      groups: [regionGroup(segment.from), regionGroup(segment.to), ...segment.ttls.map(ttlGroup)],
      rate: running ? (segment.dashed ? 0.2 : 0.45) : 0,
    }))
    return { nodes, flows }
  }, [map.regions, map.segments, running, t, i18n.language])

  const selectedRegion = useMemo(
    () => (selectedCountry ? map.regions.find((region) => region.country === selectedCountry) ?? null : null),
    [map.regions, selectedCountry],
  )
  const hoveredRegion = useMemo(
    () => (hoveredCanvas ? map.regions.find((region) => region.country === hoveredCanvas.key) ?? null : null),
    [map.regions, hoveredCanvas],
  )

  const highlight = hoveredCanvas
    ? regionGroup(hoveredCanvas.key)
    : hoveredTtl !== null
      ? ttlGroup(hoveredTtl)
      : selectedTtl !== null
        ? ttlGroup(selectedTtl)
        : selectedRegion
          ? regionGroup(selectedRegion.country)
          : null

  const focusLabel = selectedRegion
    ? t('tracerouteMap.focusRegion', { name: countryName(selectedRegion.country), range: formatHopRanges(selectedRegion.ttls) })
    : selectedTtl !== null
      ? t('tracerouteMap.focusHopCandidate', { ttl: selectedTtl })
      : null

  return (
    <div className="space-y-2">
      <div className="@container relative min-w-0 w-full max-h-[400px]" style={{ aspectRatio: FLAT_ASPECT }}>
        <RouteCanvas
          view="flat"
          localLabel=""
          initialCenter={initialCenter}
          autoCenter={follow && !selectedRegion && selectedTtl === null ? map.focusCenter : null}
          ariaLabel={t('tracerouteMap.ariaLabel')}
          nodes={scene.nodes}
          targets={[]}
          trunks={[]}
          flows={scene.flows}
          highlight={highlight}
          pulses={[]}
          serial={0}
          zoom={zoom}
          autoSpin={false}
          focus={focus}
          onZoomChange={(next) => {
            setFollow(false)
            setZoom(next)
          }}
          onInteract={() => setFollow(false)}
          onHover={(target) => {
            setHoveredCanvas(target)
            onHoverCountry(target ? target.key : null)
          }}
          onSelect={(target) => {
            setFollow(false)
            if (!target) {
              onClearSelection()
              return
            }
            const region = map.regions.find((item) => item.country === target.key)
            onSelectCountry(target.key, region?.at)
          }}
        />

        {focusLabel ? (
          <MapFocusBadge label={focusLabel} onClear={onClearSelection} />
        ) : (
          map.regions.length === 0 && (
            <div className="pointer-events-none absolute top-3 left-3 z-10 rounded-lg bg-background/80 px-2.5 py-1 text-xs text-muted-foreground backdrop-blur-sm ring-1 ring-border">
              {emptyNotice(t, map, geoSupported, running)}
            </div>
          )
        )}

        <div className="pointer-events-none absolute bottom-3 left-3 z-10 hidden flex-wrap items-center gap-x-3 gap-y-1 rounded-lg bg-background/75 px-2.5 py-1.5 text-[11px] text-muted-foreground backdrop-blur-sm ring-1 ring-border @lg:flex">
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full border border-brand bg-background" />
            {t('tracerouteMap.legendTransit')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-brand ring-2 ring-brand/30" />
            {t('tracerouteMap.legendReached')}
          </span>
          {map.hasCandidate && (
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full border border-dashed border-muted-foreground bg-background" />
              {t('tracerouteMap.legendCandidate')}
            </span>
          )}
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0.5 w-3 rounded-full bg-brand" />
            {t('tracerouteMap.legendConsecutive')}
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="h-0 w-3 border-t border-dashed border-muted-foreground" />
            {t('tracerouteMap.legendGap')}
          </span>
        </div>

        <FlatMapZoomControls
          zoom={zoom}
          onZoomChange={(next) => {
            setFollow(false)
            setZoom(next)
          }}
          onReset={() => {
            setZoom(1)
            setFollow(true)
            onResetView(map.focusCenter ?? [0, 0])
          }}
        />

        {hoveredCanvas && hoveredRegion && (
          <MapTooltip hover={hoveredCanvas} className="max-w-72">
            <div className="mb-1 flex items-center justify-between gap-2 font-medium">
              <span className="flex min-w-0 items-center gap-1.5">
                <CountryFlag code={hoveredRegion.country} decorative />
                <span className="truncate">{countryName(hoveredRegion.country)}</span>
              </span>
              {hoveredRegion.reached ? (
                <span className="shrink-0 text-[11px] font-normal text-brand">{t('tracerouteMap.legendReached')}</span>
              ) : hoveredRegion.candidateOnly ? (
                <span className="shrink-0 text-[11px] font-normal text-muted-foreground">{t('tracerouteMap.legendCandidate')}</span>
              ) : null}
            </div>
            <div className="mb-1.5 text-[11px] text-muted-foreground">
              {t('tracerouteMap.tooltipCentroid')} ·{' '}
              {hoveredRegion.confirmedTtls.length > 0 && hoveredRegion.candidateTtls.length > 0
                ? t('tracerouteMap.tooltipConfirmedAndCandidate', { confirmed: formatHopRanges(hoveredRegion.confirmedTtls), candidate: formatHopRanges(hoveredRegion.candidateTtls) })
                : hoveredRegion.candidateOnly
                  ? t('tracerouteMap.tooltipCandidateOnly', { candidate: formatHopRanges(hoveredRegion.candidateTtls) })
                  : t('tracerouteMap.tooltipConfirmedOnly', { confirmed: formatHopRanges(hoveredRegion.confirmedTtls) })}
            </div>
            <div className="space-y-1">
              {hoveredRegion.ips.slice(0, 4).map((item) => (
                <div key={item.ip} className="text-[11px] leading-snug">
                  <div className="flex items-baseline justify-between gap-3 tabular-nums">
                    <span className="font-mono text-foreground">{item.ip}</span>
                    <span className="shrink-0 text-muted-foreground">{formatRttRange(item.rtts, item.upperBound)}</span>
                  </div>
                  {(item.asn || item.organization) && (
                    <div className="truncate text-muted-foreground">
                      {item.asn ? `AS${item.asn}` : ''}
                      {item.asn && item.organization ? ' · ' : ''}
                      {item.organization ?? ''}
                    </div>
                  )}
                </div>
              ))}
              {hoveredRegion.ips.length > 4 && (
                <div className="text-[11px] text-muted-foreground">{t('tracerouteMap.moreAddresses', { count: hoveredRegion.ips.length - 4 })}</div>
              )}
            </div>
          </MapTooltip>
        )}
      </div>

      <p className="text-xs text-muted-foreground">{summaryText(t, map, geoSupported, running)}</p>
    </div>
  )
}
