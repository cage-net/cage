import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { CountryFlag } from '@/components/common/CountryFlag'
import { FlatMapZoomControls, MapFocusBadge, MapTooltip } from '@/components/routes/FlatMapControls'
import {
  FLAT_ASPECT,
  RouteCanvas,
  type RouteCanvasFocus,
  type RouteCanvasHover,
  type RoutePoint,
} from '@/components/routes/RouteCanvas'
import { countryFromCode } from '@/lib/countries'
import type { DnsExitMapModel, DnsExitRegionNode } from '@/lib/dns-exit-map'
import { i18n } from '@/lib/i18n'
import type { LngLat } from '@/lib/route-map'

interface DnsExitMapProps {
  map: DnsExitMapModel
  geoSupported: boolean
  running: boolean
  stage?: string
  selectedCountry: string | null
  hoveredCountry: string | null
  focus: RouteCanvasFocus | null
  onSelectCountry: (country: string | null, at?: LngLat) => void
  onHoverCountry: (country: string | null) => void
  onClearSelection: () => void
  onResetView: (at: LngLat) => void
}

const countryName = (code: string) => countryFromCode(code)?.name ?? code
const regionGroup = (code: string) => `region:${code}`

function roleLabel(role: 'resolver' | 'observer' | 'unknown'): string {
  return i18n.t(`diagnostics:dnsExit.roles.${role}`)
}

function regionRoleSummary(region: DnsExitRegionNode): { text: string; accent: boolean } {
  if (region.hasResolver) return { text: roleLabel('resolver'), accent: true }
  if (region.observerOnly) return { text: roleLabel('observer'), accent: false }
  return { text: roleLabel('unknown'), accent: false }
}

function emptyNotice(map: DnsExitMapModel, geoSupported: boolean, running: boolean, stage?: string): string {
  if (running && map.totalResolvers === 0) {
    if (stage === 'dnsLeakCreating') return i18n.t('diagnostics:dnsExitMap.empty.creating')
    if (stage === 'dnsLeakResolving') return i18n.t('diagnostics:dnsExitMap.empty.resolving')
    return i18n.t('diagnostics:dnsExitMap.empty.collecting')
  }
  if (map.pendingLookups > 0) return i18n.t('diagnostics:dnsExitMap.empty.locating')
  if (map.totalResolvers === 0) return i18n.t('diagnostics:dnsExitMap.empty.none')
  if (!geoSupported) return i18n.t('diagnostics:dnsExitMap.empty.geoUnsupported')
  return i18n.t('diagnostics:dnsExitMap.empty.noCoords')
}

function summaryText(map: DnsExitMapModel, geoSupported: boolean, running: boolean): string {
  const accuracy = i18n.t('diagnostics:dnsExitMap.accuracy')
  if (map.locatedResolvers > 0) {
    const exits = i18n.t('diagnostics:dnsExitMap.exitsCount', { count: map.locatedResolvers })
    const regions = i18n.t('diagnostics:dnsExitMap.summary.regionsCount', { count: map.regions.length })
    if (map.unlocatedResolvers > 0) {
      return i18n.t('diagnostics:dnsExitMap.summary.locatedWithUnlocated', { accuracy, exits, regions, unlocated: map.unlocatedResolvers })
    }
    return i18n.t('diagnostics:dnsExitMap.summary.located', { accuracy, exits, regions })
  }
  if (map.pendingLookups > 0) return i18n.t('diagnostics:dnsExitMap.summary.locating', { accuracy })
  if (map.totalResolvers > 0) {
    if (!geoSupported) return i18n.t('diagnostics:dnsExitMap.summary.geoUnsupported', { accuracy })
    return i18n.t('diagnostics:dnsExitMap.summary.noLocatable', { accuracy })
  }
  return running ? i18n.t('diagnostics:dnsExitMap.summary.waiting', { accuracy }) : i18n.t('diagnostics:dnsExitMap.summary.noRecords', { accuracy })
}

export function DnsExitMap({
  map,
  geoSupported,
  running,
  stage,
  selectedCountry,
  hoveredCountry,
  focus,
  onSelectCountry,
  onHoverCountry,
  onClearSelection,
  onResetView,
}: DnsExitMapProps) {
  const { t, i18n: activeI18n } = useTranslation('diagnostics')
  const [zoom, setZoom] = useState(1)
  const [follow, setFollow] = useState(true)
  const [hoveredCanvas, setHoveredCanvas] = useState<RouteCanvasHover | null>(null)
  const [initialCenter] = useState<LngLat | undefined>(() => map.focusCenter ?? undefined)

  const nodes: RoutePoint[] = useMemo(
    () =>
      map.regions.map((region) => {
        const name = countryName(region.country)
        const label = region.resolvers.length > 1 ? `${name} · ${region.resolvers.length}` : name
        return {
          key: region.country,
          at: region.at,
          label,
          variant: region.hasResolver ? 'reached' : region.observerOnly ? 'candidate' : 'node',
          groups: [regionGroup(region.country)],
        }
      }),
    [map.regions, activeI18n.resolvedLanguage],
  )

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
    : hoveredCountry
      ? regionGroup(hoveredCountry)
      : selectedRegion
        ? regionGroup(selectedRegion.country)
        : null

  const focusLabel = selectedRegion
    ? t('dnsExitMap.focusExits', { name: countryName(selectedRegion.country), count: selectedRegion.resolvers.length })
    : null

  return (
    <div className="space-y-2">
      <div className="relative min-w-0 w-full max-h-[400px]" style={{ aspectRatio: FLAT_ASPECT }}>
        <RouteCanvas
          view="flat"
          localLabel=""
          initialCenter={initialCenter}
          autoCenter={follow && !selectedRegion ? map.focusCenter : null}
          ariaLabel={t('dnsExitMap.ariaLabel')}
          nodes={nodes}
          targets={[]}
          trunks={[]}
          flows={[]}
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
              {emptyNotice(map, geoSupported, running, stage)}
            </div>
          )
        )}

        <div className="pointer-events-none absolute bottom-3 left-3 z-10 hidden flex-wrap items-center gap-x-3 gap-y-1 rounded-lg bg-background/75 px-2.5 py-1.5 text-[11px] text-muted-foreground backdrop-blur-sm ring-1 ring-border sm:flex">
          <span className="inline-flex items-center gap-1.5">
            <span className="size-2 rounded-full bg-brand ring-2 ring-brand/30" />
            {t('dnsExit.roles.resolver')}
          </span>
          {map.hasObserver && (
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full border border-dashed border-muted-foreground bg-background" />
              {t('dnsExit.roles.observer')}
            </span>
          )}
          {map.hasUnknown && (
            <span className="inline-flex items-center gap-1.5">
              <span className="size-2 rounded-full border border-brand bg-background" />
              {t('dnsExit.roles.unknown')}
            </span>
          )}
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

        {hoveredCanvas && hoveredRegion && (() => {
          const badge = regionRoleSummary(hoveredRegion)
          const mixedRoles = new Set(hoveredRegion.resolvers.map((item) => item.role)).size > 1
          return (
            <MapTooltip hover={hoveredCanvas} className="max-w-72">
              <div className="mb-1 flex items-center justify-between gap-2 font-medium">
                <span className="flex min-w-0 items-center gap-1.5">
                  <CountryFlag code={hoveredRegion.country} decorative />
                  <span className="truncate">{countryName(hoveredRegion.country)}</span>
                </span>
                <span className={`shrink-0 text-[11px] font-normal ${badge.accent ? 'text-brand' : 'text-muted-foreground'}`}>
                  {badge.text}
                </span>
              </div>
              <div className="mb-1.5 text-[11px] text-muted-foreground">
                {t('dnsExitMap.tooltipMeta', {
                  exits: t('dnsExitMap.exitsCount', { count: hoveredRegion.resolvers.length }),
                  queries: t('dnsExitMap.queriesCount', { count: hoveredRegion.totalCount }),
                })}
              </div>
              <div className="space-y-1.5">
                {hoveredRegion.resolvers.slice(0, 4).map((item, index) => {
                  const provider = item.operator ?? item.org
                  return (
                    <div key={`${item.ip}-${index}`} className="text-[11px] leading-snug">
                      <div className="flex items-baseline justify-between gap-3 tabular-nums">
                        <span className="font-mono text-foreground">{item.ip}</span>
                        <span className="shrink-0 text-muted-foreground">
                          {mixedRoles ? `${roleLabel(item.role)} · ` : ''}
                          {t('dnsExit.hitCount', { count: item.count })}
                        </span>
                      </div>
                      {(provider || item.asn) && (
                        <div className="truncate text-muted-foreground">
                          {item.asn ? `AS${item.asn}` : ''}
                          {item.asn && provider ? ' · ' : ''}
                          {provider ?? ''}
                        </div>
                      )}
                      {item.ecs && (
                        <div className="truncate font-mono text-muted-foreground">
                          ECS {item.ecs}
                        </div>
                      )}
                    </div>
                  )
                })}
                {hoveredRegion.resolvers.length > 4 && (
                  <div className="text-[11px] text-muted-foreground">
                    {t('dnsExitMap.moreExits', { count: hoveredRegion.resolvers.length - 4 })}
                  </div>
                )}
              </div>
            </MapTooltip>
          )
        })()}
      </div>

      <p className="text-xs text-muted-foreground">{summaryText(map, geoSupported, running)}</p>
    </div>
  )
}
