import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, ChevronRight } from 'lucide-react'
import { CountryFlag } from '@/components/common/CountryFlag'
import { IP } from '@/components/common/IP'
import type { RouteCanvasFocus } from '@/components/routes/RouteCanvas'
import { Badge } from '@/components/ui/badge'
import { countryFromCode } from '@/lib/countries'
import { useDnsExitMap } from '@/lib/dns-exit-map'
import { computeDnsExitModel, type DnsExitBadgeTone } from '@/lib/dns-exit-visual'
import { mockDiagnosticIpInfo } from '@/lib/mock/mock-diagnostics'
import type { DnsExitReport } from '@/lib/network-diagnostics'
import { countryCenter, type LngLat } from '@/lib/route-map'
import { cn } from '@/lib/utils'
import { DnsExitMap } from './DnsExitMap'

const badgeToneClasses: Record<DnsExitBadgeTone, string> = {
  running: 'border-brand/35 bg-brand/10 text-brand',
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
  info: 'border-brand/35 bg-brand/10 text-brand',
  warn: 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400',
  fail: 'border-destructive/35 bg-destructive/10 text-destructive',
  neutral: 'border-border bg-muted/50 text-muted-foreground',
}

export function DnsExitDiagnosticResult({
  report,
  running,
  stage,
}: {
  report: DnsExitReport
  running: boolean
  stage?: string
}) {
  const { t, i18n } = useTranslation('diagnostics')
  const { map, geoSupported } = useDnsExitMap(report.resolvers, mockDiagnosticIpInfo)
  const [selectedCountry, setSelectedCountry] = useState<string | null>(null)
  const [hoveredFromMap, setHoveredFromMap] = useState<string | null>(null)
  const [hoveredFromList, setHoveredFromList] = useState<string | null>(null)
  const [focus, setFocus] = useState<RouteCanvasFocus | null>(null)

  const model = useMemo(
    () => computeDnsExitModel(report, map, running, stage),
    [report, map, running, stage, i18n.resolvedLanguage],
  )

  const activeCountry = hoveredFromMap ?? hoveredFromList ?? selectedCountry
  const flyTo = (at?: LngLat) => {
    if (!at) return
    setFocus((current) => ({ at, id: (current?.id ?? 0) + 1 }))
  }

  return (
    <div className="space-y-4">
      {/* Summary verdict + three-stage progress card */}
      <div className="space-y-4 rounded-xl border border-border p-5">
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1">
            <h3 className="text-xl font-semibold tracking-tight text-foreground">
              {model.headline}
            </h3>
            <p className="text-xs text-muted-foreground">{model.subtitle}</p>
          </div>
          <Badge variant="outline" className={cn('shrink-0 font-normal', badgeToneClasses[model.badgeTone])}>
            {model.badgeText}
          </Badge>
        </div>

        {/* Three-stage progress pills */}
        <div className="space-y-2">
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-muted">
            <div
              className={cn(
                'h-full rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none',
                running ? 'bg-brand' : model.ecsCount > 0 ? 'bg-amber-500/80' : 'bg-emerald-500/80',
              )}
              style={{ width: `${model.progressPercent}%` }}
            />
          </div>
          <div className="grid grid-cols-3 gap-3 text-xs">
            {model.steps.map((step) => (
              <div key={step.key} className="min-w-0 space-y-0.5">
                <div className="flex items-center gap-1.5">
                  {step.status === 'done' ? (
                    <span className="flex size-4 shrink-0 items-center justify-center rounded-full bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
                      <Check className="size-2.5" />
                    </span>
                  ) : step.status === 'active' ? (
                    <span className="relative flex size-4 shrink-0 items-center justify-center">
                      <span className="absolute inline-flex size-full rounded-full bg-brand/35 animate-ping motion-reduce:animate-none" />
                      <span className="relative size-1.5 rounded-full bg-brand" />
                    </span>
                  ) : (
                    <span className="size-2 shrink-0 rounded-full bg-muted-foreground/30" />
                  )}
                  <span
                    className={cn(
                      'whitespace-nowrap',
                      step.status === 'pending' ? 'text-muted-foreground/70' : 'text-foreground',
                    )}
                  >
                    {step.label}
                  </span>
                </div>
                <div className="truncate pl-5.5 font-mono text-[11px] tabular-nums text-muted-foreground">
                  {step.detail}
                </div>
              </div>
            ))}
          </div>
        </div>

        {report.issue && (
          <p
            role="status"
            className="rounded-lg border border-amber-500/25 bg-amber-500/5 px-3 py-2 text-xs leading-relaxed text-amber-800 dark:text-amber-300"
          >
            {t(`dnsExit.issues.${report.issue}`)}
          </p>
        )}
      </div>

      {/* Flat map of egress distribution */}
      {(running || report.resolvers.length > 0) && (
        <DnsExitMap
          map={map}
          geoSupported={geoSupported}
          running={running}
          stage={stage}
          selectedCountry={selectedCountry}
          hoveredCountry={hoveredFromList}
          focus={focus}
          onSelectCountry={(country, at) => {
            if (!country) return setSelectedCountry(null)
            setSelectedCountry((current) => {
              if (current === country) return null
              flyTo(at)
              return country
            })
          }}
          onHoverCountry={setHoveredFromMap}
          onClearSelection={() => setSelectedCountry(null)}
          onResetView={(at) => {
            setSelectedCountry(null)
            flyTo(at)
          }}
        />
      )}

      {/* Resolver egress share bar list (bi-directionally linked with the map) */}
      {model.resolverBars.length > 0 ? (
        <div className="overflow-hidden rounded-xl border border-border">
          <div className="flex items-center justify-between gap-2 border-b border-border bg-muted/25 px-4 py-2 text-xs text-muted-foreground">
            <span className="font-medium text-foreground">{t('dnsExit.distributionTitle')}</span>
            <span className="tabular-nums">{t('dnsExit.totalHits', { count: model.totalHits })}</span>
          </div>
          <div className="divide-y divide-border/70">
            {model.resolverBars.map((item) => {
              const { resolver, countryCode, index } = item
              const country = countryCode ? countryFromCode(countryCode) : undefined
              const rowSelected = countryCode !== null && selectedCountry === countryCode
              const rowHighlighted =
                rowSelected || (countryCode !== null && activeCountry === countryCode)
              const provider = resolver.operator ?? resolver.org

              return (
                <div
                  key={`${resolver.ip}-${index}`}
                  onMouseEnter={() => {
                    if (countryCode) setHoveredFromList(countryCode)
                  }}
                  onMouseLeave={() => {
                    if (countryCode) {
                      setHoveredFromList((current) => (current === countryCode ? null : current))
                    }
                  }}
                  onClick={() => {
                    if (!countryCode || window.getSelection()?.toString()) return
                    setSelectedCountry((current) => {
                      if (current === countryCode) return null
                      flyTo(countryCenter(countryCode))
                      return countryCode
                    })
                  }}
                  className={cn(
                    'flex flex-col gap-2 px-4 py-3 text-xs transition-colors sm:flex-row sm:items-center sm:justify-between sm:gap-4',
                    countryCode && 'cursor-pointer',
                    item.isObserver && 'opacity-75',
                    rowSelected
                      ? 'bg-muted/70'
                      : rowHighlighted
                        ? 'bg-muted/45'
                        : countryCode
                          ? 'hover:bg-muted/30'
                          : '',
                  )}
                >
                  <div className="min-w-0 flex-1 space-y-1">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                      {country ? (
                        <CountryFlag code={country.code} decorative />
                      ) : null}
                      <IP value={resolver.ip} className="break-all font-mono font-medium text-foreground" />
                      {item.isObserver ? (
                        <span className="rounded border border-border px-1.5 py-0.25 text-[10px] text-muted-foreground">
                          {t('dnsExit.roles.observer')}
                        </span>
                      ) : resolver.role === 'unknown' ? (
                        <span className="rounded border border-border px-1.5 py-0.25 text-[10px] text-muted-foreground">
                          {t('dnsExit.roles.unknown')}
                        </span>
                      ) : null}
                      {resolver.ecs && (
                        <span className="rounded border border-amber-500/35 bg-amber-500/10 px-1.5 py-0.25 font-mono text-[10px] text-amber-700 dark:text-amber-300">
                          ECS {resolver.ecs}
                        </span>
                      )}
                    </div>
                    <div className="flex flex-wrap items-center gap-x-2.5 gap-y-0.5 text-[11px] text-muted-foreground">
                      <span>{country ? country.name : resolver.country || t('dnsExit.unknownRegion')}</span>
                      {provider && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="truncate">{provider}</span>
                        </>
                      )}
                      {resolver.asn && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono">AS{resolver.asn}</span>
                        </>
                      )}
                    </div>
                  </div>

                  {/* Query share bar */}
                  <div className="flex shrink-0 items-center gap-3 sm:w-44">
                    <div className="h-2 flex-1 overflow-hidden rounded-full bg-muted">
                      <div
                        className={cn(
                          'h-full rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none',
                          item.isObserver
                            ? 'bg-muted-foreground/45'
                            : resolver.ecs
                              ? 'bg-amber-500/80'
                              : 'bg-brand/80',
                        )}
                        style={{ width: `${item.barPercent}%` }}
                      />
                    </div>
                    <div className="w-16 shrink-0 text-right font-mono tabular-nums">
                      <span className="text-foreground">{t('dnsExit.hitCount', { count: resolver.count })}</span>
                      <span className="ml-1 text-[10px] text-muted-foreground">
                        {Math.round(item.sharePercent)}%
                      </span>
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      ) : (
        !running && !report.issue && <p className="text-xs text-muted-foreground">{t('dnsExit.empty')}</p>
      )}

      {report.truncated && <p className="text-xs text-muted-foreground">{t('dnsExit.truncated')}</p>}

      {report.queries.length > 0 && (
        <details className="group text-xs">
          <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-muted-foreground transition-colors hover:text-foreground [&::-webkit-details-marker]:hidden">
            <ChevronRight className="size-3.5 transition-transform duration-150 group-open:rotate-90 motion-reduce:transition-none" />
            <span>{t('dnsExit.queryDetails', { count: report.queries.length })}</span>
          </summary>
          <div className="mt-3 overflow-x-auto">
            <table className="w-full text-left tabular-nums">
              <thead className="text-muted-foreground">
                <tr>
                  {[
                    t('dnsExit.queryColumns.domain'),
                    t('dnsExit.queryColumns.type'),
                    t('dnsExit.queryColumns.result'),
                    t('dnsExit.queryColumns.duration'),
                  ].map((label) => (
                    <th key={label} className="px-3 py-2 font-normal">
                      {label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {report.queries.map((query) => (
                  <tr key={query.hostname} className="border-t border-border">
                    <td className="break-all px-3 py-2.5 font-mono">{query.hostname}</td>
                    <td className="whitespace-nowrap px-3 py-2.5">{query.recordType}</td>
                    <td className="whitespace-nowrap px-3 py-2.5">{query.error ?? t('dnsExit.queryResolved')}</td>
                    <td className="whitespace-nowrap px-3 py-2.5 font-mono">
                      {query.elapsedMs.toFixed(1)} ms
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}

      <p className="text-xs leading-relaxed text-muted-foreground">
        {t('dnsExit.footnote')}
      </p>
    </div>
  )
}
