import { useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { ChevronRight } from 'lucide-react'
import { Metric } from '@/components/common/Metric'
import { TelemetryFooter, TelemetryNotices } from '@/components/common/TelemetryNotices'
import { TrendChart } from '@/components/common/TrendChart'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { usePolledQuery } from '@/hooks/use-polled-query'
import { useRuntimeEvents } from '@/hooks/use-runtime-events'
import {
  dnsCacheRate,
  dnsFailureRate,
  dnsTrendSegments,
  type DnsKey,
  type DnsQualityPoint,
  type DnsQualityRow,
  type DnsQualitySnapshot,
} from '@/lib/dns-quality'
import { formatMs, formatNumber, formatPercent } from '@/lib/format'
import { dnsQualityCall } from '@/lib/mock/mock-quality'

const id = (key: DnsKey) => JSON.stringify(key)

function dnsOtherResults(t: TFunction<['dns', 'common']>, stats: DnsQualityRow['stats']) {
  const parts = [
    stats.serverErrors > 0 && t('quality.otherServerErrors', { count: stats.serverErrors }),
    stats.refused > 0 && t('quality.otherRefused', { count: stats.refused }),
    stats.invalidResponses > 0 && t('quality.otherInvalid', { count: stats.invalidResponses }),
    stats.cancelled > 0 && t('quality.otherCancelled', { count: stats.cancelled }),
    stats.networkUnavailable > 0 && t('quality.otherNetworkUnavailable', { count: stats.networkUnavailable }),
  ].filter(Boolean) as string[]
  return parts.length ? parts.join(' · ') : '—'
}

function weightedAverage(rows: readonly DnsQualityRow[], pick: (row: DnsQualityRow) => number | null): number | null {
  let sum = 0
  let weight = 0
  for (const row of rows) {
    const value = pick(row)
    if (value === null || row.stats.latencyCount <= 0) continue
    sum += value * row.stats.latencyCount
    weight += row.stats.latencyCount
  }
  return weight > 0 ? sum / weight : null
}

function DnsTrend({
  snapshot,
  label,
  value,
  format,
  colorClass,
  hoverTime,
  onHoverTimeChange,
  events,
}: {
  events: import('@/lib/runtime-events').RuntimeEvent[]
  snapshot: DnsQualitySnapshot
  label: string
  value: (point: DnsQualityPoint) => number | null
  format: (value: number) => string
  colorClass: string
  hoverTime: number | null
  onHoverTimeChange: (time: number | null) => void
}) {
  const { t } = useTranslation(['dns', 'common'])
  const segments = dnsTrendSegments(snapshot.history, snapshot.resolutionMs, value)
  const maximum = Math.max(0, ...segments.flat().map((point) => point.value))
  return (
    <TrendChart
      label={label}
      summary={segments.length ? t('quality.peak', { value: format(maximum) }) : t('common:labels.noSamples')}
      segments={segments}
      since={snapshot.since}
      until={snapshot.until}
      events={events}
      formatValue={format}
      hoverTime={hoverTime}
      onHoverTimeChange={onHoverTimeChange}
      colorClass={colorClass}
    />
  )
}

function DnsResolverDetail({
  hours,
  selected,
  fallbackRow,
}: {
  hours: string
  selected: DnsKey
  fallbackRow: DnsQualityRow | null
}) {
  const { t } = useTranslation(['dns', 'common'])
  const [hoverTime, setHoverTime] = useState<number | null>(null)
  const { data: detail, error } = usePolledQuery<DnsQualitySnapshot>({
    queryKey: JSON.stringify(['dns-detail', hours, selected]),
    enabled: !!dnsQualityCall,
    fallbackError: t('quality.detailLoadError'),
    fetcher: () =>
      dnsQualityCall!({
        hours: Number(hours),
        resolverId: selected.identity.resolverId,
        revision: selected.identity.revision,
        network: selected.network ?? '',
      }),
  })
  const runtimeEvents = useRuntimeEvents(detail?.since, detail?.until)
  const row = detail?.rows.find((item) => item.key.kind === 'attempt') ?? fallbackRow

  const extraItems = row
    ? ([
        [t('quality.timeouts'), row.stats.timeouts],
        [t('quality.transportErrors'), row.stats.transportErrors],
        [t('quality.serverErrors'), row.stats.serverErrors],
        [t('quality.refused'), row.stats.refused],
        [t('quality.invalidResponses'), row.stats.invalidResponses],
        [t('quality.cancelled'), row.stats.cancelled],
        [t('quality.networkUnavailable'), row.stats.networkUnavailable],
      ] as const).filter(([, count]) => count > 0)
    : []

  return (
    <>
      <div className="border-b border-border px-6 py-4 pr-12">
        <div className="mx-auto flex max-w-5xl flex-wrap items-baseline gap-x-3 gap-y-1">
          <SheetTitle className="truncate text-base font-semibold">{selected.identity.name}</SheetTitle>
          <SheetDescription className="text-xs text-muted-foreground">
            {selected.identity.protocol.toUpperCase()} · {t('quality.configRevision', { id: selected.identity.revision.slice(0, 8) })} ·{' '}
            {selected.network ? t('quality.networkId', { id: selected.network.slice(0, 8) }) : t('quality.noNetworkInfo')}
          </SheetDescription>
        </div>
      </div>

      <div className="flex-1 overflow-y-auto px-6 py-5">
        <div className="mx-auto max-w-5xl space-y-5">
          <TelemetryNotices
            error={error}
            snapshot={detail ?? null}
            truncatedMessage={t('quality.truncatedDetail')}
          />

          {row ? (
            <>
              <div className="grid grid-cols-2 gap-x-6 gap-y-4 border-b border-border pb-4 lg:grid-cols-4">
                <Metric
                  label={t('quality.upstreamAttempts')}
                  value={formatNumber(row.stats.count)}
                  detail={t('quality.latencySamplesDetail', { count: formatNumber(row.stats.latencyCount) })}
                />
                <Metric
                  label={t('quality.durationP50')}
                  value={formatMs(row.p50)}
                  detail={t('quality.p95Detail', { value: formatMs(row.p95) })}
                />
                <Metric
                  label={t('quality.failureRate')}
                  value={formatPercent(dnsFailureRate(row.stats))}
                  detail={t('quality.failureDetail', { timeouts: row.stats.timeouts, transport: row.stats.transportErrors })}
                />
                <Metric
                  label={t('quality.validAnswers')}
                  value={formatNumber(row.stats.answers)}
                  detail={t('quality.answersDetail', { nx: row.stats.nxDomain, noData: row.stats.noData })}
                />
              </div>

              <div className="grid gap-6 md:grid-cols-2">
                {detail ? (
                  <>
                    <DnsTrend
                      events={runtimeEvents?.page?.items ?? []}
                      snapshot={detail}
                      label={t('quality.upstreamDurationP95')}
                      value={(point) => point.p95}
                      format={formatMs}
                      colorClass="text-brand"
                      hoverTime={hoverTime}
                      onHoverTimeChange={setHoverTime}
                    />
                    <DnsTrend
                      events={runtimeEvents?.page?.items ?? []}
                      snapshot={detail}
                      label={t('quality.upstreamFailureRate')}
                      value={(point) => dnsFailureRate(point.summary.attempts)}
                      format={formatPercent}
                      colorClass="text-upload"
                      hoverTime={hoverTime}
                      onHoverTimeChange={setHoverTime}
                    />
                  </>
                ) : (
                  <>
                    <TrendChart label={t('quality.upstreamDurationP95')} summary={t('common:actions.loading')} segments={[]} colorClass="text-brand" />
                    <TrendChart label={t('quality.upstreamFailureRate')} summary={t('common:actions.loading')} segments={[]} colorClass="text-upload" />
                  </>
                )}
              </div>

              <section className="space-y-2 text-xs tabular-nums">
                <h3 className="text-[13px] font-semibold text-foreground">{t('quality.responseBreakdown')}</h3>
                <div className="grid grid-cols-2 gap-x-6 border-t border-border sm:grid-cols-3 lg:grid-cols-4">
                  <div className="flex justify-between gap-3 border-b border-border py-2">
                    <span className="text-muted-foreground">{t('quality.validAnswers')}</span>
                    <span>{formatNumber(row.stats.answers)}</span>
                  </div>
                  <div className="flex justify-between gap-3 border-b border-border py-2">
                    <span className="text-muted-foreground">{t('quality.nxDomain')}</span>
                    <span>{formatNumber(row.stats.nxDomain)}</span>
                  </div>
                  <div className="flex justify-between gap-3 border-b border-border py-2">
                    <span className="text-muted-foreground">{t('quality.noData')}</span>
                    <span>{formatNumber(row.stats.noData)}</span>
                  </div>
                  {extraItems.map(([label, count]) => (
                    <div key={label} className="flex justify-between gap-3 border-b border-border py-2">
                      <span className="text-muted-foreground">{label}</span>
                      <span>{formatNumber(count)}</span>
                    </div>
                  ))}
                </div>
              </section>
            </>
          ) : (
            <p className="py-6 text-center text-xs text-muted-foreground">
              {t(error ? 'quality.detailUnavailable' : 'quality.loadingDetail')}
            </p>
          )}
        </div>
      </div>
    </>
  )
}

export function DnsQuality({ hours }: { hours: string }) {
  const { t } = useTranslation(['dns', 'common'])
  const [selected, setSelected] = useState<DnsKey | null>(null)
  const [hoverTime, setHoverTime] = useState<number | null>(null)

  const { data: overview, error } = usePolledQuery<DnsQualitySnapshot>({
    queryKey: JSON.stringify(['dns-overview', hours]),
    enabled: !!dnsQualityCall,
    fallbackError: t('quality.loadError'),
    fetcher: () => dnsQualityCall!({ hours: Number(hours) }),
  })

  const runtimeEvents = useRuntimeEvents(overview?.since, overview?.until)

  const rows = useMemo(
    () => (overview?.rows.filter((row) => row.key.kind === 'attempt') ?? []),
    [overview?.rows],
  )

  if (!dnsQualityCall) return null

  const summary = overview?.summary
  const avgP50 = weightedAverage(rows, (row) => row.p50)
  const avgP95 = weightedAverage(rows, (row) => row.p95)
  const selectedRow = selected ? (rows.find((row) => id(row.key) === id(selected)) ?? null) : null

  return (
    <section className="space-y-4" aria-label={t('quality.ariaLabel')}>
      <TelemetryNotices
        error={error}
        snapshot={overview ?? null}
        truncatedMessage={t('quality.truncatedOverview')}
      />

      {summary && (
        <div className="grid grid-cols-2 gap-x-6 gap-y-4 border-b border-border pb-4 lg:grid-cols-4">
          <Metric
            label={t('quality.clientQueries')}
            value={formatNumber(summary.queries.count)}
            detail={t('quality.clientQueriesDetail', { cache: formatNumber(summary.memoryCache), local: formatNumber(summary.local) })}
          />
          <Metric
            label={t('quality.upstreamAttempts')}
            value={formatNumber(summary.attempts.count)}
            detail={t('quality.restoredCacheDetail', { count: formatNumber(summary.restoredCache) })}
          />
          <Metric
            label={t('quality.cacheHitRate')}
            value={formatPercent(dnsCacheRate(summary))}
            detail={t('quality.upstreamQueriesDetail', { count: formatNumber(summary.upstreamQueries) })}
          />
          <Metric
            label={t('quality.upstreamDurationP50')}
            value={formatMs(avgP50)}
            detail={t('quality.p95Detail', { value: formatMs(avgP95) })}
          />
        </div>
      )}

      {overview && (
        <div className="grid gap-6 sm:grid-cols-2">
          <DnsTrend
            events={runtimeEvents?.page?.items ?? []}
            snapshot={overview}
            label={t('quality.upstreamDurationP95')}
            value={(point) => point.p95}
            format={formatMs}
            colorClass="text-brand"
            hoverTime={hoverTime}
            onHoverTimeChange={setHoverTime}
          />
          <DnsTrend
            events={runtimeEvents?.page?.items ?? []}
            snapshot={overview}
            label={t('quality.upstreamFailureRate')}
            value={(point) => dnsFailureRate(point.summary.attempts)}
            format={formatPercent}
            colorClass="text-upload"
            hoverTime={hoverTime}
            onHoverTimeChange={setHoverTime}
          />
        </div>
      )}

      {rows.length ? (
        <div className="overflow-hidden rounded-xl border border-border bg-card">
          <div className="flex items-center justify-between gap-2 border-b border-border bg-muted/35 px-4 py-2 text-xs text-muted-foreground">
            <span className="font-medium text-foreground">{t('quality.resolverPerformance')}</span>
            <div className="hidden items-center gap-3 text-[11px] sm:flex">
              <span className="inline-flex items-center gap-1">
                <span aria-hidden="true" className="size-1.5 rounded-full bg-brand" />
                P50
              </span>
              <span className="inline-flex items-center gap-1">
                <span aria-hidden="true" className="h-1.5 w-3 rounded-full bg-brand/35" />
                {t('quality.legendP95')}
              </span>
              <span className="inline-flex items-center gap-1">
                <span aria-hidden="true" className="size-1.5 rounded-full bg-emerald-500" />
                {t('quality.legendOk')}
              </span>
              <span className="inline-flex items-center gap-1">
                <span aria-hidden="true" className="size-1.5 rounded-full bg-amber-500" />
                {t('quality.legendNegative')}
              </span>
              <span className="inline-flex items-center gap-1">
                <span aria-hidden="true" className="size-1.5 rounded-full bg-destructive" />
                {t('quality.legendFailed')}
              </span>
            </div>
          </div>
          <div className="divide-y divide-border/80">
            {(() => {
              const maxP95 = Math.max(
                50,
                ...rows.map((row) => Math.max(row.p95 ?? 0, row.p50 ?? 0)),
              )
              return rows.map((row) => {
                const failRate = dnsFailureRate(row.stats)
                const failed =
                  row.stats.serverErrors +
                  row.stats.refused +
                  row.stats.timeouts +
                  row.stats.transportErrors +
                  row.stats.invalidResponses
                const negative = row.stats.nxDomain + row.stats.noData
                const ok = row.stats.answers
                const totalCompleted = Math.max(1, ok + negative + failed)
                const okPct = (ok / totalCompleted) * 100
                const negPct = (negative / totalCompleted) * 100
                const failPct = (failed / totalCompleted) * 100
                const p50Pct = row.p50 != null ? Math.min(100, Math.max(3, (row.p50 / maxP95) * 100)) : 0
                const p95Pct = row.p95 != null ? Math.min(100, Math.max(p50Pct, (row.p95 / maxP95) * 100)) : p50Pct
                const otherText = dnsOtherResults(t, row.stats)

                return (
                  <div
                    key={id(row.key)}
                    role="button"
                    tabIndex={0}
                    onClick={() => setSelected(row.key)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault()
                        setSelected(row.key)
                      }
                    }}
                    className="group flex cursor-pointer flex-col gap-3 px-4 py-3 text-xs tabular-nums transition-colors hover:bg-muted/35 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring lg:flex-row lg:items-center lg:gap-5"
                  >
                    {/* Resolver identifier */}
                    <div className="min-w-0 flex-1 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="truncate font-medium text-foreground">
                          {row.key.identity.name}
                        </span>
                        <span className="rounded bg-muted px-1.5 py-0.25 font-mono text-[10px] text-muted-foreground">
                          {row.key.identity.protocol.toUpperCase()}
                        </span>
                        <span className="text-[11px] text-muted-foreground">
                          {t('quality.attemptCount', { count: row.stats.count, formatted: formatNumber(row.stats.count) })}
                        </span>
                      </div>
                      <div className="truncate text-[11px] text-muted-foreground">
                        {t('quality.configRevision', { id: row.key.identity.revision.slice(0, 8) })} ·{' '}
                        {row.key.network ? t('quality.networkId', { id: row.key.network.slice(0, 8) }) : t('quality.noNetworkInfo')}
                        {otherText !== '—' && ` · ${otherText}`}
                      </div>
                    </div>

                    {/* P50–P95 latency range micro-bar */}
                    <div className="space-y-1 lg:w-48 lg:shrink-0">
                      <div className="flex items-baseline justify-between gap-2 text-[11px]">
                        <span className="text-muted-foreground">P50 / P95</span>
                        <span className="font-mono text-foreground">
                          {formatMs(row.p50)}{' '}
                          <span className="text-muted-foreground">/ {formatMs(row.p95)}</span>
                        </span>
                      </div>
                      <div className="relative h-2 w-full overflow-hidden rounded-full bg-muted">
                        {row.p95 != null && (
                          <div
                            className="absolute inset-y-0 left-0 rounded-full bg-brand/30 transition-[width] duration-300 ease-out motion-reduce:transition-none"
                            style={{ width: `${p95Pct}%` }}
                          />
                        )}
                        {row.p50 != null && (
                          <div
                            className="absolute inset-y-0 left-0 rounded-full bg-brand transition-[width] duration-300 ease-out motion-reduce:transition-none"
                            style={{ width: `${p50Pct}%` }}
                          />
                        )}
                      </div>
                    </div>

                    {/* Response breakdown micro-bar and failure rate */}
                    <div className="space-y-1 lg:w-48 lg:shrink-0">
                      <div className="flex items-baseline justify-between gap-2 text-[11px]">
                        <span
                          className={
                            failRate !== null && failRate >= 0.05
                              ? 'font-medium text-destructive'
                              : failRate !== null && failRate >= 0.01
                                ? 'font-medium text-amber-600 dark:text-amber-400'
                                : 'text-muted-foreground'
                          }
                        >
                          {t('quality.failedRate', { rate: formatPercent(failRate) })}
                        </span>
                        <span className="text-muted-foreground">
                          {t('quality.timeoutsAndNegative', { timeouts: row.stats.timeouts, negative })}
                        </span>
                      </div>
                      <div className="flex h-2 w-full gap-px overflow-hidden rounded-full bg-muted">
                        {ok > 0 && (
                          <div
                            title={t('quality.barOkTitle', { count: ok })}
                            className="h-full bg-emerald-500/80 transition-[width] duration-300 ease-out motion-reduce:transition-none"
                            style={{ width: `${okPct}%` }}
                          />
                        )}
                        {negative > 0 && (
                          <div
                            title={t('quality.barNegativeTitle', { total: negative, nx: row.stats.nxDomain, noData: row.stats.noData })}
                            className="h-full bg-amber-500/70 transition-[width] duration-300 ease-out motion-reduce:transition-none"
                            style={{ width: `${negPct}%` }}
                          />
                        )}
                        {failed > 0 && (
                          <div
                            title={t('quality.barFailedTitle', { count: failed })}
                            className="h-full bg-destructive/85 transition-[width] duration-300 ease-out motion-reduce:transition-none"
                            style={{ width: `${failPct}%` }}
                          />
                        )}
                      </div>
                    </div>

                    <ChevronRight className="hidden size-4 shrink-0 text-muted-foreground/50 transition-colors group-hover:text-foreground lg:block" />
                  </div>
                )
              })
            })()}
          </div>
        </div>
      ) : (
        <p className="py-6 text-center text-xs text-muted-foreground">
          {t(overview ? 'quality.noQueriesInPeriod' : error ? 'quality.statsUnavailable' : 'quality.loadingStats')}
        </p>
      )}

      {overview && (
        <TelemetryFooter
          since={overview.since}
          until={overview.until}
          resolutionMs={overview.resolutionMs}
          persistedAt={overview.persistedAt}
          className="text-[11px] text-muted-foreground"
        />
      )}

      <Sheet scope="page" open={selected !== null} onOpenChange={(open) => { if (!open) setSelected(null) }}>
        <SheetContent side="bottom" className="h-[min(70%,540px)]">
          {selected && (
            <DnsResolverDetail
              key={`${hours}:${id(selected)}`}
              hours={hours}
              selected={selected}
              fallbackRow={selectedRow}
            />
          )}
        </SheetContent>
      </Sheet>
    </section>
  )
}
