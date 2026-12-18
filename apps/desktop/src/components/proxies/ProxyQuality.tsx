import { useCallback, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'
import { BandwidthSummary } from '@/components/common/BandwidthSummary'
import { CountryFlag } from '@/components/common/CountryFlag'
import { Metric } from '@/components/common/Metric'
import { SearchInput } from '@/components/common/SearchInput'
import { TelemetryFooter, TelemetryNotices } from '@/components/common/TelemetryNotices'
import { TrendChart } from '@/components/common/TrendChart'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Segmented } from '@/components/ui/segmented'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { usePolledQuery } from '@/hooks/use-polled-query'
import { useRuntimeEvents } from '@/hooks/use-runtime-events'
import { bandwidthMbps, type BandwidthSnapshot } from '@/lib/bandwidth'
import { normalizeNodeLabel } from '@/lib/countries'
import { formatBinaryBytes, formatMs, formatNumber, formatPercent, formatShortTime } from '@/lib/format'
import i18n from '@/lib/i18n'
import { qualityCall } from '@/lib/mock/mock-quality'
import {
  connectFailureRate,
  packetLossRate,
  qualityChanges,
  qualityRowHealth,
  qualityRowId,
  releaseVersion,
  rttJitter,
  summarizeQualityRows,
  transferErrorRate,
  trendSegments,
  type QualityIdentity,
  type QualityPoint,
  type QualityRow,
  type QualitySnapshot,
} from '@/lib/quality'
import { cn } from '@/lib/utils'
import type { ProxyNode } from '@/types'

type Change = ReturnType<typeof qualityChanges>[number]
type SortKey = 'samples' | 'rtt' | 'loss' | 'fail' | 'peak'
type TrendView = 'link' | 'connect'
type SelectedKey = { id: string; proxyId: string; transport: string }

const PERIOD_COL_KEYS = ['period', 'config', 'version', 'rtt', 'loss', 'connect', 'fail', 'samples'] as const

const getTrendViews = (): { value: TrendView; label: string }[] => [
  { value: 'link', label: i18n.t('proxies:quality.trendViews.link') },
  { value: 'connect', label: i18n.t('proxies:quality.trendViews.connect') },
]

const changeLabel = (change: Change) =>
  [change.config && i18n.t('proxies:quality.changeConfig'), change.program && i18n.t('proxies:quality.changeProgram')].filter(Boolean).join(' · ')

function latencyClass(ms: number | null | undefined) {
  if (ms == null) return 'text-muted-foreground'
  if (ms >= 160) return 'text-destructive font-medium'
  if (ms >= 90) return 'text-amber-600 dark:text-amber-400 font-medium'
  return 'text-success font-medium'
}

function latencyBarClass(ms: number | null | undefined) {
  if (ms == null) return 'bg-muted-foreground/30'
  if (ms >= 160) return 'bg-destructive'
  if (ms >= 90) return 'bg-amber-500 dark:bg-amber-400'
  return 'bg-brand'
}

function lossClass(rate: number | null) {
  if (rate === null) return 'text-muted-foreground'
  if (rate >= 0.05) return 'text-destructive font-medium'
  if (rate >= 0.015) return 'text-amber-600 dark:text-amber-400 font-medium'
  return ''
}

function failureClass(rate: number | null) {
  if (rate === null) return 'text-muted-foreground'
  if (rate >= 0.1) return 'text-destructive font-medium'
  if (rate >= 0.02) return 'text-amber-600 dark:text-amber-400 font-medium'
  return ''
}

function ProxyTrend({
  snapshot,
  label,
  value,
  format,
  floor,
  changes,
  events,
  colorClass,
  hoverTime,
  onHoverTimeChange,
}: {
  events: import('@/lib/runtime-events').RuntimeEvent[]
  snapshot: QualitySnapshot
  label: string
  value: (point: QualityPoint) => number | null
  format: (value: number) => string
  floor: number
  changes: Change[]
  colorClass: string
  hoverTime: number | null
  onHoverTimeChange: (time: number | null) => void
}) {
  const { t } = useTranslation('proxies')
  const segments = trendSegments(snapshot.history, snapshot.resolutionMs, value)
  const peak = Math.max(0, ...segments.flat().map((point) => point.value))
  return (
    <TrendChart
      label={label}
      summary={segments.length ? t('quality.peakSummary', { value: format(peak) }) : t('quality.noSamples')}
      segments={segments}
      since={snapshot.since}
      until={snapshot.until}
      events={events}
      floor={floor}
      formatValue={format}
      hoverTime={hoverTime}
      onHoverTimeChange={onHoverTimeChange}
      colorClass={colorClass}
      markers={changes.map((change) => ({
        time: change.time,
        dashed: !change.config,
        title: `${changeLabel(change)} · ${formatShortTime(change.time)}`,
      }))}
    />
  )
}

function compactBandwidth(snapshot: BandwidthSnapshot | undefined) {
  if (!snapshot) return null
  if (!snapshot.upload && !snapshot.download) return i18n.t('proxies:quality.bandwidthLearning')
  const learning =
    (snapshot.upload && !snapshot.upload.confident) || (snapshot.download && !snapshot.download.confident)
  return `${i18n.t('proxies:quality.bandwidthPair', { upload: bandwidthMbps(snapshot.upload?.bytesPerSecond), download: bandwidthMbps(snapshot.download?.bytesPerSecond) })}${learning ? i18n.t('proxies:quality.bandwidthLearningSuffix') : ''}`
}

function hasLinkHistory(snapshot: QualitySnapshot | null | undefined) {
  if (!snapshot) return false
  return snapshot.history.some(
    (point) => point.nodeRttP95 != null || (point.stats.txPackets ?? 0) > 0,
  )
}

function ProxyQualityDetail({
  hours,
  selected,
  fallbackRow,
  identity,
  displayName,
  proxy,
  removed,
  bandwidth,
}: {
  hours: string
  selected: SelectedKey
  fallbackRow: QualityRow | null
  identity: QualityIdentity
  displayName: string
  proxy?: ProxyNode
  removed: boolean
  bandwidth?: BandwidthSnapshot
}) {
  const { t } = useTranslation('proxies')
  const [hoverTime, setHoverTime] = useState<number | null>(null)
  const [trendView, setTrendView] = useState<TrendView>('link')
  const { data: detail, error } = usePolledQuery<QualitySnapshot>({
    queryKey: JSON.stringify(['detail', hours, selected.id]),
    enabled: !!qualityCall,
    fallbackError: t('quality.errors.loadDetailFailed'),
    fetcher: () =>
      qualityCall!({
        hours: Number(hours),
        proxyId: selected.proxyId,
        transport: selected.transport,
      }),
  })
  const runtimeEvents = useRuntimeEvents(detail?.since, detail?.until)

  const row = detail?.rows[0] ?? fallbackRow
  const total = detail?.totals.find((item) => qualityRowId(item) === selected.id)
  const live = detail?.live ?? []
  const activeCount = live.reduce((sum, item) => sum + item.active, 0)
  const connectingCount = live.reduce((sum, item) => sum + item.connecting, 0)
  const segments = detail?.segments ?? []
  const changes = qualityChanges(segments)
  const revisions = [...new Set(segments.map((segment) => segment.revision))]

  const canShowLinkTrend = hasLinkHistory(detail)
  const effectiveTrend: TrendView = canShowLinkTrend ? trendView : 'connect'
  const rttP50 = row?.nodeRttP50 ?? null
  const rttP95 = row?.nodeRttP95 ?? null
  const jitter = rttJitter(rttP50, rttP95)
  const loss = row ? packetLossRate(row.stats) : null
  const disconnect = row ? transferErrorRate(row.stats) : null

  return (
    <>
      <div className="border-b border-border px-6 py-4 pr-12">
        <div className="mx-auto flex max-w-5xl flex-wrap items-baseline justify-between gap-3">
          <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
            <SheetTitle className="flex items-center gap-2 text-base font-semibold">
              <CountryFlag name={identity.name} code={proxy?.country} />
              <span className="truncate">{displayName}</span>
              {removed && <Badge variant="secondary">{t('quality.removedBadge')}</Badge>}
            </SheetTitle>
            <SheetDescription className="text-xs tabular-nums text-muted-foreground">
              {identity.protocol.toUpperCase()} · {selected.transport}
              {activeCount > 0 ? t('quality.activeConnections', { count: activeCount }) : ''}
              {connectingCount > 0 ? t('quality.connectingCount', { count: connectingCount }) : ''}
            </SheetDescription>
          </div>
          {canShowLinkTrend && (
            <Segmented label={t('quality.trendDimensionAria')} value={trendView} options={getTrendViews()} onChange={setTrendView} />
          )}
        </div>
      </div>

      <div className="flex-1 overflow-y-auto px-6 py-5">
        <div className="mx-auto max-w-5xl space-y-5">
          <TelemetryNotices
            error={error}
            snapshot={detail ?? null}
            truncatedMessage={t('quality.truncatedMessage')}
            availableSinceMessage={(availableSince) =>
              t('quality.availableSinceDetail', { time: formatShortTime(availableSince) })
            }
          />

          {row ? (
            <>
              <div className="grid grid-cols-2 gap-x-6 gap-y-4 border-b border-border pb-4 lg:grid-cols-4">
                {rttP50 !== null ? (
                  <Metric
                    label={t('quality.metrics.nodeRtt')}
                    value={formatMs(rttP50)}
                    detail={
                      jitter !== null
                        ? t('quality.metrics.p95Jitter', { p95: formatMs(rttP95), jitter: formatMs(jitter) })
                        : t('quality.metrics.connectP50Detail', { value: formatMs(row.connectP50) })
                    }
                  />
                ) : (
                  <Metric
                    label={t('quality.metrics.connectDurationP50')}
                    value={formatMs(row.connectP50)}
                    detail={t('quality.metrics.p95Only', { value: formatMs(row.connectP95) })}
                  />
                )}
                <Metric
                  label={t('quality.metrics.packetLoss')}
                  value={formatPercent(loss)}
                  detail={
                    (row.stats.txPackets ?? 0) > 0
                      ? t('quality.metrics.retransmits', { retransmits: formatNumber(row.stats.txRetransmits ?? 0), packets: formatNumber(row.stats.txPackets ?? 0) })
                      : undefined
                  }
                />
                <Metric
                  label={t('quality.metrics.connectFailureRate')}
                  value={formatPercent(connectFailureRate(row.stats))}
                  detail={t('quality.metrics.failureDetail', {
                    failed: formatNumber(row.stats.connectFailed),
                    remote: row.stats.remoteConnectFailed ? t('quality.metrics.remoteFailedPart', { count: row.stats.remoteConnectFailed }) : '',
                    disconnect: formatPercent(disconnect),
                  })}
                />
                <Metric
                  label={t('quality.metrics.peakDownload10s')}
                  value={row.stats.peakDownload10s ? `${formatBinaryBytes(row.stats.peakDownload10s)}/s` : '—'}
                  detail={t('quality.metrics.uploadDownloadDetail', { upload: formatBinaryBytes(row.stats.uploadBytes), download: formatBinaryBytes(row.stats.downloadBytes) })}
                />
              </div>

              <div className="grid gap-6 md:grid-cols-2">
                {detail ? (
                  effectiveTrend === 'link' ? (
                    <>
                      <ProxyTrend
                        events={runtimeEvents?.page?.items ?? []}
                        snapshot={detail}
                        label={t('quality.charts.nodeRttP95')}
                        value={(point) => point.nodeRttP95 ?? point.nodeRttP50 ?? null}
                        format={(value) => formatMs(value)}
                        floor={1}
                        changes={changes}
                        colorClass="text-brand"
                        hoverTime={hoverTime}
                        onHoverTimeChange={setHoverTime}
                      />
                      <ProxyTrend
                        events={runtimeEvents?.page?.items ?? []}
                        snapshot={detail}
                        label={t('quality.charts.packetLoss')}
                        value={(point) => packetLossRate(point.stats)}
                        format={(value) => formatPercent(value)}
                        floor={0.02}
                        changes={changes}
                        colorClass="text-upload"
                        hoverTime={hoverTime}
                        onHoverTimeChange={setHoverTime}
                      />
                    </>
                  ) : (
                    <>
                      <ProxyTrend
                        events={runtimeEvents?.page?.items ?? []}
                        snapshot={detail}
                        label={t('quality.charts.connectDurationP95')}
                        value={(point) => point.connectP95}
                        format={(value) => formatMs(value)}
                        floor={1}
                        changes={changes}
                        colorClass="text-brand"
                        hoverTime={hoverTime}
                        onHoverTimeChange={setHoverTime}
                      />
                      <ProxyTrend
                        events={runtimeEvents?.page?.items ?? []}
                        snapshot={detail}
                        label={t('quality.charts.connectFailureRate')}
                        value={(point) => connectFailureRate(point.stats)}
                        format={(value) => formatPercent(value)}
                        floor={0.05}
                        changes={changes}
                        colorClass="text-upload"
                        hoverTime={hoverTime}
                        onHoverTimeChange={setHoverTime}
                      />
                    </>
                  )
                ) : (
                  <>
                    <TrendChart label={t('quality.charts.nodeRttP95')} summary={t('quality.charts.loading')} segments={[]} colorClass="text-brand" />
                    <TrendChart label={t('quality.charts.packetLoss')} summary={t('quality.charts.loading')} segments={[]} colorClass="text-upload" />
                  </>
                )}
              </div>

              <div className="grid gap-6 text-xs tabular-nums lg:grid-cols-3">
                <section className="space-y-1">
                  <h3 className="mb-2 text-[13px] font-semibold text-foreground">{t('quality.detail.connectionTiming')}</h3>
                  <div className="flex justify-between gap-3 border-t border-border py-2">
                    <span className="text-muted-foreground">{t('quality.detail.connectP50P95')}</span>
                    <span>
                      {formatMs(row.connectP50)} / {formatMs(row.connectP95)}
                    </span>
                  </div>
                  <div className="flex justify-between gap-3 border-t border-border py-2">
                    <span className="text-muted-foreground">{t('quality.detail.freshReusedP50')}</span>
                    <span>
                      {formatMs(row.freshConnectP50)} / {formatMs(row.reusedConnectP50)}
                    </span>
                  </div>
                  <div className="flex justify-between gap-3 border-t border-border py-2">
                    <span className="text-muted-foreground">{t('quality.detail.firstDownstreamP50P95')}</span>
                    <span>
                      {formatMs(row.firstDownstreamP50)} / {formatMs(row.firstDownstreamP95)}
                    </span>
                  </div>
                  {total && (
                    <div className="flex justify-between gap-3 border-t border-border py-2">
                      <span className="text-muted-foreground">{t('quality.detail.historicalTotal')}</span>
                      <span>
                        {t('quality.detail.historicalTotalValue', {
                          upload: formatBinaryBytes(total.stats.uploadBytes),
                          download: formatBinaryBytes(total.stats.downloadBytes),
                          attempts: formatNumber(total.stats.attempts),
                        })}
                      </span>
                    </div>
                  )}
                </section>

                <section className="space-y-1">
                  <h3 className="mb-2 text-[13px] font-semibold text-foreground">{t('quality.detail.transferAndBandwidth')}</h3>
                  <div className="flex justify-between gap-3 border-t border-border py-2">
                    <span className="text-muted-foreground">{t('quality.detail.disconnectRate')}</span>
                    <span className={lossClass(disconnect)}>
                      {formatPercent(disconnect)}
                      {row.stats.transferErrors > 0 ? ` (${formatNumber(row.stats.transferErrors)})` : ''}
                    </span>
                  </div>
                  <div className="flex justify-between gap-3 border-t border-border py-2">
                    <span className="text-muted-foreground">{t('quality.detail.activeClose')}</span>
                    <span>{formatNumber(row.stats.cancelled + row.stats.cancelledConnect)}</span>
                  </div>
                  {row.stats.unknownClosed > 0 && (
                    <div className="flex justify-between gap-3 border-t border-border py-2">
                      <span className="text-muted-foreground">{t('quality.detail.unknownClosed')}</span>
                      <span>{formatNumber(row.stats.unknownClosed)}</span>
                    </div>
                  )}
                  {row.key.transport === 'TCP' && row.stats.noDownstream > 0 && (
                    <div className="flex justify-between gap-3 border-t border-border py-2">
                      <span className="text-muted-foreground">{t('quality.detail.noDownstream')}</span>
                      <span>{formatNumber(row.stats.noDownstream)}</span>
                    </div>
                  )}
                  {bandwidth && (bandwidth.upload || bandwidth.download || bandwidth.active > 0) && (
                    <div className="border-t border-border pt-2.5">
                      <BandwidthSummary snapshot={bandwidth} proxy={proxy} />
                    </div>
                  )}
                </section>

                <section className="space-y-1">
                  <h3 className="mb-2 text-[13px] font-semibold text-foreground">
                    {detail ? t('quality.detail.recentFailuresCount', { count: detail.failures.length }) : t('quality.detail.recentFailures')}
                  </h3>
                  {detail ? (
                    detail.failures.length ? (
                      <ul className="max-h-44 divide-y divide-border overflow-y-auto border-t border-border">
                        {detail.failures.map((failure, index) => (
                          <li
                            key={`${failure.time}-${failure.connectionId}-${index}`}
                            className="flex items-center justify-between gap-2 py-2"
                          >
                            <span className="text-muted-foreground">
                              {formatShortTime(failure.time)} · {t(failure.phase === 'connect' ? 'quality.detail.phaseConnect' : 'quality.detail.phaseTransfer')}
                            </span>
                            <Badge variant={failure.category === 'timeout' || failure.category.startsWith('remote:') ? 'secondary' : 'destructive'}>
                              {failure.category.startsWith('remote:')
                                ? t('quality.detail.categoryRemote', { reason: failure.category.slice('remote:'.length) })
                                : t(failure.category === 'timeout' ? 'quality.detail.categoryTimeout' : 'quality.detail.categoryFailed')}
                            </Badge>
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <p className="border-t border-border py-3 text-muted-foreground">{t('quality.detail.noFailures')}</p>
                    )
                  ) : (
                    <p className="border-t border-border py-3 text-muted-foreground">{t('quality.charts.loading')}</p>
                  )}
                </section>
              </div>

              {segments.length > 1 && (
                <section className="space-y-2 border-t border-border pt-4">
                  <div className="flex flex-wrap items-baseline justify-between gap-2">
                    <h3 className="text-[13px] font-semibold text-foreground">{t('quality.detail.periodComparison')}</h3>
                    <span className="text-[11px] text-muted-foreground">{t('quality.detail.periodLegend')}</span>
                  </div>
                  <div className="overflow-x-auto rounded-lg border border-border">
                    <table className="w-full whitespace-nowrap text-left text-xs tabular-nums">
                      <thead className="border-b border-border bg-muted/40 text-muted-foreground">
                        <tr>
                          {PERIOD_COL_KEYS.map((key) => (
                            <th key={key} className="px-3 py-2 font-normal">
                              {t(`quality.detail.periodCols.${key}`)}
                            </th>
                          ))}
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-border">
                        {segments.map((segment) => (
                          <tr key={`${segment.revision}-${segment.coreVersion}-${segment.since}`}>
                            <td className="px-3 py-2">
                              {formatShortTime(segment.since)} – {formatShortTime(segment.until)}
                            </td>
                            <td className="px-3 py-2">{t('quality.detail.configIndex', { index: revisions.indexOf(segment.revision) + 1 })}</td>
                            <td className="px-3 py-2">{releaseVersion(segment.coreVersion)}</td>
                            <td className="px-3 py-2">{formatMs(segment.nodeRttP50)}</td>
                            <td className="px-3 py-2">{formatPercent(packetLossRate(segment.stats))}</td>
                            <td className="px-3 py-2">
                              {formatMs(segment.connectP50)} / {formatMs(segment.connectP95)}
                            </td>
                            <td className="px-3 py-2">{formatPercent(connectFailureRate(segment.stats))}</td>
                            <td className="px-3 py-2">{formatNumber(segment.stats.connected + segment.stats.connectFailed)}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </section>
              )}
            </>
          ) : (
            <p className="py-6 text-center text-xs text-muted-foreground">
              {t(error ? 'quality.detail.unavailable' : 'quality.detail.loadingDetail')}
            </p>
          )}
        </div>
      </div>
    </>
  )
}

/** `focus` is a proxy name: selects that proxy once stats load, then notifies via `onFocused`. */
export function ProxyQuality({
  hours,
  proxies,
  focus,
  onFocused,
}: {
  hours: string
  proxies: ProxyNode[]
  focus?: string | null
  onFocused?: () => void
}) {
  const { t, i18n: i18nInstance } = useTranslation('proxies')
  const language = i18nInstance.language
  const [selected, setSelected] = useState<SelectedKey | null>(null)
  const [search, setSearch] = useState('')
  const [onlyIssues, setOnlyIssues] = useState(false)
  const [hideRemoved, setHideRemoved] = useState(false)
  const [sortBy, setSortBy] = useState<SortKey>('samples')
  const [sortDir, setSortDir] = useState<'asc' | 'desc'>('desc')
  const [trendView, setTrendView] = useState<TrendView>('link')
  const [hoverTime, setHoverTime] = useState<number | null>(null)

  const { data: overview, error } = usePolledQuery<QualitySnapshot>({
    queryKey: JSON.stringify(['overview', hours]),
    enabled: !!qualityCall,
    fallbackError: t('quality.errors.loadOverviewFailed'),
    fetcher: () => qualityCall!({ hours: Number(hours) }),
    onSuccess: (result) => {
      if (focus && !selected) {
        const match = result.rows.find(
          (row) =>
            (result.current.find((item) => item.id === row.key.identity.id)?.name ?? row.key.identity.name) === focus,
        )
        if (match) {
          setSelected({
            id: qualityRowId(match),
            proxyId: match.key.identity.id,
            transport: match.key.transport,
          })
        }
        onFocused?.()
      }
    },
  })

  const runtimeEvents = useRuntimeEvents(overview?.since, overview?.until)

  const currentIdentities = overview?.current
  const currentMap = useMemo(
    () => new Map((currentIdentities ?? []).map((item) => [item.id, item])),
    [currentIdentities],
  )
  const bandwidthList = overview?.bandwidth
  const bandwidthMap = useMemo(
    () => new Map((bandwidthList ?? []).map((item) => [item.identity.id, item])),
    [bandwidthList],
  )
  const isRemoved = useCallback(
    (row: QualityRow) => !!overview && !currentMap.has(row.key.identity.id),
    [overview, currentMap],
  )

  const resolveProxy = useCallback(
    (row: QualityRow) => {
      void language
      const identity = currentMap.get(row.key.identity.id) ?? row.key.identity
      const proxy =
        proxies.find((item) => item.id === identity.id) ??
        proxies.find((item) => !item.id && item.name === identity.name)
      return { identity, proxy, displayName: normalizeNodeLabel(identity.name).name }
    },
    [currentMap, proxies, language],
  )

  const allRows = useMemo(() => overview?.rows ?? [], [overview])
  const aggregate = useMemo(() => summarizeQualityRows(allRows), [allRows])
  const issueCount = useMemo(
    () => allRows.filter((row) => qualityRowHealth(row) !== 'good').length,
    [allRows],
  )
  const removedCount = useMemo(
    () => allRows.filter((row) => isRemoved(row)).length,
    [allRows, isRemoved],
  )

  const hasNodeRtt = allRows.some((row) => row.nodeRttP50 != null)

  const filteredRows = useMemo(() => {
    const keyword = search.trim().toLowerCase()
    const direction = sortDir === 'asc' ? 1 : -1
    const list = allRows.filter((row) => {
      if (hideRemoved && isRemoved(row)) return false
      if (onlyIssues && qualityRowHealth(row) === 'good') return false
      if (keyword) {
        const { displayName, identity } = resolveProxy(row)
        const haystack = `${displayName} ${identity.name} ${identity.protocol} ${row.key.transport}`.toLowerCase()
        if (!haystack.includes(keyword)) return false
      }
      return true
    })
    return [...list].sort((a, b) => {
      const removedDiff = Number(isRemoved(a)) - Number(isRemoved(b))
      if (removedDiff !== 0) return removedDiff
      if (sortBy === 'rtt') {
        const av = (hasNodeRtt ? a.nodeRttP50 : a.connectP50) ?? Number.POSITIVE_INFINITY
        const bv = (hasNodeRtt ? b.nodeRttP50 : b.connectP50) ?? Number.POSITIVE_INFINITY
        return (av - bv) * direction
      }
      if (sortBy === 'loss') {
        const av = packetLossRate(a.stats) ?? -1
        const bv = packetLossRate(b.stats) ?? -1
        return (av - bv) * direction
      }
      if (sortBy === 'fail') {
        const av = connectFailureRate(a.stats) ?? -1
        const bv = connectFailureRate(b.stats) ?? -1
        return (av - bv) * direction
      }
      if (sortBy === 'peak') {
        return (a.stats.peakDownload10s - b.stats.peakDownload10s) * direction
      }
      const samplesA = a.stats.connected + a.stats.connectFailed
      const samplesB = b.stats.connected + b.stats.connectFailed
      return (samplesA - samplesB) * direction
    })
  }, [allRows, search, hideRemoved, onlyIssues, sortBy, sortDir, isRemoved, resolveProxy, hasNodeRtt])

  if (!qualityCall) return null

  const maxLatency = Math.max(
    1,
    ...allRows.map((row) => (hasNodeRtt ? row.nodeRttP50 : row.connectP50) ?? 0),
  )
  const toggleSort = (key: SortKey) => {
    if (sortBy === key) {
      setSortDir((current) => (current === 'asc' ? 'desc' : 'asc'))
    } else {
      setSortBy(key)
      setSortDir(key === 'rtt' ? 'asc' : 'desc')
    }
  }
  const sortArrow = (key: SortKey) => (sortBy === key ? (sortDir === 'asc' ? ' ↑' : ' ↓') : '')
  const overallFailRate = connectFailureRate({
    connected: aggregate.connected,
    connectFailed: aggregate.connectFailed,
  })
  const overallLossRate = packetLossRate({
    txPackets: aggregate.txPackets,
    txRetransmits: aggregate.txRetransmits,
  })
  const overallDisconnectRate = transferErrorRate({
    connected: aggregate.connected,
    transferErrors: aggregate.transferErrors,
  })
  const overallJitter = rttJitter(aggregate.nodeRttP50, aggregate.nodeRttP95)
  const canShowLinkTrend = hasLinkHistory(overview)
  const effectiveTrend: TrendView = canShowLinkTrend ? trendView : 'connect'

  const selectedRow = selected ? (allRows.find((row) => qualityRowId(row) === selected.id) ?? null) : null
  const selectedMeta = selectedRow ? resolveProxy(selectedRow) : null

  return (
    <section className="space-y-4" aria-label={t('quality.sectionAria')}>
      <TelemetryNotices
        error={error}
        snapshot={overview ?? null}
        truncatedMessage={t('quality.truncatedMessage')}
        availableSinceMessage={(availableSince) =>
          t('quality.availableSinceOverview', { time: formatShortTime(availableSince) })
        }
      />

      {allRows.length > 0 ? (
        <>
          <div className="grid grid-cols-2 gap-x-6 gap-y-4 border-b border-border pb-4 lg:grid-cols-4">
            {aggregate.nodeRttP50 !== null ? (
              <Metric
                label={t('quality.metrics.nodeRtt')}
                value={formatMs(aggregate.nodeRttP50)}
                detail={
                  overallJitter !== null
                    ? t('quality.metrics.p95Jitter', { p95: formatMs(aggregate.nodeRttP95), jitter: formatMs(overallJitter) })
                    : t('quality.metrics.connectP50Detail', { value: formatMs(aggregate.connectP50) })
                }
              />
            ) : (
              <Metric
                label={t('quality.metrics.connectDurationP50')}
                value={formatMs(aggregate.connectP50)}
                detail={t('quality.metrics.p95Only', { value: formatMs(aggregate.connectP95) })}
              />
            )}
            <Metric
              label={t('quality.metrics.packetLoss')}
              value={formatPercent(overallLossRate)}
              detail={
                aggregate.txPackets > 0
                  ? t('quality.metrics.retransmits', { retransmits: formatNumber(aggregate.txRetransmits), packets: formatNumber(aggregate.txPackets) })
                  : undefined
              }
            />
            <Metric
              label={t('quality.metrics.connectFailureRate')}
              value={formatPercent(overallFailRate)}
              detail={t('quality.metrics.failureDetail', {
                failed: formatNumber(aggregate.connectFailed),
                remote: aggregate.remoteConnectFailed ? t('quality.metrics.remoteFailedPart', { count: aggregate.remoteConnectFailed }) : '',
                disconnect: formatPercent(overallDisconnectRate),
              })}
            />
            <Metric
              label={t('quality.metrics.peakDownload10s')}
              value={aggregate.peakDownload10s ? `${formatBinaryBytes(aggregate.peakDownload10s)}/s` : '—'}
              detail={t('quality.metrics.totalTrafficDetail', { total: formatBinaryBytes(aggregate.uploadBytes + aggregate.downloadBytes), samples: formatNumber(aggregate.samples) })}
            />
          </div>

          {overview && (
            <div className="space-y-3">
              {canShowLinkTrend && (
                <div className="flex justify-end">
                  <Segmented label={t('quality.trendDimensionAria')} value={trendView} options={getTrendViews()} onChange={setTrendView} />
                </div>
              )}
              <div className="grid gap-6 sm:grid-cols-2">
                {effectiveTrend === 'link' ? (
                  <>
                    <ProxyTrend
                      events={runtimeEvents?.page?.items ?? []}
                      snapshot={overview}
                      label={t('quality.charts.nodeRttP95')}
                      value={(point) => point.nodeRttP95 ?? point.nodeRttP50 ?? null}
                      format={(value) => formatMs(value)}
                      floor={1}
                      changes={[]}
                      colorClass="text-brand"
                      hoverTime={hoverTime}
                      onHoverTimeChange={setHoverTime}
                    />
                    <ProxyTrend
                      events={runtimeEvents?.page?.items ?? []}
                      snapshot={overview}
                      label={t('quality.charts.packetLoss')}
                      value={(point) => packetLossRate(point.stats)}
                      format={(value) => formatPercent(value)}
                      floor={0.02}
                      changes={[]}
                      colorClass="text-upload"
                      hoverTime={hoverTime}
                      onHoverTimeChange={setHoverTime}
                    />
                  </>
                ) : (
                  <>
                    <ProxyTrend
                      events={runtimeEvents?.page?.items ?? []}
                      snapshot={overview}
                      label={t('quality.charts.connectDurationP95')}
                      value={(point) => point.connectP95}
                      format={(value) => formatMs(value)}
                      floor={1}
                      changes={[]}
                      colorClass="text-brand"
                      hoverTime={hoverTime}
                      onHoverTimeChange={setHoverTime}
                    />
                    <ProxyTrend
                      events={runtimeEvents?.page?.items ?? []}
                      snapshot={overview}
                      label={t('quality.charts.connectFailureRate')}
                      value={(point) => connectFailureRate(point.stats)}
                      format={(value) => formatPercent(value)}
                      floor={0.05}
                      changes={[]}
                      colorClass="text-upload"
                      hoverTime={hoverTime}
                      onHoverTimeChange={setHoverTime}
                    />
                  </>
                )}
              </div>
            </div>
          )}

          <div className="space-y-2.5">
            {(allRows.length > 1 || search || onlyIssues || hideRemoved) && (
              <div className="flex flex-wrap items-center gap-2">
                <SearchInput
                  value={search}
                  onValueChange={setSearch}
                  placeholder={t('quality.table.searchPlaceholder')}
                  containerClassName="w-52"
                  className="h-8 text-xs"
                />
                {issueCount > 0 && (
                  <Button
                    type="button"
                    variant={onlyIssues ? 'secondary' : 'outline'}
                    size="sm"
                    className={cn('h-8 text-xs', onlyIssues && 'border-brand/40 text-brand')}
                    onClick={() => setOnlyIssues((current) => !current)}
                  >
                    {t('quality.table.onlyIssues', { count: issueCount })}
                  </Button>
                )}
                {removedCount > 0 && (
                  <Button
                    type="button"
                    variant={hideRemoved ? 'secondary' : 'outline'}
                    size="sm"
                    className={cn('h-8 text-xs', hideRemoved && 'border-brand/40 text-brand')}
                    onClick={() => setHideRemoved((current) => !current)}
                  >
                    {t('quality.table.hideRemoved', { count: removedCount })}
                  </Button>
                )}
              </div>
            )}

            <div className="overflow-hidden rounded-lg border border-border bg-card">
              <div className="overflow-x-auto">
                <table className="w-full whitespace-nowrap text-left text-xs tabular-nums">
                  <thead className="border-b border-border bg-muted/40 text-muted-foreground">
                    <tr>
                      <th className="px-3 py-2 font-normal">{t('quality.table.colProxy')}</th>
                      <th className="px-3 py-2 font-normal">
                        <button type="button" className="hover:text-foreground" onClick={() => toggleSort('rtt')}>
                          {t(hasNodeRtt ? 'quality.metrics.nodeRtt' : 'quality.table.colConnectP50P95')}
                          {sortArrow('rtt')}
                        </button>
                      </th>
                      <th className="px-3 py-2 font-normal">
                        <button type="button" className="hover:text-foreground" onClick={() => toggleSort('loss')}>
                          {t('quality.metrics.packetLoss')}{sortArrow('loss')}
                        </button>
                      </th>
                      <th className="px-3 py-2 font-normal">
                        <button type="button" className="hover:text-foreground" onClick={() => toggleSort('fail')}>
                          {t('quality.table.colFailDisconnect')}{sortArrow('fail')}
                        </button>
                      </th>
                      <th className="px-3 py-2 font-normal">
                        <button type="button" className="hover:text-foreground" onClick={() => toggleSort('peak')}>
                          {t('quality.table.colPeakBandwidth')}{sortArrow('peak')}
                        </button>
                      </th>
                      <th className="px-3 py-2 font-normal">
                        <button type="button" className="hover:text-foreground" onClick={() => toggleSort('samples')}>
                          {t('quality.table.colSamples')}{sortArrow('samples')}
                        </button>
                      </th>
                      <th className="w-6 px-2 py-2" />
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-border">
                    {filteredRows.length ? (
                      filteredRows.map((row) => {
                        const rowId = qualityRowId(row)
                        const removed = isRemoved(row)
                        const { identity, proxy, displayName } = resolveProxy(row)
                        const primaryLatency = hasNodeRtt ? (row.nodeRttP50 ?? null) : row.connectP50
                        const secondaryLatency = hasNodeRtt ? (row.nodeRttP95 ?? null) : row.connectP95
                        const jitter = hasNodeRtt ? rttJitter(row.nodeRttP50, row.nodeRttP95) : null
                        const loss = packetLossRate(row.stats)
                        const failure = connectFailureRate(row.stats)
                        const disconnect = transferErrorRate(row.stats)
                        const samples = row.stats.connected + row.stats.connectFailed
                        const sampleShare = aggregate.samples > 0 ? Math.round((samples / aggregate.samples) * 100) : 0
                        const latencyRatio =
                          primaryLatency !== null ? Math.max(8, Math.round((primaryLatency / maxLatency) * 100)) : 0
                        const bwText = removed ? null : compactBandwidth(bandwidthMap.get(row.key.identity.id))
                        return (
                          <tr
                            key={rowId}
                            onClick={() =>
                              setSelected({
                                id: rowId,
                                proxyId: row.key.identity.id,
                                transport: row.key.transport,
                              })
                            }
                            className={cn(
                              'group cursor-pointer transition-colors hover:bg-muted/40',
                              removed && 'opacity-65',
                            )}
                          >
                            <td className="px-3 py-2.5">
                              <div className="flex items-center gap-2">
                                <CountryFlag name={identity.name} code={proxy?.country} />
                                <div>
                                  <div className="font-medium text-foreground">{displayName}</div>
                                  <div className="text-[11px] text-muted-foreground">
                                      {identity.protocol.toUpperCase()} · {row.key.transport}
                                      {removed ? t('quality.table.removedSuffix') : ''}
                                    </div>
                                  </div>
                                </div>
                              </td>
                              <td className="min-w-36 px-3 py-2.5">
                                <div className="flex items-baseline justify-between gap-2">
                                  <span className={latencyClass(primaryLatency)}>{formatMs(primaryLatency)}</span>
                                  <span className="text-[11px] text-muted-foreground">
                                    {jitter !== null ? t('quality.table.jitterShort', { value: formatMs(jitter) }) : t('quality.metrics.p95Only', { value: formatMs(secondaryLatency) })}
                                  </span>
                                </div>
                                <div className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-muted">
                                  {latencyRatio > 0 && (
                                    <div
                                      className={cn('h-full rounded-full', latencyBarClass(primaryLatency))}
                                      style={{ width: `${latencyRatio}%` }}
                                    />
                                  )}
                                </div>
                              </td>
                              <td className="px-3 py-2.5">
                                <div className={lossClass(loss)}>{formatPercent(loss)}</div>
                                <div className="text-[11px] text-muted-foreground">
                                  {(row.stats.txPackets ?? 0) > 0
                                    ? t('quality.table.retransmitsShort', { count: row.stats.txRetransmits ?? 0 })
                                    : '—'}
                                </div>
                              </td>
                              <td className="px-3 py-2.5">
                                <div className={failureClass(failure)}>{formatPercent(failure)}</div>
                                <div className="text-[11px] text-muted-foreground">
                                  {t('quality.table.disconnectShort', { rate: formatPercent(disconnect) })}
                                </div>
                              </td>
                              <td className="px-3 py-2.5">
                                <div>{row.stats.peakDownload10s ? `${formatBinaryBytes(row.stats.peakDownload10s)}/s` : '—'}</div>
                                {bwText && <div className="text-[11px] text-muted-foreground">{bwText}</div>}
                              </td>
                              <td className="min-w-28 px-3 py-2.5">
                                <div className="flex items-baseline justify-between gap-2">
                                  <span>{formatNumber(samples)}</span>
                                  <span className="text-[11px] text-muted-foreground">
                                    {row.stats.connect.count < 20 ? t('quality.table.insufficientSamples') : `${sampleShare}%`}
                                  </span>
                                </div>
                              <div className="mt-1.5 h-1 w-full overflow-hidden rounded-full bg-muted">
                                <div
                                  className="h-full rounded-full bg-muted-foreground/45"
                                  style={{ width: `${Math.max(4, sampleShare)}%` }}
                                />
                              </div>
                            </td>
                            <td className="px-2 py-2.5 text-muted-foreground/50 group-hover:text-foreground">
                              <ChevronRight className="size-4" />
                            </td>
                          </tr>
                        )
                      })
                    ) : (
                      <tr>
                        <td colSpan={7} className="px-3 py-6 text-center text-muted-foreground">
                          {t('quality.table.noMatch')}
                        </td>
                      </tr>
                    )}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </>
      ) : (
        <p className="py-8 text-center text-xs text-muted-foreground">
          {t(overview ? 'quality.table.noData' : error ? 'quality.table.unavailable' : 'quality.table.loading')}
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
        <SheetContent side="bottom" className="h-[min(80%,680px)]">
          {selected && selectedMeta && (
            <ProxyQualityDetail
              key={`${hours}:${selected.id}`}
              hours={hours}
              selected={selected}
              fallbackRow={selectedRow}
              identity={selectedMeta.identity}
              displayName={selectedMeta.displayName}
              proxy={selectedMeta.proxy}
              removed={selectedRow ? isRemoved(selectedRow) : false}
              bandwidth={bandwidthMap.get(selected.proxyId)}
            />
          )}
        </SheetContent>
      </Sheet>
    </section>
  )
}
