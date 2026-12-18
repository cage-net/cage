import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useRouteTab } from '@/hooks/use-route-tab'
import { ArrowDown, ArrowUp, ChartColumnStacked, ChevronRight, Settings2 } from 'lucide-react'
import { backend } from '@/lib/backend'
import { formatDate, formatNumber } from '@/lib/format'
import { usePolledQuery } from '@/hooks/use-polled-query'
import { failureRate, getRouteLabel, getUsagePeriods, getUsageSorts, overviewUsageBars, totalBytes, usageApplications, usageBars, usageBreakdown, usageHeatmap, usageMetric, usageRange, usageSummary, usageTime, usageTrendSnapshot, USAGE_HOUR, USAGE_QUARTER_HOUR, type UsagePeriod, type UsageRow, type UsageSnapshot, type UsageSort } from '@/lib/usage'
import { countryFromCode, normalizeNodeLabel } from '@/lib/countries'
import { CountryFlag } from '@/components/common/CountryFlag'
import { PolicyIcon } from '@/components/common/PolicyIcon'
import { Badge } from '@/components/ui/badge'
import { TYPE_LABELS } from '@/lib/proxies'
import { formatBytes, type ProxyNode, type ProxyStatus } from '@/types'
import { PageActions } from '@/components/layout/PageActions'
import { PageTabs } from '@/components/layout/PageTabs'
import { AppIcon } from '@/components/common/AppIcon'
import { Metric } from '@/components/common/Metric'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { Segmented } from '@/components/ui/segmented'
import { Switch } from '@/components/ui/switch'

function useUsage(period: UsagePeriod, refresh: number, supported: boolean, application?: string, breakdownResolutionMs?: number) {
  const { t } = useTranslation('observability')
  const queryKey = JSON.stringify([period, application, breakdownResolutionMs])
  const { data: snapshot, error } = usePolledQuery<UsageSnapshot>({
    queryKey,
    enabled: !!backend && supported,
    refresh,
    fallbackError: t('usage.errors.loadFailed'),
    fetcher: () =>
      backend!.applicationUsage({
        operation: 'read',
        query: {
          ...usageRange(period),
          ...(application ? { application } : {}),
          ...(breakdownResolutionMs ? { breakdown: true, resolutionMs: breakdownResolutionMs } : {}),
        },
      }),
  })
  return { snapshot, error }
}

export function UsageTrend({ snapshot: source, period }: { snapshot: Pick<UsageSnapshot, 'since' | 'until' | 'resolutionMs' | 'history'>; period: UsagePeriod }) {
  const { t } = useTranslation('observability')
  const snapshot = usageTrendSnapshot(source, period)
  const bars = usageBars(snapshot)
  return <UsageTrendChart bars={bars} start={usageTime(snapshot.since)} end={usageTime(snapshot.until)} caption={t(snapshot.resolutionMs === 86_400_000 ? 'usage.trend.daily' : 'usage.trend.hourly')} label={usageTime} />
}

function UsageTrendChart({ bars, start, end, caption, label }: {
  bars: ReturnType<typeof overviewUsageBars>['bars']
  start: string
  end: string
  caption: string
  label: (time: number) => string
}) {
  const { t } = useTranslation(['observability', 'common'])
  const [focus, setFocus] = useState<number | null>(null)
  const peak = Math.max(1, ...bars.map(({ point }) => point ? totalBytes(point) : 0))
  const selected = bars.find(({ time }) => time === focus)
  const describe = (point: (typeof bars)[number]['point']) => point
    ? t('usage.trend.pointSummary', { upload: formatBytes(point.uploadBytes), download: formatBytes(point.downloadBytes), total: formatBytes(totalBytes(point)) })
    : t('usage.trend.noStats')
  return <section className="space-y-3" aria-label={t('usage.trend.title')}>
    <div className="flex min-h-5 flex-wrap items-baseline justify-between gap-2"><h2 className="text-[13px] font-semibold">{t('usage.trend.title')}</h2><p className="text-xs tabular-nums text-muted-foreground" aria-live="polite">{selected ? `${label(selected.time)} · ${describe(selected.point)}` : caption}</p></div>
    <div className={`flex h-32 items-end border-b border-border ${bars.length > 48 ? 'gap-px' : 'gap-1'}`} onMouseLeave={() => setFocus(null)}>
      {bars.map(({ time, point }) => <Button key={time} variant="ghost" className="relative h-full min-w-0 flex-1 items-end rounded-none p-0 hover:bg-muted/50" aria-label={t('usage.trend.barAria', { time: label(time), summary: describe(point) })} onFocus={() => setFocus(time)} onMouseEnter={() => setFocus(time)} onClick={() => setFocus(time)}>
        {point && totalBytes(point) > 0
          ? <span className="flex w-full flex-col overflow-hidden rounded-t-sm" style={{ height: `${Math.max(2, totalBytes(point) / peak * 100)}%` }}>
            <span className="w-full bg-upload" style={{ flexGrow: point.uploadBytes }} />
            <span className="w-full bg-brand" style={{ flexGrow: point.downloadBytes }} />
          </span>
          : <span className="mb-1 h-px w-full bg-border" />}
      </Button>)}
    </div>
    <div className="flex justify-between text-[11px] text-muted-foreground"><span>{start}</span><span className="flex items-center gap-3"><span className="flex items-center gap-1"><ArrowUp className="size-3 text-upload" />{t('common:direction.upload')}</span><span className="flex items-center gap-1"><ArrowDown className="size-3 text-brand" />{t('common:direction.download')}</span></span><span>{end}</span></div>
  </section>
}

export function Coverage({ snapshot }: { snapshot: Pick<UsageSnapshot, 'storageError' | 'dropped' | 'interrupted' | 'truncated' | 'availableSince' | 'evicted'> }) {
  const { t } = useTranslation('observability')
  return <div className="space-y-1 text-xs text-muted-foreground">
    {snapshot.storageError && <p role="alert" className="text-destructive">{t('usage.coverage.storageError', { error: snapshot.storageError })}</p>}
    {snapshot.dropped > 0 && <p role="alert" className="text-destructive">{t('usage.coverage.dropped', { count: snapshot.dropped })}</p>}
    {snapshot.interrupted && <p>{t('usage.coverage.interrupted')}</p>}
    {snapshot.truncated && <p>{t('usage.coverage.truncated')}</p>}
    {snapshot.availableSince !== null && <p>{t(snapshot.evicted ? 'usage.coverage.availableSinceEvicted' : 'usage.coverage.availableSince', { time: usageTime(snapshot.availableSince) })}</p>}
  </div>
}

function RouteBreakdown({ rows }: { rows: UsageRow[] }) {
  const { t } = useTranslation('observability')
  return <div className="divide-y divide-border">{rows.map((row) => <div key={row.route} className="flex items-center justify-between gap-3 py-3 text-[13px]"><div><p>{getRouteLabel(row.route)}</p><p className="mt-1 text-xs text-muted-foreground">{t('usage.routes.connections', { count: row.connections, formatted: formatNumber(row.connections) })}</p></div><span className="text-right text-xs tabular-nums text-muted-foreground">{row.route === 'observed' || row.route === 'blocked' ? t('usage.routes.noTraffic') : t('usage.routes.uploadDownload', { upload: formatBytes(row.uploadBytes), download: formatBytes(row.downloadBytes) })}</span></div>)}</div>
}

function UsageDetail({ application, name, period, refresh }: { application: string; name: string; period: UsagePeriod; refresh: number }) {
  const { t } = useTranslation('observability')
  const { snapshot, error } = useUsage(period, refresh, true, application)
  const summary = usageSummary(snapshot?.rows ?? [])
  const total = usageSummary(snapshot?.totals ?? [])
  const trafficAvailable = !snapshot?.rows.length || snapshot.rows.some((row) => row.route === 'proxy' || row.route === 'direct')
  const totalTrafficAvailable = !snapshot?.totals.length || snapshot.totals.some((row) => row.route === 'proxy' || row.route === 'direct')
  const periodLabel = getUsagePeriods().find((item) => item.value === period)?.label ?? ''
  return <>
    <div className="border-b border-border p-5 pr-12"><SheetTitle className="text-base font-semibold">{name}</SheetTitle><SheetDescription className="mt-1 text-xs text-muted-foreground">{t('usage.detail.subtitle', { period: periodLabel })}</SheetDescription></div>
    <div className="flex-1 space-y-6 overflow-y-auto p-5">
      {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
      {snapshot ? <><div className="grid grid-cols-2 gap-4"><Metric label={t('usage.metrics.upload')} value={trafficAvailable ? formatBytes(summary.uploadBytes) : '—'} /><Metric label={t('usage.metrics.download')} value={trafficAvailable ? formatBytes(summary.downloadBytes) : '—'} /></div><UsageTrend snapshot={snapshot} period={period} /><section><h2 className="text-[13px] font-semibold">{t('usage.routes.title')}</h2><RouteBreakdown rows={snapshot.rows} /></section><Outcomes stats={summary} /><section className="space-y-3"><h2 className="text-[13px] font-semibold">{t('usage.detail.allTimeTitle')}</h2><p className="text-xs text-muted-foreground">{snapshot.startedAt ? t('usage.detail.startedSince', { time: usageTime(snapshot.startedAt) }) : t('usage.detail.noAllTime')}</p><div className="grid grid-cols-2 gap-4"><Metric label={t('usage.detail.totalUpload')} value={totalTrafficAvailable ? formatBytes(total.uploadBytes) : '—'} /><Metric label={t('usage.detail.totalDownload')} value={totalTrafficAvailable ? formatBytes(total.downloadBytes) : '—'} /></div><p className="text-xs text-muted-foreground">{t('usage.detail.totalConnections', { count: total.connections, formatted: formatNumber(total.connections) })}</p></section><Coverage snapshot={snapshot} /></> : <p className="text-xs text-muted-foreground">{t(error ? 'usage.errors.detailUnavailable' : 'usage.loadingDetail')}</p>}
    </div>
  </>
}

const percent = (value: number | null) => value === null ? '—' : `${(value * 100).toFixed(1)}%`
const WEEKDAY_KEYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun'] as const
const dayLabel = (time: number) => formatDate(time, { month: 'numeric', day: 'numeric' })

function Outcomes({ stats }: { stats: ReturnType<typeof usageSummary> }) {
  const { t } = useTranslation('observability')
  const items = [
    [t('usage.outcomes.connected'), stats.connected],
    [t('usage.outcomes.connectFailed'), stats.connectFailed],
    [t('usage.outcomes.cancelled'), stats.cancelled],
    [t('usage.outcomes.transferErrors'), stats.transferErrors],
  ] as const
  return <section className="space-y-3"><h2 className="text-[13px] font-semibold">{t('usage.outcomes.title')}</h2><Metric label={t('usage.outcomes.failureRate')} value={percent(failureRate(stats))} />
    <div className="divide-y divide-border">{items.map(([label, value]) => <div key={label} className="flex justify-between gap-3 py-2.5 text-[13px]"><span>{label}</span><span className="tabular-nums text-muted-foreground">{t('usage.outcomes.count', { count: value })}</span></div>)}</div>
  </section>
}

type RankItem = { key: string; leading?: ReactNode; title: string; badge?: string; note?: string; value: string; detail: string; aside?: string; share: number; onSelect?: () => void }
function Ranking({ items, empty }: { items: RankItem[]; empty: string }) {
  if (!items.length) return <p className="py-8 text-center text-[13px] text-muted-foreground">{empty}</p>
  return <div className="-mx-2 space-y-0.5">{items.map((item) => {
    const content = <>{item.leading}<div className="min-w-0 flex-1">
      <div className="flex items-center justify-between gap-3"><div className="flex min-w-0 items-center gap-2"><p className="truncate text-[13px] font-medium">{item.title}</p>{item.badge && <Badge variant="secondary" className="shrink-0 font-normal">{item.badge}</Badge>}{item.note && <span className="truncate text-xs text-muted-foreground">{item.note}</span>}</div><p className="shrink-0 text-xs tabular-nums">{item.value}</p></div>
      <div className="mt-1.5 h-1 overflow-hidden rounded-full bg-muted" aria-hidden="true"><div className="h-full rounded-full bg-brand" style={{ width: `${Math.min(1, item.share) * 100}%` }} /></div>
      <div className="mt-1 flex justify-between gap-3 text-xs text-muted-foreground"><p className="truncate">{item.detail}</p>{item.aside && <p className="shrink-0 tabular-nums">{item.aside}</p>}</div>
    </div>{item.onSelect && <ChevronRight className="size-4 shrink-0 text-muted-foreground/50" />}</>
    return item.onSelect
      ? <Button key={item.key} variant="ghost" className="h-auto w-full justify-start gap-3 px-2 py-2 text-left font-normal" onClick={item.onSelect}>{content}</Button>
      : <div key={item.key} className="flex items-center gap-3 border border-transparent px-2 py-2">{content}</div>
  })}</div>
}

function OverviewUsageTrend({ snapshot: source, period }: { snapshot: UsageSnapshot; period: UsagePeriod }) {
  const { t } = useTranslation('observability')
  const snapshot = usageTrendSnapshot(source, period)
  const { daily, bars } = overviewUsageBars(snapshot)
  const label = daily ? dayLabel : usageTime
  const caption = t(daily ? 'usage.trend.daily' : snapshot.resolutionMs === USAGE_QUARTER_HOUR ? 'usage.trend.quarterHour' : 'usage.trend.hourly')
  return <UsageTrendChart bars={bars} start={label(bars[0]?.time ?? snapshot.since)} end={label(snapshot.until)} caption={caption} label={label} />
}

function UsageHeatmap({ snapshot }: { snapshot: UsageSnapshot }) {
  const { t } = useTranslation('observability')
  const [focus, setFocus] = useState<[number, number] | null>(null)
  const cells = usageHeatmap(snapshot.history)
  const peak = Math.max(1, ...cells.flat())
  const weekdays = WEEKDAY_KEYS.map((key) => t(`usage.weekdays.${key}`))
  return <section className="space-y-3" aria-label={t('usage.heatmap.ariaLabel')}>
    <div className="flex min-h-5 flex-wrap items-baseline justify-between gap-2"><h2 className="text-[13px] font-semibold">{t('usage.heatmap.title')}</h2><p className="text-xs tabular-nums text-muted-foreground" aria-live="polite">{focus ? t('usage.heatmap.slotSummary', { weekday: weekdays[focus[0]], start: focus[1], end: focus[1] + 1, traffic: formatBytes(cells[focus[0]][focus[1]]) }) : t('usage.heatmap.caption')}</p></div>
    <div className="space-y-1" onMouseLeave={() => setFocus(null)}>
      {cells.map((row, day) => <div key={day} className="flex items-center gap-1"><span className="w-8 shrink-0 text-[11px] text-muted-foreground">{weekdays[day]}</span>
        {row.map((value, hour) => <span key={hour} className="h-4 min-w-0 flex-1 overflow-hidden rounded-[2px] bg-muted" onMouseEnter={() => setFocus([day, hour])}>{value > 0 && <span className="block size-full bg-brand" style={{ opacity: Math.max(0.12, value / peak) }} />}</span>)}
      </div>)}
      <div className="flex gap-1 pl-9 text-[11px] text-muted-foreground">{[0, 6, 12, 18].map((hour) => <span key={hour} className="flex-[6]">{hour}:00</span>)}</div>
    </div>
  </section>
}

type View = 'overview' | 'applications' | 'outbounds' | 'regions'

const marker = (icon: ReactNode) => <span className="flex w-5 shrink-0 justify-center text-muted-foreground">{icon}</span>

export function UsageView({ status, proxies = [], onOpenQuality }: { status: ProxyStatus | null; proxies?: ProxyNode[]; onOpenQuality?: (proxy: string) => void }) {
  const { t } = useTranslation(['observability', 'common'])
  const views: { value: View; label: string }[] = [
    { value: 'overview', label: t('usage.tabs.overview') },
    { value: 'applications', label: t('usage.tabs.applications') },
    { value: 'outbounds', label: t('usage.tabs.outbounds') },
    { value: 'regions', label: t('usage.tabs.regions') },
  ]
  const regionName = (code: string) => code === 'LAN' ? t('common:labels.lan') : countryFromCode(code)?.name ?? (code || t('usage.unknownRegion'))
  const supported = !!status?.capabilities?.includes('applicationUsage')
  const [view, setView] = useRouteTab<View>('overview')
  const [period, setPeriod] = useState<UsagePeriod>('today')
  const [sort, setSort] = useState<UsageSort>('traffic')
  const [shown, setShown] = useState(50)
  const [refresh, setRefresh] = useState(0)
  const resolutionMs = period === 'today' && status?.capabilities?.includes('applicationUsageQuarterHour')
    ? USAGE_QUARTER_HOUR
    : USAGE_HOUR
  const { snapshot, error } = useUsage(period, refresh, supported, undefined, resolutionMs)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [draft, setDraft] = useState(false)
  const [busy, setBusy] = useState(false)
  const [saveError, setSaveError] = useState('')
  const [selected, setSelected] = useState<{ application: string; name: string } | null>(null)
  const breakdown = usageBreakdown(snapshot?.rows ?? [])
  const apps = usageApplications(breakdown.applications)
  const summary = usageSummary(breakdown.applications)
  const trafficAvailable = snapshot?.startedAt !== null && (!breakdown.applications.length || breakdown.applications.some((row) => row.route === 'proxy' || row.route === 'direct'))
  const openSettings = () => { setDraft(snapshot?.enabled ?? false); setSaveError(''); setSettingsOpen(true) }
  const save = async () => {
    if (!backend || busy) return
    setBusy(true); setSaveError('')
    try { await backend.applicationUsage({ operation: 'configure', enabled: draft }); setSettingsOpen(false); setRefresh((n) => n + 1) }
    catch (reason) { setSaveError(typeof reason === 'string' ? reason : t('usage.errors.saveFailed')) }
    finally { setBusy(false) }
  }
  const show = (next: View) => { setView(next); setShown(50) }
  const share = (value: number) => t('usage.share', { percent: percent(value) })
  const connectionsText = (count: number) => t('usage.routes.connections', { count, formatted: formatNumber(count) })
  const traffic = (item: { trafficObserved: boolean; uploadBytes: number; downloadBytes: number }) => item.trafficObserved ? formatBytes(totalBytes(item)) : t('usage.routes.noTraffic')
  const directions = (item: { trafficObserved: boolean; uploadBytes: number; downloadBytes: number }) => item.trafficObserved ? `↑ ${formatBytes(item.uploadBytes)}  ↓ ${formatBytes(item.downloadBytes)}` : undefined
  const appItems = (rankSort: UsageSort): RankItem[] => usageMetric(apps, rankSort).map(({ item: app, share: value }) => ({
    key: app.application,
    leading: <AppIcon path={app.path} identifier={app.identifier} name={app.name} className="size-8 shrink-0 rounded-lg" />,
    title: app.name,
    value: rankSort === 'traffic' ? traffic(app) : rankSort === 'connections' ? t('usage.connectionsShort', { formatted: formatNumber(app.connections) }) : percent(failureRate(app)),
    detail: rankSort === 'failure' ? t('usage.failureDetail', { failed: formatNumber(app.connectFailed), total: formatNumber(app.connected + app.connectFailed) }) : `${share(value)} · ${connectionsText(app.connections)}${app.observed ? ` · ${t('usage.observedCount', { formatted: formatNumber(app.observed) })}` : ''}${app.blocked ? ` · ${t('usage.blockedCount', { formatted: formatNumber(app.blocked) })}` : ''}`,
    aside: directions(app),
    share: value,
    onSelect: () => setSelected(app),
  }))
  const outboundItems: RankItem[] = usageMetric(breakdown.outbounds, 'traffic').map(({ item, share: value }) => {
    const isProxy = item.rows.some((row) => row.route === 'proxy')
    const proxy = isProxy ? proxies.find((node) => node.name === item.key) : undefined
    return {
      key: item.key, leading: marker(<PolicyIcon policy={item.key} country={proxy?.country} kind={isProxy ? 'proxy' : 'direct'} />), title: normalizeNodeLabel(item.key).name, value: traffic(item), aside: directions(item), share: value,
      badge: proxy && TYPE_LABELS[proxy.type], note: proxy && `${proxy.server.includes(':') ? `[${proxy.server}]` : proxy.server}:${proxy.port}`,
      detail: t('usage.outboundDetail', { share: share(value), connections: connectionsText(item.connections), rate: percent(failureRate(item)) }),
      onSelect: onOpenQuality && isProxy ? () => onOpenQuality(item.key) : undefined,
    }
  })
  const regionItems: RankItem[] = usageMetric(breakdown.regions, 'traffic').map(({ item, share: value }) => ({
    key: item.key, leading: marker(<CountryFlag code={item.key} decorative />), title: regionName(item.key), value: traffic(item), aside: directions(item), share: value,
    detail: `${share(value)} · ${connectionsText(item.connections)}${item.blocked ? ` · ${t('usage.blockedCount', { formatted: formatNumber(item.blocked) })}` : ''}`,
  }))
  const top = (title: string, target: View, items: RankItem[], empty: string) => <section className="min-w-0" aria-label={title}>
    <div className="mb-2 flex h-7 items-center justify-between gap-2"><h2 className="text-[13px] font-semibold">{title}</h2>{items.length > 5 && <Button variant="ghost" size="sm" onClick={() => show(target)}>{t('usage.viewAll')}</Button>}</div>
    <Ranking items={items.slice(0, 5)} empty={empty} />
  </section>
  const list = (items: RankItem[], empty: string, more: string) => <>
    <Ranking items={items.slice(0, shown)} empty={empty} />
    {items.length > shown && <Button variant="outline" size="sm" className="mt-3" onClick={() => setShown((value) => value + 50)}>{t('usage.loadMore', { more, remaining: formatNumber(items.length - shown) })}</Button>}
  </>
  const unavailable = !supported || (!snapshot && !!error)
  const notEnabled = supported && !!snapshot && !snapshot.enabled && snapshot.startedAt === null
  const emptyView = unavailable || notEnabled || !snapshot
  return <>
    {emptyView ? (
      <div className="flex flex-1 flex-col items-center justify-center gap-3 pb-10 text-center">
        {unavailable ? (
          <>
            <span className="grid size-10 place-items-center rounded-lg bg-muted text-muted-foreground"><ChartColumnStacked className="size-5" /></span>
            <p className="text-sm font-medium text-foreground">{t('usage.unavailable.title')}</p>
            <p role={!supported ? undefined : 'alert'} className="max-w-sm text-xs leading-relaxed text-muted-foreground">
              {!supported ? t(status ? 'usage.unavailable.outdated' : 'usage.unavailable.disconnected') : error}
            </p>
          </>
        ) : notEnabled ? (
          <>
            <span className="grid size-10 place-items-center rounded-lg bg-muted text-muted-foreground"><ChartColumnStacked className="size-5" /></span>
            <p className="text-sm font-medium text-foreground">{t('usage.disabled.title')}</p>
            <p className="max-w-sm text-xs leading-relaxed text-muted-foreground">{t('usage.disabled.description')}</p>
            {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
            <Button variant="outline" size="sm" className="mt-1" onClick={openSettings}>{t('usage.disabled.openSettings')}</Button>
          </>
        ) : (
          <p className="text-sm text-muted-foreground">{t('usage.loading')}</p>
        )}
      </div>
    ) : (
      <div className="space-y-6">
        <PageTabs label={t('usage.tabs.ariaLabel')} value={view} options={views} onChange={show} />
        <PageActions>
          {view === 'applications' && <Segmented label={t('usage.toolbar.sortLabel')} value={sort} options={getUsageSorts()} onChange={(value) => { setSort(value); setShown(50) }} />}
          <Segmented label={t('usage.toolbar.periodLabel')} value={period} options={getUsagePeriods()} onChange={(value) => { setPeriod(value); setShown(50) }} />
          <Button variant="ghost" size="icon-sm" aria-label={t('usage.toolbar.settingsAria')} onClick={openSettings}><Settings2 /></Button>
        </PageActions>
        {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
        {!snapshot.enabled && <div className="flex items-center justify-between gap-4 rounded-xl border border-border bg-card p-4"><div><p className="text-[13px] font-medium">{t('usage.disabled.pausedTitle')}</p><p className="mt-1 text-xs text-muted-foreground">{t('usage.disabled.description')}</p></div><Button variant="outline" size="sm" onClick={openSettings}>{t('usage.disabled.openSettings')}</Button></div>}
        {view === 'overview' && <>
          <div className="grid grid-cols-2 gap-5 border-b border-border pb-5 lg:grid-cols-4"><Metric label={t('usage.metrics.upload')} value={trafficAvailable ? formatBytes(summary.uploadBytes) : '—'} /><Metric label={t('usage.metrics.download')} value={trafficAvailable ? formatBytes(summary.downloadBytes) : '—'} /><Metric label={t('usage.metrics.connections')} value={snapshot.startedAt !== null ? formatNumber(summary.connections) : '—'} detail={summary.observed ? t('usage.metrics.includesObserved', { formatted: formatNumber(summary.observed) }) : undefined} /><Metric label={t('usage.metrics.failureRate')} value={snapshot.startedAt !== null ? percent(failureRate(summary)) : '—'} detail={summary.blocked ? t('usage.metrics.rejectedConnections', { formatted: formatNumber(summary.blocked) }) : undefined} /></div>
          <OverviewUsageTrend snapshot={snapshot} period={period} />
          {period !== 'today' && <UsageHeatmap snapshot={snapshot} />}
          <div className="grid gap-6 lg:grid-cols-2">
            {top(t('usage.tabs.applications'), 'applications', appItems('traffic'), t('usage.empty.apps'))}
            {top(t('usage.tabs.outbounds'), 'outbounds', outboundItems, t('usage.empty.nodes'))}
            {top(t('usage.tabs.regions'), 'regions', regionItems, t('usage.empty.regions'))}
          </div>
        </>}
        {view === 'applications' && <section aria-label={t('usage.tabs.applications')}><div className="mb-2 flex min-h-7 flex-wrap items-center justify-between gap-2"><h2 className="text-[13px] font-semibold">{t('usage.sections.appsWithCount', { count: apps.length })}</h2></div>{list(appItems(sort), t('usage.empty.apps'), t('usage.moreApps'))}</section>}
        {view === 'outbounds' && <section aria-label={t('usage.tabs.outbounds')}><div className="mb-2 flex min-h-7 items-center justify-between gap-2"><h2 className="text-[13px] font-semibold">{t('usage.tabs.outbounds')}</h2><p className="text-xs text-muted-foreground">{t('usage.sections.sortedByTraffic')}</p></div>{list(outboundItems, t('usage.empty.nodes'), t('usage.moreNodes'))}</section>}
        {view === 'regions' && <section aria-label={t('usage.tabs.regions')}><div className="mb-2 flex min-h-7 items-center justify-between gap-2"><h2 className="text-[13px] font-semibold">{t('usage.tabs.regions')}</h2><p className="text-xs text-muted-foreground">{t('usage.sections.byDestinationRegion')}</p></div>{list(regionItems, t('usage.empty.regions'), t('usage.moreRegions'))}</section>}
        <Coverage snapshot={snapshot} /><p className="text-xs text-muted-foreground">{t('usage.footnote')}</p>
      </div>
    )}
    <Dialog open={settingsOpen} onOpenChange={(open) => { if (!busy) setSettingsOpen(open) }}><DialogContent className="space-y-5"><div><DialogTitle className="text-base font-semibold">{t('usage.settings.title')}</DialogTitle><DialogDescription className="mt-2 text-xs leading-relaxed text-muted-foreground">{t('usage.settings.description')}</DialogDescription></div><div className="flex items-center justify-between gap-4"><div><p id="usage-enabled-label" className="text-[13px] font-medium">{t('usage.settings.toggleLabel')}</p><p className="mt-1 text-xs text-muted-foreground">{t('usage.settings.toggleHint')}</p></div><Switch aria-labelledby="usage-enabled-label" checked={draft} disabled={busy} onCheckedChange={setDraft} /></div><p className="text-xs text-muted-foreground">{t('usage.settings.clearHint')}</p>{saveError && <p role="alert" className="text-xs text-destructive">{saveError}</p>}<div className="flex justify-end gap-2"><Button variant="outline" disabled={busy} onClick={() => setSettingsOpen(false)}>{t('common:actions.cancel')}</Button><Button disabled={busy} onClick={() => void save()}>{t(busy ? 'common:actions.saving' : 'common:actions.save')}</Button></div></DialogContent></Dialog>
    <Sheet open={selected !== null} onOpenChange={(open) => { if (!open) setSelected(null) }}><SheetContent>{selected && <UsageDetail key={selected.application} application={selected.application} name={selected.name} period={period} refresh={refresh} />}</SheetContent></Sheet>
  </>
}
