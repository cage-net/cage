import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronRight, ListFilter, Settings2 } from 'lucide-react'
import { backend } from '@/lib/backend'
import { formatNumber, formatPercent } from '@/lib/format'
import { usePolledQuery } from '@/hooks/use-polled-query'
import { getRouteLabel, getUsagePeriods, usageRange, usageTime, usageBars, usageTrendSnapshot, type UsagePeriod, type UsageRoute } from '@/lib/usage'
import { ruleSummary, ruleFailureRate, ruleVersions, type RuleSort, type RuleUsageQuery, type RuleUsageSnapshot, type RuleUsageRow } from '@/lib/rule-usage'
import { formatBytes, type ProxyStatus } from '@/types'
import { UsageTrend, Coverage } from './UsageView'
import { Metric } from '@/components/common/Metric'
import { PageActions } from '@/components/layout/PageActions'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { Segmented } from '@/components/ui/segmented'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Switch } from '@/components/ui/switch'

const USAGE_ROUTE_VALUES: readonly UsageRoute[] = ['proxy', 'direct', 'blocked', 'observed']
type TrendMetric = 'traffic' | 'connections' | 'connectFailed'
function RuleTrend({ snapshot: source, metric, period }: { snapshot: RuleUsageSnapshot; metric: TrendMetric; period: UsagePeriod }) {
  const { t } = useTranslation('observability')
  const snapshot = usageTrendSnapshot(source, period)
  const [focus, setFocus] = useState<number | null>(null)
  if (metric === 'traffic') return <UsageTrend snapshot={source} period={period} />
  const bars = usageBars(snapshot)
  const points = new Map(snapshot.history.map((point) => [point.time, point]))
  const value = (time: number) => points.get(time)?.[metric] ?? null
  const activeFocus = bars.some((bar) => bar.time === focus) ? focus : null
  const peak = Math.max(1, ...snapshot.history.map((point) => point[metric]))
  const title = t(metric === 'connections' ? 'ruleUsage.trend.hitsTitle' : 'ruleUsage.trend.failedTitle')
  const formatCount = (n: number | null) => n === null ? t('usage.trend.noStats') : t('ruleUsage.trend.count', { count: n, formatted: formatNumber(n) })
  return <section className="space-y-3" aria-label={title}>
    <div className="flex min-h-5 items-baseline justify-between gap-3"><h2 className="text-[13px] font-semibold">{title}</h2><p className="text-xs tabular-nums text-muted-foreground" aria-live="polite">{activeFocus === null ? t('ruleUsage.trend.caption') : `${usageTime(activeFocus)} · ${formatCount(value(activeFocus))}`}</p></div>
    <div className="flex h-32 items-end gap-1 border-b border-border" onMouseLeave={() => setFocus(null)}>{bars.map(({ time }) => <Button key={time} variant="ghost" className="relative h-full min-w-0 flex-1 items-end rounded-none p-0 hover:bg-muted/50" aria-label={t('usage.trend.barAria', { time: usageTime(time), summary: formatCount(value(time)) })} onMouseEnter={() => setFocus(time)} onFocus={() => setFocus(time)} onClick={() => setFocus(time)}>{value(time) === null ? <span className="mb-1 h-px w-full bg-border" /> : <span className={`w-full rounded-t-sm ${metric === 'connectFailed' ? 'bg-destructive/70' : 'bg-brand'}`} style={{ height: `${Math.max(0.5, value(time)! / peak * 100)}%` }} />}</Button>)}</div>
    <div className="flex justify-between text-[11px] text-muted-foreground"><span>{usageTime(snapshot.since)}</span><span>{usageTime(snapshot.until)}</span></div>
  </section>
}
function useRules(period: UsagePeriod, refresh: number, supported: boolean, filter: RuleUsageQuery) {
  const { t } = useTranslation('observability')
  const queryKey = JSON.stringify([period, filter])
  const { data: snapshot, error } = usePolledQuery<RuleUsageSnapshot>({
    queryKey,
    enabled: !!backend && supported,
    refresh,
    fallbackError: t('ruleUsage.errors.loadFailed'),
    fetcher: () => backend!.ruleUsage({ operation: 'read', query: { ...usageRange(period), ...filter } }),
  })
  return { snapshot, error }
}
function Results({ rows }: { rows: RuleUsageRow[] }) {
  const { t } = useTranslation('observability')
  const summary = ruleSummary(rows)
  const items = [
    [t('ruleUsage.results.connected'), summary.connected],
    [t('ruleUsage.results.connectFailed'), summary.connectFailed],
    [t('ruleUsage.results.cancelled'), summary.cancelled],
    [t('ruleUsage.results.transferErrors'), summary.transferErrors],
  ] as const
  return <div className="grid grid-cols-2 gap-4 text-[13px]">{items.map(([label, count]) => <div key={label}><p className="text-xs text-muted-foreground">{label}</p><p className="mt-1 tabular-nums">{formatNumber(count)}</p></div>)}</div>
}
function RuleDetail({ rule, period, refresh, route, metric }: { rule: { ruleId: string; revision: string; text: string }; period: UsagePeriod; refresh: number; route?: UsageRoute; metric: TrendMetric }) {
  const { t } = useTranslation('observability')
  const { snapshot, error } = useRules(period, refresh, true, { ruleId: rule.ruleId, revision: rule.revision, route })
  const summary = ruleSummary(snapshot?.rows ?? [])
  const total = ruleSummary(snapshot?.totals ?? [])
  const traffic = snapshot?.rows.some((row) => row.route === 'proxy' || row.route === 'direct')
  const periodLabel = getUsagePeriods().find((item) => item.value === period)?.label ?? ''
  return <><div className="border-b border-border p-5 pr-12"><SheetTitle className="text-base font-semibold">{t('ruleUsage.detail.title')}</SheetTitle><SheetDescription className="mt-2 break-all font-mono text-xs text-muted-foreground">{rule.text}</SheetDescription><p className="mt-2 text-xs text-muted-foreground">{t('ruleUsage.detail.meta', { rev: rule.revision.slice(0, 8), period: periodLabel })}{route ? ` · ${getRouteLabel(route)}` : ''}</p></div><div className="flex-1 space-y-6 overflow-y-auto p-5">
    {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
    {snapshot ? <><div className="grid grid-cols-2 gap-4"><Metric label={t('ruleUsage.metrics.hits')} value={formatNumber(summary.connections)} /><Metric label={t('ruleUsage.metrics.failureRate')} value={formatPercent(ruleFailureRate(summary))} /></div><RuleTrend snapshot={snapshot} metric={metric} period={period} /><Results rows={snapshot.rows} /><section><h3 className="text-[13px] font-semibold">{t('usage.routes.title')}</h3><div className="divide-y divide-border">{snapshot.rows.map((row) => <div key={row.route} className="flex justify-between gap-3 py-3 text-xs"><span>{t('ruleUsage.detail.routeCount', { route: getRouteLabel(row.route), count: formatNumber(row.connections) })}</span><span className="text-muted-foreground">{row.route === 'blocked' || row.route === 'observed' ? t('usage.routes.noTraffic') : `↑ ${formatBytes(row.uploadBytes)}  ↓ ${formatBytes(row.downloadBytes)}`}</span></div>)}</div></section><div className="grid grid-cols-2 gap-4"><Metric label={t('usage.metrics.upload')} value={traffic ? formatBytes(summary.uploadBytes) : '—'} /><Metric label={t('usage.metrics.download')} value={traffic ? formatBytes(summary.downloadBytes) : '—'} /></div><section className="space-y-3"><h3 className="text-[13px] font-semibold">{t('ruleUsage.detail.revisionTotals')}</h3><p className="text-xs text-muted-foreground">{snapshot.startedAt ? t('usage.detail.startedSince', { time: usageTime(snapshot.startedAt) }) : t('usage.detail.noAllTime')}</p><p className="text-[13px] tabular-nums">{t('ruleUsage.detail.totalsSummary', { hits: formatNumber(total.connections), failed: formatNumber(total.connectFailed) })}</p><div className="grid grid-cols-2 gap-4"><Metric label={t('usage.detail.totalUpload')} value={snapshot.totals.some((row) => row.route === 'proxy' || row.route === 'direct') ? formatBytes(total.uploadBytes) : '—'} /><Metric label={t('usage.detail.totalDownload')} value={snapshot.totals.some((row) => row.route === 'proxy' || row.route === 'direct') ? formatBytes(total.downloadBytes) : '—'} /></div><Results rows={snapshot.totals} /></section><Coverage snapshot={snapshot} /></> : <p className="text-xs text-muted-foreground">{t(error ? 'ruleUsage.errors.unavailable' : 'ruleUsage.loading')}</p>}
  </div></>
}

export function RuleUsage({ status }: { status: ProxyStatus | null }) {
  const { t } = useTranslation(['observability', 'common'])
  const usagePeriods = getUsagePeriods()
  const supported = !!status?.capabilities?.includes('ruleUsage')
  const [period, setPeriod] = useState<UsagePeriod>('today')
  const [route, setRoute] = useState<UsageRoute | ''>('')
  const [sort, setSort] = useState<RuleSort>('hits')
  const [metric, setMetric] = useState<TrendMetric>('traffic')
  const [filterOpen, setFilterOpen] = useState(false)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [draft, setDraft] = useState(false)
  const [busy, setBusy] = useState(false)
  const [saveError, setSaveError] = useState('')
  const [refresh, setRefresh] = useState(0)
  const [shown, setShown] = useState(50)
  const [selected, setSelected] = useState<{ ruleId: string; revision: string; text: string } | null>(null)
  const { snapshot, error } = useRules(period, refresh, supported, route ? { route } : {})
  const rows = ruleVersions(snapshot?.rows ?? [], sort)
  const summary = ruleSummary(snapshot?.rows ?? [])
  const traffic = !!snapshot?.startedAt && (!snapshot.rows.length || snapshot.rows.some((row) => row.route === 'proxy' || row.route === 'direct'))
  const openSettings = () => { setDraft(snapshot?.enabled ?? false); setSaveError(''); setSettingsOpen(true) }
  const save = async () => {
    if (!backend || busy) return
    setBusy(true); setSaveError('')
    try { await backend.ruleUsage({ operation: 'configure', enabled: draft }); setSettingsOpen(false); setRefresh((value) => value + 1) }
    catch (reason) { setSaveError(typeof reason === 'string' ? reason : t('usage.errors.saveFailed')) }
    finally { setBusy(false) }
  }
  return <div className="space-y-6" aria-label={t('ruleUsage.ariaLabel')}>
    <PageActions>
      <div className="flex flex-wrap items-center justify-end gap-3">
        <Segmented label={t('ruleUsage.periodAria')} value={period} options={usagePeriods} onChange={(value) => { setPeriod(value); setShown(50) }} />
        <div className="flex items-center gap-2">
          <Button variant="outline" size="sm" onClick={() => setFilterOpen(true)}><ListFilter />{t('ruleUsage.filterAndSort')}{route ? t('ruleUsage.filteredSuffix') : ''}</Button>
          <Button variant="ghost" size="icon-sm" aria-label={t('ruleUsage.settingsAria')} disabled={!snapshot} onClick={openSettings}><Settings2 /></Button>
        </div>
      </div>
    </PageActions>
    {!supported ? <p className="text-sm text-muted-foreground">{t(status ? 'ruleUsage.unsupported.outdated' : 'ruleUsage.unsupported.disconnected')}</p> : <>
      {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
      {snapshot && !snapshot.enabled && <div className="flex items-center justify-between gap-4 rounded-xl border border-border bg-card p-4"><div><p className="text-[13px] font-medium">{t(snapshot.startedAt ? 'ruleUsage.disabled.pausedTitle' : 'ruleUsage.disabled.offTitle')}</p><p className="mt-1 text-xs text-muted-foreground">{t('ruleUsage.disabled.description')}</p></div><Button variant="outline" size="sm" onClick={openSettings}>{t('ruleUsage.disabled.openSettings')}</Button></div>}
      {snapshot ? <><div className="grid grid-cols-2 gap-5 border-b border-border pb-5 lg:grid-cols-4"><Metric label={t('ruleUsage.metrics.hits')} value={snapshot.startedAt ? formatNumber(summary.connections) : '—'} /><Metric label={t('ruleUsage.metrics.failureRate')} value={formatPercent(ruleFailureRate(summary))} /><Metric label={t('usage.metrics.upload')} value={traffic ? formatBytes(summary.uploadBytes) : '—'} /><Metric label={t('usage.metrics.download')} value={traffic ? formatBytes(summary.downloadBytes) : '—'} /></div><RuleTrend snapshot={snapshot} metric={metric} period={period} /><section aria-label={t('ruleUsage.ranking.title')}><div className="mb-2 flex justify-between"><h2 className="text-[13px] font-semibold">{t('ruleUsage.ranking.title')}</h2><p className="text-xs text-muted-foreground">{t(sort === 'hits' ? 'ruleUsage.ranking.sortedByHits' : sort === 'traffic' ? 'ruleUsage.ranking.sortedByTraffic' : 'ruleUsage.ranking.sortedByFailed')}</p></div>
        {rows.length ? <div className="divide-y divide-border">{rows.slice(0, shown).map((rule) => <Button key={`${rule.ruleId}:${rule.revision}`} variant="ghost" className="h-auto w-full justify-start gap-3 rounded-none px-1 py-3 text-left font-normal" onClick={() => setSelected(rule)}><div className="min-w-0 flex-1"><p className="truncate font-mono text-xs">{rule.text}</p><p className="mt-1 truncate text-xs text-muted-foreground">{t('ruleUsage.ranking.rowMeta', { rev: rule.revision.slice(0, 8), target: rule.target, hits: formatNumber(rule.connections) })}{rule.connectFailed ? t('ruleUsage.ranking.rowFailedSuffix', { failed: formatNumber(rule.connectFailed) }) : ''}</p></div><span className="shrink-0 text-xs tabular-nums">{rule.trafficObserved ? formatBytes(rule.uploadBytes + rule.downloadBytes) : t('usage.routes.noTraffic')}</span><ChevronRight className="size-4 shrink-0 text-muted-foreground" /></Button>)}</div> : <p className="py-8 text-center text-[13px] text-muted-foreground">{t('ruleUsage.ranking.empty')}</p>}
        {rows.length > shown && <Button variant="outline" size="sm" className="mt-3" onClick={() => setShown((value) => value + 50)}>{t('ruleUsage.ranking.loadMore', { remaining: rows.length - shown })}</Button>}
      </section><Coverage snapshot={snapshot} /><p className="text-xs text-muted-foreground">{t('ruleUsage.footnote')}</p></> : !error && <p className="text-sm text-muted-foreground">{t('ruleUsage.loading')}</p>}
    </>}
    <Dialog open={filterOpen} onOpenChange={setFilterOpen}><DialogContent className="space-y-5"><div><DialogTitle className="text-base font-semibold">{t('ruleUsage.filterDialog.title')}</DialogTitle><DialogDescription className="mt-1 text-xs text-muted-foreground">{t('ruleUsage.filterDialog.description')}</DialogDescription></div><div className="space-y-2"><p id="rule-route-label" className="text-[13px]">{t('ruleUsage.filterDialog.routeLabel')}</p><Select value={route || 'all'} onValueChange={(value) => { setRoute(value === 'all' ? '' : value as UsageRoute); setShown(50) }}><SelectTrigger aria-labelledby="rule-route-label" className="w-full"><SelectValue>{route ? getRouteLabel(route) : t('ruleUsage.filterDialog.allRoutes')}</SelectValue></SelectTrigger><SelectContent><SelectItem value="all">{t('ruleUsage.filterDialog.allRoutes')}</SelectItem>{USAGE_ROUTE_VALUES.map((value) => <SelectItem key={value} value={value}>{getRouteLabel(value)}</SelectItem>)}</SelectContent></Select></div><div className="space-y-2"><p id="rule-sort-label" className="text-[13px]">{t('ruleUsage.filterDialog.sortLabel')}</p><Select value={sort} onValueChange={(value) => setSort(value as RuleSort)}><SelectTrigger aria-labelledby="rule-sort-label" className="w-full"><SelectValue>{t(sort === 'hits' ? 'ruleUsage.filterDialog.hits' : sort === 'traffic' ? 'ruleUsage.filterDialog.traffic' : 'ruleUsage.filterDialog.connectFailed')}</SelectValue></SelectTrigger><SelectContent><SelectItem value="hits">{t('ruleUsage.filterDialog.hits')}</SelectItem><SelectItem value="traffic">{t('ruleUsage.filterDialog.traffic')}</SelectItem><SelectItem value="failed">{t('ruleUsage.filterDialog.connectFailed')}</SelectItem></SelectContent></Select></div><div className="space-y-2"><p id="rule-trend-label" className="text-[13px]">{t('ruleUsage.filterDialog.trendLabel')}</p><Select value={metric} onValueChange={(value) => setMetric(value as TrendMetric)}><SelectTrigger aria-labelledby="rule-trend-label" className="w-full"><SelectValue>{t(metric === 'traffic' ? 'ruleUsage.filterDialog.traffic' : metric === 'connections' ? 'ruleUsage.filterDialog.hits' : 'ruleUsage.filterDialog.connectFailed')}</SelectValue></SelectTrigger><SelectContent><SelectItem value="traffic">{t('ruleUsage.filterDialog.traffic')}</SelectItem><SelectItem value="connections">{t('ruleUsage.filterDialog.hits')}</SelectItem><SelectItem value="connectFailed">{t('ruleUsage.filterDialog.connectFailed')}</SelectItem></SelectContent></Select></div><div className="flex justify-end"><Button onClick={() => setFilterOpen(false)}>{t('common:actions.done')}</Button></div></DialogContent></Dialog>
    <Dialog open={settingsOpen} onOpenChange={(open) => { if (!busy) setSettingsOpen(open) }}><DialogContent className="space-y-5"><div><DialogTitle className="text-base font-semibold">{t('ruleUsage.settings.title')}</DialogTitle><DialogDescription className="mt-2 text-xs leading-relaxed text-muted-foreground">{t('ruleUsage.settings.description')}</DialogDescription></div><div className="flex items-center justify-between gap-4"><div><p id="rule-statistics-enabled" className="text-[13px] font-medium">{t('ruleUsage.settings.toggleLabel')}</p><p className="mt-1 text-xs text-muted-foreground">{t('ruleUsage.settings.toggleHint')}</p></div><Switch aria-labelledby="rule-statistics-enabled" checked={draft} disabled={busy} onCheckedChange={setDraft} /></div><p className="text-xs text-muted-foreground">{t('ruleUsage.settings.clearHint')}</p>{saveError && <p role="alert" className="text-xs text-destructive">{saveError}</p>}<div className="flex justify-end gap-2"><Button variant="outline" disabled={busy} onClick={() => setSettingsOpen(false)}>{t('common:actions.cancel')}</Button><Button disabled={busy} onClick={() => void save()}>{t(busy ? 'common:actions.saving' : 'common:actions.save')}</Button></div></DialogContent></Dialog>
    <Sheet open={selected !== null} onOpenChange={(open) => { if (!open) setSelected(null) }}><SheetContent>{selected && <RuleDetail key={`${selected.ruleId}:${selected.revision}`} rule={selected} period={period} refresh={refresh} route={route || undefined} metric={metric} />}</SheetContent></Sheet>
  </div>
}
