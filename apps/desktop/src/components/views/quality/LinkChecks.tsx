import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Metric } from '@/components/common/Metric'
import { TrendChart } from '@/components/common/TrendChart'
import { PageActions } from '@/components/layout/PageActions'
import { ProxyStatusBars } from '@/components/proxies/ProxyStatusBars'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Switch } from '@/components/ui/switch'
import { usePageVisible } from '@/hooks/use-page-visible'
import { useRuntimeEvents } from '@/hooks/use-runtime-events'
import { linkCheckCall } from '@/lib/mock/mock-quality'
import { formatMs, formatNumber, formatShortTimeWithSeconds, formatTime } from '@/lib/format'
import { getLinkStateLabel, linkSegments, type LinkCheckRequest, type LinkCheckSettings, type LinkCheckSnapshot } from '@/lib/link-check'
import { buildLinkPathStatusBars } from '@/lib/proxy-status-bars'
import { cn } from '@/lib/utils'

function targetHost(url: string) {
  try {
    return new URL(url).host || url
  } catch {
    return url
  }
}

function stateVariant(state: string): 'secondary' | 'destructive' | 'outline' {
  if (state === 'unavailable' || state === 'suspect') return 'destructive'
  if (state === 'available') return 'secondary'
  return 'outline'
}

export function LinkChecks({ hours }: { hours: string }) {
  const { t } = useTranslation(['observability', 'common'])
  const visible = usePageVisible()
  const [record, setRecord] = useState<{ key: string; value: LinkCheckSnapshot } | null>(null)
  const [draft, setDraft] = useState<LinkCheckSettings | null>(null)
  const [settingsOpen, setSettingsOpen] = useState(false)
  const [selected, setSelected] = useState('direct')
  const queryKey = JSON.stringify([selected, hours])
  const snapshot = record?.key === queryKey ? record.value : null
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [refresh, setRefresh] = useState(0)
  const inFlight = useRef(false)
  const generation = useRef(0)

  useEffect(() => {
    if (!linkCheckCall || !visible) return
    let active = true
    let timer: ReturnType<typeof setTimeout>
    const load = async () => {
      const observed = generation.current
      try {
        const value = await linkCheckCall!({ operation: 'read', pathId: selected, hours: Number(hours) })
        if (active && observed === generation.current) {
          setRecord({ key: queryKey, value })
          setDraft((current) => current ?? value.settings)
          setError('')
        }
      } catch (reason) {
        if (active && observed === generation.current) {
          setError(typeof reason === 'string' ? reason : t('linkChecks.errors.loadFailed'))
        }
      } finally {
        if (active) timer = setTimeout(load, 3000)
      }
    }
    void load()
    return () => {
      active = false
      clearTimeout(timer)
    }
  }, [selected, hours, visible, refresh, queryKey, t])

  const act = async (request: LinkCheckRequest) => {
    if (!linkCheckCall || inFlight.current) return
    inFlight.current = true
    generation.current++
    setBusy(true)
    setError('')
    try {
      const value = await linkCheckCall(request)
      if (request.operation === 'configure') {
        setDraft(value.settings)
        setSettingsOpen(false)
      }
      setRecord(null)
      setRefresh((value) => value + 1)
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : t('linkChecks.errors.actionFailed'))
    } finally {
      inFlight.current = false
      setBusy(false)
    }
  }

  const runtimeEvents = useRuntimeEvents(snapshot?.since, snapshot?.until)
  const segments = snapshot ? linkSegments(snapshot.history, snapshot.settings.intervalSeconds) : []
  const maximum = Math.max(0, ...segments.flat().map((point) => point.value))
  const visiblePaths = snapshot ? snapshot.paths.filter((path) => path.selected || path.latest) : []
  const availableCount = visiblePaths.filter((path) => path.state === 'available').length
  const latestLatencies = visiblePaths
    .map((path) => path.latest?.latencyMs)
    .filter((value): value is number => value != null)
  const avgLatency = latestLatencies.length
    ? latestLatencies.reduce((sum, value) => sum + value, 0) / latestLatencies.length
    : null
  const totalCount = visiblePaths.reduce((sum, path) => sum + path.count, 0)
  const totalSucceeded = visiblePaths.reduce((sum, path) => sum + path.succeeded, 0)
  const latestTimestamp = visiblePaths.reduce((latest, path) => Math.max(latest, path.latest?.time ?? 0), 0)
  const selectedPathName = snapshot?.paths.find((path) => path.id === selected)?.name ?? t('linkChecks.selectedPathFallback')

  return (
    <section className="space-y-4" aria-label={t('linkChecks.ariaLabel')}>
      <PageActions>
        <Button
          variant="outline"
          size="sm"
          disabled={!snapshot || busy}
          onClick={() => {
            if (snapshot) setDraft(snapshot.settings)
            setError('')
            setSettingsOpen(true)
          }}
        >
          {t('linkChecks.actions.settings')}
        </Button>
        <Button
          variant="outline"
          size="sm"
          disabled={busy || !snapshot || snapshot.running}
          onClick={() => void act({ operation: 'run' })}
        >
          {t(snapshot?.running ? 'linkChecks.actions.checking' : 'linkChecks.actions.runNow')}
        </Button>
      </PageActions>

      {error && (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      )}
      {snapshot?.storageError && (
        <p role="alert" className="text-xs text-destructive">
          {t('linkChecks.errors.storageError')}
        </p>
      )}
      {snapshot?.paused && snapshot.settings.enabled && (
        <p className="text-xs text-muted-foreground">{t('linkChecks.pausedNotice')}</p>
      )}

      <Dialog open={settingsOpen} onOpenChange={(open) => { if (!busy) setSettingsOpen(open) }}>
        <DialogContent className="space-y-4 text-[13px]">
          <div>
            <DialogTitle className="text-[15px] font-semibold">{t('linkChecks.settings.title')}</DialogTitle>
            <DialogDescription className="mt-1 text-muted-foreground">
              {t('linkChecks.settings.description')}
            </DialogDescription>
          </div>
          {draft && (
            <form
              className="space-y-4"
              onSubmit={(event) => {
                event.preventDefault()
                void act({ operation: 'configure', settings: draft })
              }}
            >
              <div className="flex items-center justify-between gap-3">
                <span>{t('linkChecks.settings.scheduled')}</span>
                <Switch
                  aria-label={t('linkChecks.settings.scheduled')}
                  checked={draft.enabled}
                  disabled={busy}
                  onCheckedChange={(enabled) => setDraft({ ...draft, enabled })}
                />
              </div>
              <label className="flex flex-col gap-1">
                {t('linkChecks.settings.url')}
                <Input
                  type="url"
                  required
                  maxLength={2048}
                  value={draft.url}
                  disabled={busy}
                  onChange={(event) => setDraft({ ...draft, url: event.target.value })}
                />
              </label>
              <div className="grid grid-cols-2 gap-3">
                <label className="flex flex-col gap-1">
                  {t('linkChecks.settings.intervalSeconds')}
                  <Input
                    type="number"
                    min={30}
                    max={3600}
                    required
                    value={draft.intervalSeconds}
                    disabled={busy}
                    onChange={(event) => setDraft({ ...draft, intervalSeconds: Number(event.target.value) })}
                  />
                </label>
                <label className="flex flex-col gap-1">
                  {t('linkChecks.settings.expectedStatus')}
                  <Input
                    type="number"
                    min={200}
                    max={299}
                    required
                    value={draft.expectedStatus}
                    disabled={busy}
                    onChange={(event) => setDraft({ ...draft, expectedStatus: Number(event.target.value) })}
                  />
                </label>
              </div>
              <fieldset disabled={busy} className="space-y-3">
                <legend className="mb-2">{t('linkChecks.settings.paths')}</legend>
                {snapshot?.paths.map((path) => (
                  <div key={path.id} className="flex items-center justify-between gap-3">
                    <span>{path.name}</span>
                    <Switch
                      aria-label={path.name}
                      checked={draft.paths.includes(path.id)}
                      onCheckedChange={(checked) =>
                        setDraft({
                          ...draft,
                          paths: checked ? [...draft.paths, path.id] : draft.paths.filter((id) => id !== path.id),
                        })
                      }
                    />
                  </div>
                ))}
                {draft.paths
                  .filter((id) => !snapshot?.paths.some((path) => path.id === id))
                  .map((id) => (
                    <div key={id} className="flex items-center justify-between gap-3">
                      <span>{t('linkChecks.settings.removedPath')}</span>
                      <Switch
                        aria-label={t('linkChecks.settings.removedPathAria', { id })}
                        checked
                        onCheckedChange={() => setDraft({ ...draft, paths: draft.paths.filter((item) => item !== id) })}
                      />
                    </div>
                  ))}
              </fieldset>
              {error && (
                <p role="alert" className="text-destructive">
                  {error}
                </p>
              )}
              <div className="flex justify-end gap-2">
                <Button type="button" variant="ghost" size="sm" disabled={busy} onClick={() => setSettingsOpen(false)}>
                  {t('common:actions.cancel')}
                </Button>
                <Button size="sm" type="submit" disabled={busy || !draft.paths.length || draft.paths.length > 32}>
                  {busy ? t('common:actions.saving') : t('linkChecks.actions.saveSettings')}
                </Button>
              </div>
            </form>
          )}
        </DialogContent>
      </Dialog>

      {snapshot && (
        <div className="grid grid-cols-2 gap-x-6 gap-y-4 border-b border-border pb-4 lg:grid-cols-4">
          <Metric
            label={t('linkChecks.metrics.availablePaths')}
            dot={availableCount > 0 ? 'bg-success' : 'bg-muted-foreground/40'}
            value={visiblePaths.length ? `${availableCount} / ${visiblePaths.length}` : '—'}
            detail={
              snapshot.paused
                ? t('linkChecks.metrics.paused')
                : snapshot.settings.enabled
                  ? t('linkChecks.metrics.everySeconds', { seconds: snapshot.settings.intervalSeconds })
                  : t('linkChecks.metrics.scheduleOff')
            }
          />
          <Metric
            label={t('linkChecks.metrics.avgDuration')}
            value={formatMs(avgLatency)}
            detail={targetHost(snapshot.settings.url)}
          />
          <Metric
            label={t('linkChecks.metrics.successRate')}
            value={totalCount ? `${((totalSucceeded / totalCount) * 100).toFixed(1)}%` : '—'}
            detail={totalCount ? t('linkChecks.metrics.totalChecks', { count: totalCount, formatted: formatNumber(totalCount) }) : undefined}
          />
          <Metric
            label={t('linkChecks.metrics.lastCheck')}
            value={
              snapshot.running
                ? t('linkChecks.actions.checking')
                : latestTimestamp
                  ? formatTime(latestTimestamp)
                  : '—'
            }
            detail={selectedPathName}
          />
        </div>
      )}

      <TrendChart
        label={t('linkChecks.chart.label', { name: selectedPathName })}
        summary={segments.length ? t('linkChecks.chart.peakMs', { value: Math.round(maximum) }) : t('common:labels.noSamples')}
        segments={segments}
        since={snapshot?.since}
        until={snapshot?.until}
        events={runtimeEvents?.page?.items ?? []}
        showAllPoints
        pointTitle={(point) => `${formatShortTimeWithSeconds(point.time)} · ${point.value} ms`}
        formatTime={formatShortTimeWithSeconds}
        formatValue={(value) => `${Math.round(value)} ms`}
        svgClassName="mt-2 h-28 w-full"
        ariaLabel={t('linkChecks.chart.ariaLabel')}
      />

      {snapshot && (
        <div className="overflow-hidden rounded-xl border border-border bg-card">
          <div className="flex items-center justify-between gap-2 border-b border-border bg-muted/35 px-4 py-2 text-xs text-muted-foreground">
            <span className="font-medium text-foreground">{t('linkChecks.pathsCard.title')}</span>
            <span>{t('linkChecks.pathsCard.hint')}</span>
          </div>
          <div className="divide-y divide-border/80">
            {(() => {
              const maxLatestMs = Math.max(
                100,
                ...visiblePaths.map((p) => p.latest?.latencyMs ?? 0),
              )
              return visiblePaths.map((path) => {
                const isSelected = selected === path.id
                const bars = buildLinkPathStatusBars(path)
                const rate = path.count ? (path.succeeded / path.count) * 100 : null
                const latencyMs = path.latest?.latencyMs ?? null
                const latencyPct = latencyMs != null ? Math.min(100, Math.max(6, (latencyMs / maxLatestMs) * 100)) : 0
                return (
                  <div
                    key={path.id}
                    role="button"
                    tabIndex={0}
                    aria-pressed={isSelected}
                    onClick={() => setSelected(path.id)}
                    onKeyDown={(event) => {
                      if (event.key === 'Enter' || event.key === ' ') {
                        event.preventDefault()
                        setSelected(path.id)
                      }
                    }}
                    className={cn(
                      'flex flex-col gap-2.5 px-4 py-3 text-xs transition-colors cursor-pointer hover:bg-muted/35 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-ring lg:flex-row lg:items-center lg:justify-between lg:gap-4',
                      isSelected && 'bg-brand/8 shadow-[inset_3px_0_0_var(--brand)]',
                    )}
                  >
                    {/* Path name and status */}
                    <div className="min-w-0 flex-1 space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-medium text-foreground">{path.name}</span>
                        <Badge variant={stateVariant(path.state)} className="font-normal">
                          {getLinkStateLabel(path.state)}
                        </Badge>
                        {path.latest?.error && (
                          <span className="truncate text-[11px] text-destructive">
                            {path.latest.error}
                          </span>
                        )}
                      </div>
                      <div className="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[11px] tabular-nums text-muted-foreground">
                        <span>
                          {t('linkChecks.pathsCard.successRate')}{' '}
                          <strong
                            className={cn(
                              'font-medium',
                              rate === null
                                ? 'text-muted-foreground'
                                : rate < 90
                                  ? 'text-destructive'
                                  : rate < 99
                                    ? 'text-amber-600 dark:text-amber-400'
                                    : 'text-foreground',
                            )}
                          >
                            {rate !== null ? `${rate.toFixed(1)}%` : '—'}
                          </strong>
                          {path.count > 0 && t('linkChecks.pathsCard.checkCount', { count: path.count, formatted: formatNumber(path.count) })}
                        </span>
                        {path.latest && (
                          <span>{t('linkChecks.pathsCard.latest', { time: formatShortTimeWithSeconds(path.latest.time) })}</span>
                        )}
                      </div>
                    </div>

                    {/* Recent heartbeat status bars + relative latency bar */}
                    <div className="flex flex-wrap items-center justify-between gap-4 lg:shrink-0 lg:justify-end">
                      <ProxyStatusBars bars={bars} />

                      <div className="flex w-32 shrink-0 items-center gap-2.5 tabular-nums">
                        <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                          {latencyMs != null && (
                            <div
                              className={cn(
                                'h-full rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none',
                                latencyMs >= 250
                                  ? 'bg-amber-500/85'
                                  : 'bg-emerald-500/80',
                              )}
                              style={{ width: `${latencyPct}%` }}
                            />
                          )}
                        </div>
                        <span className="w-14 shrink-0 text-right font-mono text-foreground">
                          {latencyMs != null ? `${latencyMs} ms` : '—'}
                        </span>
                      </div>
                    </div>
                  </div>
                )
              })
            })()}
          </div>
        </div>
      )}

      {snapshot?.truncated && (
        <p className="text-xs text-muted-foreground">{t('linkChecks.truncated')}</p>
      )}

      {snapshot && (
        <details className="rounded-lg border border-border bg-card px-3.5 py-2.5 text-xs">
          <summary className="cursor-pointer font-medium text-foreground">
            {t('linkChecks.history.summary', { name: selectedPathName, count: snapshot.history.length })}
          </summary>
          <div className="mt-2 max-h-64 divide-y divide-border overflow-auto border-t border-border tabular-nums">
            {snapshot.history.length ? (
              [...snapshot.history].reverse().map((sample) => (
                <div key={sample.time} className="flex flex-wrap justify-between gap-2 py-2">
                  <span className="text-muted-foreground">{formatShortTimeWithSeconds(sample.time)}</span>
                  <span>
                    {sample.event === 'unavailable' ? t('linkChecks.history.eventUnavailable') : sample.event === 'recovered' ? t('linkChecks.history.eventRecovered') : ''}
                    {sample.latencyMs != null ? `${sample.latencyMs} ms` : sample.error}
                  </span>
                </div>
              ))
            ) : (
              <p className="py-3 text-muted-foreground">{t('linkChecks.history.empty')}</p>
            )}
          </div>
        </details>
      )}
    </section>
  )
}
