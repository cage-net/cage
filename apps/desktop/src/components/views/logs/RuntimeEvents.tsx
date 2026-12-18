import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { PageActions } from '@/components/layout/PageActions'
import { backend } from '@/lib/backend'
import { EVENT_KIND_VALUES, EVENT_SOURCE_VALUES, eventDetail, eventLabel, eventTime, getEventKindLabel, getEventSourceLabel, type EventKind, type EventSource, type EventPage } from '@/lib/runtime-events'
import { usePolledQuery } from '@/hooks/use-polled-query'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Segmented } from '@/components/ui/segmented'

export function RuntimeEvents() {
  const { t } = useTranslation(['observability', 'common'])
  const [filtersOpen, setFiltersOpen] = useState(false)
  const [hours, setHours] = useState('24')
  const [kind, setKind] = useState<EventKind | ''>('')
  const [source, setSource] = useState<EventSource | ''>('')
  const [cursor, setCursor] = useState<{ before: number; since: number; until: number } | null>(null)
  const [refresh, setRefresh] = useState(0)
  const queryKey = JSON.stringify([hours, kind, source, cursor])
  const { data: page, error } = usePolledQuery<EventPage>({
    queryKey,
    enabled: !!backend,
    intervalMs: cursor ? null : 5000,
    refresh,
    fallbackError: t('events.loadFailed'),
    fetcher: () => {
      const until = cursor?.until ?? Date.now()
      return backend!.runtimeEvents({
        operation: 'read',
        query: {
          since: cursor?.since ?? until - Number(hours) * 3_600_000,
          until,
          ...(cursor ? { before: cursor.before } : {}),
          ...(kind ? { kind } : {}),
          ...(source ? { source } : {}),
          limit: 100,
        },
      })
    },
  })
  return <section className="space-y-4" aria-label={t('events.ariaLabel')}>
    <PageActions>
      <div className="flex flex-wrap items-center justify-end gap-2">
        <Segmented label={t('events.periodAria')} value={hours} options={[{ value: '1', label: t('common:time.range1h') }, { value: '24', label: t('common:time.range24h') }, { value: '168', label: t('common:time.range7d') }]} onChange={(value) => { setHours(value); setCursor(null) }} />
        <Button variant="outline" size="sm" onClick={() => setFiltersOpen(true)}>{t('events.filterEvents')}{kind || source ? t('events.filteredSuffix') : ''}</Button>
        <Button variant="outline" size="sm" onClick={() => { setCursor(null); setRefresh((value) => value + 1) }}>{t('events.latest')}</Button>
      </div>
    </PageActions>
    <p className="text-xs text-muted-foreground">{t('events.intro')}</p>
    <Dialog open={filtersOpen} onOpenChange={setFiltersOpen}>
      <DialogContent className="space-y-4 text-[13px]">
        <div><DialogTitle className="text-[15px] font-semibold">{t('events.filterDialog.title')}</DialogTitle><DialogDescription className="mt-1 text-muted-foreground">{t('events.filterDialog.description')}</DialogDescription></div>
        <div className="space-y-1"><label htmlFor="event-kind">{t('events.filterDialog.kindLabel')}</label><Select value={kind || 'all'} onValueChange={(value) => { setKind(value === 'all' ? '' : value as EventKind); setCursor(null) }}><SelectTrigger id="event-kind" className="w-full"><SelectValue>{kind ? getEventKindLabel(kind) : t('events.filterDialog.allKinds')}</SelectValue></SelectTrigger><SelectContent><SelectItem value="all">{t('events.filterDialog.allKinds')}</SelectItem>{EVENT_KIND_VALUES.map((value) => <SelectItem key={value} value={value}>{getEventKindLabel(value)}</SelectItem>)}</SelectContent></Select></div>
        <div className="space-y-1"><label htmlFor="event-source">{t('events.filterDialog.sourceLabel')}</label><Select value={source || 'all'} onValueChange={(value) => { setSource(value === 'all' ? '' : value as EventSource); setCursor(null) }}><SelectTrigger id="event-source" className="w-full"><SelectValue>{source ? getEventSourceLabel(source) : t('events.filterDialog.allSources')}</SelectValue></SelectTrigger><SelectContent><SelectItem value="all">{t('events.filterDialog.allSources')}</SelectItem>{EVENT_SOURCE_VALUES.map((value) => <SelectItem key={value} value={value}>{getEventSourceLabel(value)}</SelectItem>)}</SelectContent></Select></div>
        <div className="flex justify-end"><Button size="sm" onClick={() => setFiltersOpen(false)}>{t('common:actions.done')}</Button></div>
      </DialogContent>
    </Dialog>
    {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
    {page?.storageError && <p role="alert" className="text-xs text-destructive">{t('events.alerts.storageError')}</p>}
    {!!page?.dropped && <p className="text-xs text-destructive">{t('events.alerts.dropped', { count: page.dropped })}</p>}
    {page?.items.length ? <ol className="divide-y divide-border">{page.items.map((event) => <li key={event.id} className="flex flex-wrap gap-x-5 gap-y-1 py-3 text-xs">
      <time className="w-32 shrink-0 tabular-nums text-muted-foreground">{eventTime(event.time)}</time>
      <div className="min-w-0 flex-1"><div className="flex flex-wrap items-center gap-2"><span className="font-medium">{eventLabel(event)}</span><span className="text-muted-foreground">{getEventSourceLabel(event.source)}</span></div>{eventDetail(event) && <p className="mt-1 break-words text-muted-foreground">{eventDetail(event)}</p>}</div>
    </li>)}</ol> : <p className="py-6 text-center text-xs text-muted-foreground">{t(page ? 'events.empty.noMatch' : error ? 'events.empty.unavailable' : 'events.empty.loading')}</p>}
    {page?.next != null && <Button variant="outline" size="sm" onClick={() => setCursor({ before: page.next!, since: page.since, until: page.until })}>{t('events.older')}</Button>}
    {page && <p className="text-[11px] text-muted-foreground">{t('events.footerRange', { since: eventTime(page.since), until: eventTime(page.until) })}{page.availableSince ? t('events.footerAvailableSince', { time: eventTime(page.availableSince) }) : ''}</p>}
    <p className="text-xs text-muted-foreground">{t('events.retention')}</p>
  </section>
}
