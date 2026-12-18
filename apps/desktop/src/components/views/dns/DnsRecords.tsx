import { PageActions } from '@/components/layout/PageActions'
import { useEffect, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { backend } from '@/lib/backend'
import {
  dnsName, dnsRecordFailed, formatWire, getDnsAnsweredByLabel, getDnsOutcomeLabel, getDnsRecordSourceLabel,
  type DnsMessage, type DnsRecord, type DnsRecordDetail, type DnsRecordPage, type DnsRecordRequest, type DnsRecordSource, type DnsResource,
} from '@/lib/dns-records'
import { formatDateTime } from '@/lib/format'
import { Button } from '@/components/ui/button'
import { FilterSelect } from '@/components/common/FilterSelect'
import { Badge } from '@/components/ui/badge'
import { Sheet, SheetContent, SheetTitle, SheetDescription } from '@/components/ui/sheet'
import { AppIcon } from '@/components/common/AppIcon'
import { Copyable } from '@/components/common/Copyable'

const elapsed = (ms: number | null) => (ms === null ? '—' : ms < 1 ? '< 1 ms' : `${Math.round(ms)} ms`)
const encryptedProtocolLabel = { dot: 'DoT', doh: 'DoH', doq: 'DoQ' } as const

const DNS_RECORD_SOURCE_VALUES: readonly DnsRecordSource[] = ['hijacked', 'observed', 'listener']

function Detail({ label, children }: { label: string; children: ReactNode }) {
  const value = typeof children === 'string' || typeof children === 'number' ? String(children) : undefined
  return (
    <div className="grid grid-cols-[5.5rem_minmax(0,1fr)] gap-3 py-1.5">
      <dt className="text-muted-foreground">{label}</dt>
      <dd className="min-w-0 break-all">{children && value ? <Copyable persistent value={value}>{children}</Copyable> : children || '—'}</dd>
    </div>
  )
}

function Resources({ title, records, question = false }: { title: string; records: DnsResource[]; question?: boolean }) {
  if (!records.length) return null
  return (
    <div className="mt-2">
      <h4 className="mb-1 text-xs text-muted-foreground">{title}</h4>
      <table className="w-full text-xs">
        <tbody>
          {records.map((record, index) => (
            <tr key={index} className="align-top [&>td]:py-0.5 [&>td]:pr-2">
              <td className="break-all">{dnsName(record.name)}</td>
              <td className="whitespace-nowrap">{record.kind}</td>
              {question ? <td className="text-muted-foreground">{record.class}</td> : <>
                <td className="whitespace-nowrap text-muted-foreground">TTL {record.ttl}</td>
                <td className="break-all font-mono">{record.data}</td>
              </>}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function Message({ title, message, wire }: { title: string; message: DnsMessage | null; wire: string | null }) {
  const { t } = useTranslation('dns')
  return (
    <section className="mt-5 border-t border-border pt-4">
      <h3 className="mb-1 text-xs text-muted-foreground">{title}</h3>
      {wire === null ? <p className="text-muted-foreground">{t('records.noResponse')}</p> : <>
        {message ? <>
          <dl>
            <Detail label={t('records.fieldTransactionId')}>{message.id}</Detail>
            <Detail label={t('records.fieldResponseCode')}>{message.responseCode}</Detail>
            <Detail label={t('records.fieldFlags')}>{message.flags.join(' ')}</Detail>
            {message.edns && <Detail label="EDNS">{t('records.ednsValue', {
              version: message.edns.version,
              maxPayload: message.edns.maxPayload,
              doFlag: message.edns.dnssecOk ? ' · DO' : '',
              options: message.edns.options.length ? ` · ${message.edns.options.join(', ')}` : '',
            })}</Detail>}
          </dl>
          <Resources title={t('records.sectionQuestions')} question records={message.questions.map((q) => ({ ...q, ttl: 0, data: '' }))} />
          <Resources title={t('records.sectionAnswers')} records={message.answers} />
          <Resources title={t('records.sectionAuthorities')} records={message.authorities} />
          <Resources title={t('records.sectionAdditionals')} records={message.additionals} />
        </> : <p className="text-destructive">{t('records.unparseableMessage')}</p>}
        <details className="mt-2">
          <summary className="cursor-pointer text-xs text-muted-foreground">{t('records.rawWire', { count: wire.length / 2 })}</summary>
          <Copyable persistent value={wire}>
            <pre className="mt-1 overflow-x-auto rounded-md bg-muted/60 p-2 font-mono text-[11px] leading-relaxed">{formatWire(wire)}</pre>
          </Copyable>
        </details>
      </>}
    </section>
  )
}

function RecordDetails({ record, onClose }: { record: DnsRecordDetail | null; onClose: () => void }) {
  const { t } = useTranslation(['dns', 'common'])
  return (
    <Sheet open={record !== null} onOpenChange={(open) => { if (!open) onClose() }}>
      {record && (
        <SheetContent>
          <div className="border-b border-border p-5 pr-12">
            <SheetTitle className="text-[15px] font-semibold">{t('records.sheetTitle')}</SheetTitle>
            <SheetDescription className="mt-1 break-all text-[13px] text-muted-foreground">{dnsName(record.name) || t('records.unrecognizedQuery')} {record.kind}</SheetDescription>
            <div className="mt-3 flex gap-2">
              <Badge variant={dnsRecordFailed(record.outcome) ? 'destructive' : 'outline'}>{getDnsOutcomeLabel(record.outcome)}</Badge>
              <Badge variant="outline">{record.encryptedProtocol ? encryptedProtocolLabel[record.encryptedProtocol] : record.transport}</Badge>
              <Badge variant="secondary">{getDnsRecordSourceLabel(record.source)}</Badge>
            </div>
          </div>
          <div className="flex-1 overflow-y-auto p-5 text-[13px]">
            <section>
              <h3 className="mb-1 text-xs text-muted-foreground">{t('records.sectionQuery')}</h3>
              <dl>
                <Detail label={t('records.fieldTime')}>{formatDateTime(record.time)}</Detail>
                <Detail label={t('records.fieldDuration')}>{elapsed(record.elapsedMs)}</Detail>
                <Detail label={t('records.fieldServer')}>{record.server}</Detail>
                {record.source === 'observed'
                  ? <Detail label={t('records.fieldOutbound')}>{record.route}</Detail>
                  : <>
                    <Detail label={t('records.fieldAnsweredBy')}>{record.answeredBy && getDnsAnsweredByLabel(record.answeredBy)}</Detail>
                    <Detail label={t('records.fieldResolver')}>{record.resolver}</Detail>
                  </>}
              </dl>
            </section>
            <section className="mt-5 border-t border-border pt-4">
              <h3 className="mb-1 text-xs text-muted-foreground">{t('records.sectionSource')}</h3>
              <dl>
                <Detail label={t('common:labels.app')}>{record.appName || record.appIdentifier}</Detail>
                <Detail label={t('records.fieldAppPath')}>{record.appPath}</Detail>
                <Detail label={t('records.fieldClient')}>{record.client}</Detail>
                <Detail label={t('records.fieldConnectionId')}>{record.connectionId}</Detail>
              </dl>
            </section>
            {record.attempts.length > 0 && (
              <section className="mt-5 border-t border-border pt-4">
                <h3 className="mb-1 text-xs text-muted-foreground">{t('records.sectionAttempts')}</h3>
                <table className="w-full text-xs">
                  <tbody>
                    {record.attempts.map((attempt, index) => (
                      <tr key={index} className="[&>td]:py-1 [&>td]:pr-2">
                        <td>{attempt.resolver}</td>
                        <td className="break-all text-muted-foreground">{attempt.server ?? attempt.protocol}</td>
                        <td className={dnsRecordFailed(attempt.outcome) ? 'text-destructive' : undefined}>{getDnsOutcomeLabel(attempt.outcome)}</td>
                        <td className="whitespace-nowrap text-right tabular-nums">{elapsed(attempt.elapsedMs)}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </section>
            )}
            <Message title={t('records.sectionRequest')} message={record.request} wire={record.requestWire} />
            <Message title={t('records.sectionResponse')} message={record.response} wire={record.responseWire} />
          </div>
        </SheetContent>
      )}
    </Sheet>
  )
}

export function DnsRecords({ application, search }: { application: string | null; search: string }) {
  const { t } = useTranslation(['dns', 'common'])
  const [page, setPage] = useState<DnsRecordPage | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [before, setBefore] = useState<number>()
  const [previous, setPrevious] = useState<Array<number | undefined>>([])
  const [hours, setHours] = useState(24)
  const [source, setSource] = useState<DnsRecordSource | ''>('')
  const [failed, setFailed] = useState(false)
  const [revision, setRevision] = useState(0)
  const [selected, setSelected] = useState<DnsRecordDetail | null>(null)
  const [confirmClear, setConfirmClear] = useState(false)
  const selection = useRef(0)
  const [until, setUntil] = useState(Date.now)

  const refresh = () => {
    setLoading(true)
    setBefore(undefined)
    setPrevious([])
    setUntil(Date.now())
    setRevision((v) => v + 1)
  }

  useEffect(() => {
    let cancelled = false
    const timer = setTimeout(() => {
      setLoading(true)
      if (!backend) {
        setError(t('records.unsupported'))
        setLoading(false)
        return
      }
      void backend
        .dnsRecords({
          kind: 'list',
          query: {
            before,
            limit: 100,
            since: until - hours * 3_600_000,
            until,
            ...(application ? { application } : {}),
            ...(search.trim() ? { search: search.trim() } : {}),
            ...(source ? { source } : {}),
            ...(failed ? { failed } : {}),
          },
        })
        .then((value) => {
          if (!cancelled) {
            setPage(value)
            setError(null)
          }
        })
        .catch((reason: unknown) => {
          if (!cancelled) {
            setPage(null)
            setError(String(reason))
          }
        })
        .finally(() => {
          if (!cancelled) setLoading(false)
        })
    }, 250)
    return () => {
      cancelled = true
      clearTimeout(timer)
    }
  }, [application, search, hours, source, failed, before, revision, until, t])

  const change = async (request: DnsRecordRequest) => {
    if (!backend || loading) return
    setLoading(true)
    try {
      await backend.dnsRecords(request)
      refresh()
      setConfirmClear(false)
      if (request.kind === 'clear') {
        selection.current++
        setSelected(null)
      }
    } catch (reason) {
      setError(String(reason))
      setLoading(false)
    }
  }
  const select = async (item: DnsRecord) => {
    const current = ++selection.current
    try {
      const value = await backend?.dnsRecords({ kind: 'detail', id: item.id })
      if (selection.current !== current) return
      if (value?.detail) setSelected(value.detail)
      else setError(t('records.evictedDetail'))
    } catch (reason) {
      if (selection.current === current) setError(String(reason))
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <PageActions>
        <div className="flex flex-wrap items-center justify-end gap-2 text-xs">
          <FilterSelect
            label={t('records.rangeAria')}
            value={String(hours)}
            options={[{ value: '24', label: t('records.range24h') }, { value: '168', label: t('records.range7d') }]}
            onChange={(value) => {
              setHours(Number(value))
              refresh()
            }}
          />
          <FilterSelect
            label={t('records.sourceAria')}
            value={source}
            options={[
              { value: '', label: t('records.allSources') },
              ...DNS_RECORD_SOURCE_VALUES.map((value) => ({ value, label: getDnsRecordSourceLabel(value) })),
            ]}
            onChange={(value) => {
              setSource(value as DnsRecordSource | '')
              refresh()
            }}
          />
          <FilterSelect
            label={t('records.outcomeAria')}
            value={failed ? 'failed' : ''}
            options={[{ value: '', label: t('records.allResults') }, { value: 'failed', label: t('records.failedOnly') }]}
            onChange={(value) => {
              setFailed(value === 'failed')
              refresh()
            }}
          />
          <Button size="sm" variant="outline" disabled={loading} onClick={refresh}>
            {t('common:actions.refresh')}
          </Button>
          {page && (
            <>
              <Button
                size="sm"
                variant="outline"
                disabled={loading}
                onClick={() => void change({ kind: 'settings', enabled: !page.enabled })}
              >
                {t(page.enabled ? 'records.pause' : 'records.resume')}
              </Button>
              <Button size="sm" variant="outline" disabled={loading} onClick={() => setConfirmClear(!confirmClear)}>
                {t('records.clear')}
              </Button>
            </>
          )}
          {confirmClear && (
            <>
              <span>{t('records.clearConfirmPrompt')}</span>
              <Button size="sm" variant="destructive" disabled={loading} onClick={() => void change({ kind: 'clear' })}>
                {t('records.confirmClear')}
              </Button>
              <Button size="sm" variant="ghost" onClick={() => setConfirmClear(false)}>
                {t('common:actions.cancel')}
              </Button>
            </>
          )}
        </div>
      </PageActions>
      {error && (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      )}
      {page && (
        <div role="status" className="text-xs text-muted-foreground">
          {t(page.enabled ? 'records.statusRecording' : 'records.statusPaused')}
          {page.persistedAt ? t('records.statusLastSaved', { time: formatDateTime(page.persistedAt) }) : t('records.statusNoSaved')}
          {page.availableSince ? t('records.statusAvailableSince', { time: formatDateTime(page.availableSince) }) : ''}
          {page.dropped > 0 ? t('records.statusDropped', { count: page.dropped }) : ''}
          {page.interrupted ? t('records.statusInterrupted') : ''}
          {page.evicted > 0 ? t('records.statusEvicted', { count: page.evicted }) : ''}
          {page.storageError ? t('records.statusStorageError') : ''}
        </div>
      )}
      <div className="-mx-6 min-h-0 flex-1 overflow-auto">
        <table className="w-full text-xs">
          <thead className="sticky top-0 bg-background text-left text-muted-foreground">
            <tr>
              {[t('records.colTime'), t('common:labels.app'), t('records.colQuery'), t('records.colType'), t('records.colSource'), t('records.colResult'), t('records.colAnswer'), t('records.colDuration')].map((s) => (
                <th className="px-3 py-2 font-medium" key={s}>
                  {s}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {!page?.items.length ? (
              <tr>
                <td colSpan={8} className="py-16 text-center text-muted-foreground">
                  {loading ? t('common:actions.loading') : error ? t('records.unavailable') : t('records.empty')}
                </td>
              </tr>
            ) : (
              page.items.map((item) => (
                <tr
                  key={item.id}
                  tabIndex={0}
                  onClick={() => void select(item)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault()
                      void select(item)
                    }
                  }}
                  className="even:bg-foreground/[0.03] hover:bg-foreground/[0.06] [&>td]:px-3 [&>td]:py-2"
                >
                  <td className="whitespace-nowrap">{formatDateTime(item.time)}</td>
                  <td>
                    <div className="flex items-center gap-2">
                      <AppIcon path={item.appPath} identifier={item.appIdentifier} name={item.appName} className="size-5 shrink-0" />
                      {item.appName || item.appIdentifier || item.client || t('common:labels.unknownApp')}
                    </div>
                  </td>
                  <td className="max-w-72 truncate" title={dnsName(item.name)}>{dnsName(item.name) || '—'}</td>
                  <td>{item.kind || '—'}</td>
                  <td className="whitespace-nowrap">{getDnsRecordSourceLabel(item.source)}</td>
                  <td className={`whitespace-nowrap ${dnsRecordFailed(item.outcome) ? 'text-destructive' : ''}`}>
                    {getDnsOutcomeLabel(item.outcome)}
                  </td>
                  <td className="max-w-64 truncate" title={item.answers.join('\n')}>
                    {item.answers.length ? item.answers.join(', ') : '—'}
                  </td>
                  <td className="whitespace-nowrap tabular-nums">{elapsed(item.elapsedMs)}</td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
      <div className="flex items-center gap-2 text-xs text-muted-foreground">
        <Button
          size="sm"
          variant="outline"
          disabled={loading || !previous.length}
          onClick={() => {
            setLoading(true)
            setBefore(previous.at(-1))
            setPrevious((v) => v.slice(0, -1))
          }}
        >
          {t('records.previousPage')}
        </Button>
        <span>{t('records.pageIndicator', { page: previous.length + 1 })}</span>
        <Button
          size="sm"
          variant="outline"
          disabled={loading || !page?.next}
          onClick={() => {
            setLoading(true)
            setPrevious((v) => [...v, before])
            setBefore(page?.next ?? undefined)
          }}
        >
          {t('records.nextPage')}
        </Button>
        <span>{t('records.retentionNotice')}</span>
      </div>
      <RecordDetails
        record={selected}
        onClose={() => {
          selection.current++
          setSelected(null)
        }}
      />
    </div>
  )
}
