import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Activity, ArrowDown, ArrowUp, LoaderCircle, Play, Square } from 'lucide-react'
import { backend, type BandwidthSample, type ProxySpeedTest as Test } from '@/lib/backend'
import { runSpeedTestBatch } from '@/lib/speedtest'
import { outboundNames } from '@/lib/endpoints'
import { countryFromCode } from '@/lib/countries'
import { SESSION_START, currentRecord, loadMeasurements, measuredAgo, outboundFingerprint, saveMeasurements } from '@/lib/measurements'
import { cn } from '@/lib/utils'
import type { Settings } from '@/types'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { Copyable } from '@/components/common/Copyable'
import { LatencyChart, RateChart } from './SpeedTestCharts'

const number = (value: number | null | undefined) => value == null ? '—' : value.toFixed(1)
const size = (bytes: number) => bytes >= 1024 * 1024 ? `${(bytes / 1024 / 1024).toFixed(1)} MB` : `${(bytes / 1024).toFixed(0)} KB`
const color = (value: number | null | undefined) => value == null ? 'text-muted-foreground'
  : value < 300 ? 'text-success'
    : value < 600 ? 'text-amber-700 dark:text-amber-400' : 'text-destructive'

function Metric({ label, value, unit, icon, note, chart, className }: {
  label: string; value: number | null | undefined; unit: string; icon?: ReactNode; note?: string; chart?: ReactNode; className?: string
}) {
  return (
    <div className="rounded-lg bg-muted/60 p-3">
      <div className="mb-2 flex items-center gap-1.5 text-xs text-muted-foreground">{icon}{label}</div>
      <div className={cn('flex items-baseline gap-1.5 tabular-nums', className)}>
        <span className="text-xl font-semibold tracking-tight">{number(value)}</span>
        <span className="text-xs text-muted-foreground">{unit}</span>
      </div>
      {note && <div className="mt-1 text-xs tabular-nums text-muted-foreground">{note}</div>}
      {chart}
    </div>
  )
}

function BandwidthDetails({ label, samples, sustained }: { label: string; samples: BandwidthSample[]; sustained: BandwidthSample | null }) {
  const { t } = useTranslation('proxies')
  const rows = [
    ...samples.map((sample) => ({ kind: t('speedTest.bandwidthKindStartup'), sample })),
    ...sustained ? [{ kind: t('speedTest.bandwidthKindSustained'), sample: sustained }] : [],
  ]
  if (rows.length === 0) return null
  return (
    <details className="rounded-lg border border-border p-3">
      <summary className="cursor-pointer text-xs font-medium">{t('speedTest.bandwidthSummary', { label, count: rows.length })}</summary>
      <table className="mt-3 w-full text-right text-xs tabular-nums">
        <thead className="text-muted-foreground"><tr><th className="pb-2 text-left font-normal">{t('speedTest.colType')}</th><th className="pb-2 font-normal">{t('speedTest.colTransferred')}</th><th className="pb-2 font-normal">{t('speedTest.colDuration')}</th><th className="pb-2 font-normal">{t('speedTest.colSpeed')}</th></tr></thead>
        <tbody>{rows.map(({ kind, sample }, index) => (
          <tr key={index} className="border-t border-border"><td className="py-1.5 text-left">{kind}</td><td>{size(sample.bytes)}</td><td>{number(sample.durationMs)} ms</td><td>{number(sample.mbps)} Mbps</td></tr>
        ))}</tbody>
      </table>
    </details>
  )
}

type Entry = { name: string; value: Test | null; error: string | null; testedAt?: number }

function ResultCard({ entry, index, cancelled }: { entry: Entry; index: number; cancelled: boolean }) {
  const { t } = useTranslation('proxies')
  const test = entry.value
  const network = test?.network
  const countryName = (code: string | null | undefined) => countryFromCode(code ?? undefined)?.name ?? code
  const location = [countryName(network?.country), network?.region, network?.city].filter(Boolean).filter((part, index, parts) => parts.indexOf(part) === index).join(' · ')
  const successes = test?.latencySamples.filter((value) => value !== null) ?? []
  const startup = (value: number | null | undefined) => value == null ? undefined : t('speedTest.startupRate', { rate: number(value) })

  return (
    <article className={cn('space-y-3 rounded-xl border border-border p-4', test?.running && 'border-brand/40', entry.testedAt !== undefined && entry.testedAt < SESSION_START && 'opacity-70')}>
      <div className="flex items-center justify-between gap-3">
        <h4 className="min-w-0 truncate text-[13px] font-semibold"><span className="mr-2 text-xs text-muted-foreground">{index + 1}</span>{entry.name}</h4>
        <span role="status" className="flex shrink-0 items-center gap-1.5 text-xs text-muted-foreground">
          {test?.running && <LoaderCircle className="size-3 animate-spin" />}
          {entry.error ? t('speedTest.phases.failed') : test ? test.phase === 'complete' && test.errors.length > 0 ? t('speedTest.status.partialComplete') : t(`speedTest.phases.${test.phase}`) : t(cancelled ? 'speedTest.status.notTested' : 'speedTest.status.pending')}
          {test?.phase === 'latency' && ` ${test.latencySamples.length}/10`}
          {entry.testedAt !== undefined && ` · ${measuredAgo(entry.testedAt)}`}
        </span>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <Metric label={t('speedTest.downloadSpeed')} value={test?.downloadSustained?.mbps} unit="Mbps" icon={<ArrowDown className="size-3.5" />} note={startup(test?.downloadStartupMbps)}
          chart={test && <RateChart series={test.downloadSeries ?? []} sustained={test.downloadSustained} className="text-brand" />} />
        <Metric label={t('speedTest.uploadSpeed')} value={test?.uploadSustained?.mbps} unit="Mbps" icon={<ArrowUp className="size-3.5" />} note={startup(test?.uploadStartupMbps)}
          chart={test && <RateChart series={test.uploadSeries ?? []} sustained={test.uploadSustained} className="text-upload" />} />
        <Metric label={t('speedTest.latency')} value={test?.latencyMs} unit="ms" className={color(test?.latencyMs)} />
        <Metric label={t('speedTest.jitter')} value={test?.jitterMs} unit="ms" />
      </div>
      {test && <LatencyChart samples={test.latencySamples} median={test.latencyMs} />}

      {network && <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
        {network.clientIp && <Copyable value={network.clientIp} className="font-mono" />}
        {network.asn != null && <span>AS{network.asn}</span>}
        {location && <span>{location}</span>}
      </div>}
      {test && <details className="space-y-3">
        <summary className="cursor-pointer text-xs text-muted-foreground">{t('speedTest.detailsSummary')}</summary>
        <div className="rounded-xl border border-border p-4">
          <h4 className="mb-3 text-xs font-semibold">{t('speedTest.egressInfo')}</h4>
          <dl className="grid grid-cols-[5.5rem_1fr] gap-x-3 gap-y-2 text-xs">
            <dt className="text-muted-foreground">{t('speedTest.ipAddress')}</dt><dd className="min-w-0 break-all">{network?.clientIp ? <Copyable value={network.clientIp} className="font-mono" /> : '—'}</dd>
            <dt className="text-muted-foreground">{t('speedTest.ipVersion')}</dt><dd>{network?.clientIp ? network.clientIp.includes(':') ? 'IPv6' : 'IPv4' : '—'}</dd>
            <dt className="text-muted-foreground">{t('speedTest.location')}</dt><dd>{location || '—'}</dd>
            <dt className="text-muted-foreground">{t('speedTest.asn')}</dt><dd className="font-mono">{network?.asn != null ? `AS${network.asn}` : '—'}</dd>
            <dt className="text-muted-foreground">{t('speedTest.networkName')}</dt><dd className="break-words">{network?.asOrganization || '—'}</dd>
            <dt className="text-muted-foreground">{t('speedTest.testServer')}</dt><dd>{[countryName(network?.colo?.cca2), test?.serverLocation, network?.colo?.iata].filter(Boolean).join(' · ') || '—'}</dd>
          </dl>
          <p className="mt-3 text-xs text-muted-foreground">{t('speedTest.geoIpNote')}</p>
        </div>
        {test.latencySamples.length > 0 && (
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs"><h4 className="font-semibold">{t('speedTest.latencySamples')}</h4><span className="text-muted-foreground">{t('speedTest.samplesSucceeded', { succeeded: successes.length, total: test.latencySamples.length })}</span></div>
            <div className="grid grid-cols-5 gap-2">{test.latencySamples.map((value, index) => (
              <div key={index} className="rounded-lg border border-border p-2 text-center"><div className="mb-1 text-xs text-muted-foreground">{t('speedTest.sampleIndex', { index: index + 1 })}</div><div className={cn('text-xs font-medium tabular-nums', value === null ? 'text-destructive' : color(value))}>{value === null ? t('speedTest.sampleFailed') : `${number(value)} ms`}</div></div>
            ))}</div>
            {successes.length > 0 && <p className="text-xs text-muted-foreground">{t('speedTest.latencyRangeSummary', { min: number(Math.min(...successes)), max: number(Math.max(...successes)), connect: number(test.connectionMs) })}</p>}
          </div>
        )}
        <div className="space-y-2"><BandwidthDetails label={t('speedTest.downloadSamples')} samples={test.downloadSamples} sustained={test.downloadSustained} /><BandwidthDetails label={t('speedTest.uploadSamples')} samples={test.uploadSamples} sustained={test.uploadSustained} /></div>
        {test.phase === 'complete' && [test.downloadSustained,test.uploadSustained].some((sample) => sample && sample.durationMs >= 2000 && sample.mbps > 0) && <p className="text-xs text-muted-foreground">{t('speedTest.bandwidthAddedNote')}</p>}
        <p className="text-xs tabular-nums text-muted-foreground">{t('speedTest.dataUsed', { size: size(test.downloadedBytes + test.uploadedBytes) })}</p>

        {test.errors.length > 0 && <details className="text-xs text-destructive"><summary className="cursor-pointer">{t('speedTest.errorsSummary', { count: test.errors.length })}</summary><ul className="mt-2 space-y-1">{test.errors.map((message, i) => <li key={i}>{message}</li>)}</ul></details>}
        <p className="text-xs text-muted-foreground">{t('speedTest.elapsedSeconds', { seconds: (test.elapsedMs / 1000).toFixed(0) })}</p>
      </details>}
      {(entry.error || test?.error) && <p role="alert" className="text-xs text-destructive">{entry.error || test?.error}</p>}
    </article>
  )
}

export function ProxySpeedTest({ open, name, settings, onClose, onRunningChange }: {
  open: boolean; name: string | null; settings: Settings; onClose: () => void; onRunningChange: (running: boolean) => void
}) {
  const { t } = useTranslation('proxies')
  const [entries, setEntries] = useState<Entry[]>([])
  const [status, setStatus] = useState<'idle' | 'running' | 'complete' | 'cancelled'>('idle')
  const [batchSnapshot, setBatchSnapshot] = useState('')
  const [batchName, setBatchName] = useState<string | null>(null)
  const [stopping, setStopping] = useState(false)
  const [error, setError] = useState('')
  const [records, setRecords] = useState(() => loadMeasurements().speed)
  const mounted = useRef(false)
  const latestSettings = useRef(settings)
  useLayoutEffect(() => { latestSettings.current = settings }, [settings])
  const activeId = useRef<string | null>(null)
  const inFlight = useRef(false)
  const stopped = useRef(false)
  const snapshot = JSON.stringify({ proxies: settings.proxies, endpoints: settings.endpoints, inbounds: settings.inbounds, bypassDscp: settings.bypassDscp })
  const running = status === 'running'
  const targets = outboundNames(settings).filter((candidate) => name === null || candidate === name).map((name) => ({ name }))
  const sameScope = batchName === name
  const hasResults = sameScope && entries.length > 0
  const visibleStatus = sameScope ? status : 'idle'
  const stale = hasResults && batchSnapshot !== snapshot
  const outbounds = [...settings.proxies, ...settings.endpoints ?? []]
  const cards: Entry[] = hasResults ? entries : targets.map(({ name }) => {
    const record = currentRecord(records, outbounds, name)
    return record ? { name, value: record.test, error: record.error, testedAt: record.testedAt } : { name, value: null, error: null }
  })
  const tested = cards.some((entry) => entry.value || entry.error)
  const finished = hasResults ? cards.filter((entry) => entry.error || entry.value && !entry.value.running).length : 0

  useEffect(() => {
    mounted.current = true
    return () => {
      mounted.current = false
      stopped.current = true
      if (activeId.current) void backend?.stopProxySpeedTest(activeId.current).catch(() => {})
      onRunningChange(false)
    }
  }, [onRunningChange])
  useEffect(() => {
    if (running && stale) {
      stopped.current = true
      if (activeId.current) void backend?.stopProxySpeedTest(activeId.current).catch(() => {})
    }
  }, [running, stale])

  const start = async () => {
    if (!backend || inFlight.current || targets.length === 0) return
    inFlight.current = true
    stopped.current = false
    const config = { proxies: settings.proxies, endpoints: settings.endpoints, rules: [], inbounds: settings.inbounds, bypassDscp: settings.bypassDscp }
    const names = targets.map((target) => target.name)
    // Persist final results keyed by the connection parameters at test time; skip cancelled tests.
    const values: Array<Test | null> = names.map(() => null)
    const record = (index: number, test: Test | null, error: string | null) => {
      const name = names[index]
      setRecords(saveMeasurements((saved) => ({ ...saved, speed: { ...saved.speed,
        [name]: { fingerprint: outboundFingerprint(outbounds, name), testedAt: Date.now(), test, error } } }),
      outboundNames(latestSettings.current)).speed)
    }
    setEntries(names.map((name) => ({ name, value: null, error: null })))
    setBatchName(name)
    setBatchSnapshot(snapshot)
    setStatus('running')
    setStopping(false)
    setError('')
    onRunningChange(true)
    try {
      const complete = await runSpeedTestBatch({ backend, config, names,
        stopped: () => stopped.current || !mounted.current,
        onActive: (id) => { activeId.current = id },
        onResult: (index, value) => {
          values[index] = value
          if (!value.running && value.phase !== 'cancelled') record(index, value, null)
          if (mounted.current) setEntries((previous) => previous.map((entry, i) => i === index ? { ...entry, value } : entry))
        },
        onError: (index, message) => {
          const value = values[index]
          record(index, value ? { ...value, running: false, phase: 'failed' } : null, message)
          if (mounted.current) setEntries((previous) => previous.map((entry, i) => i === index ? { ...entry, error: message, value: entry.value ? { ...entry.value, running: false, phase: 'failed' } : null } : entry))
        },
      })
      if (mounted.current) setStatus(complete ? 'complete' : 'cancelled')
    } catch (reason) {
      if (mounted.current) {
        setError(reason instanceof Error ? reason.message : t('speedTest.errors.interrupted'))
        setStatus('cancelled')
      }
    } finally {
      inFlight.current = false
      activeId.current = null
      if (mounted.current) { setStopping(false); onRunningChange(false) }
    }
  }
  const stop = () => {
    stopped.current = true
    setStopping(true)
    if (activeId.current) void backend?.stopProxySpeedTest(activeId.current).catch((reason: unknown) => {
      if (mounted.current) setError(typeof reason === 'string' ? reason : t('speedTest.errors.stopFailed'))
    })
  }
  const close = () => { if (inFlight.current) stop(); onClose() }

  return (
    <Sheet open={open} onOpenChange={(value) => { if (!value) close() }}>
      <SheetContent>
        <div className="border-b border-border p-5 pr-12">
          <SheetTitle className="text-[15px] font-semibold">{name !== null ? t('speedTest.titleSingle', { name }) : t('speedTest.title')}</SheetTitle>
          <SheetDescription className="mt-1 text-[13px] text-muted-foreground">{t(name !== null ? 'speedTest.descriptionSingle' : 'speedTest.descriptionAll')}</SheetDescription>
        </div>
        <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5">
          <div className="flex items-center justify-between text-[13px]">
            <span role="status">{t(running ? (stopping ? 'speedTest.status.stopping' : 'speedTest.status.running') : visibleStatus === 'complete' ? (name !== null ? 'speedTest.status.completeSingle' : 'speedTest.status.completeAll') : visibleStatus === 'cancelled' ? 'speedTest.status.cancelled' : 'speedTest.status.pending')}</span>
            <span className="tabular-nums text-muted-foreground">{finished}/{cards.length}</span>
          </div>
          {stale && <p className="text-xs text-amber-700 dark:text-amber-400">{t('speedTest.staleWarning')}</p>}
          {sameScope && error && <p role="alert" className="text-xs text-destructive">{error}</p>}
          {cards.map((entry, index) => <ResultCard key={`${index}:${entry.name}`} entry={entry} index={index} cancelled={visibleStatus === 'cancelled'} />)}
        </div>
        <div className="flex justify-end border-t border-border p-5">
          {running ? <Button variant="outline" size="sm" onClick={stop} disabled={stopping}><Square className="size-3" />{t(stopping ? 'speedTest.status.stopping' : 'speedTest.stopButton')}</Button>
            : <Button size="sm" onClick={() => void start()} disabled={!backend || targets.length === 0}>
              {tested ? <Activity className="size-3.5" /> : <Play className="size-3.5" />}{t(name !== null ? (tested ? 'speedTest.retestSingle' : 'speedTest.startSingle') : (tested ? 'speedTest.retestAll' : 'speedTest.startAll'))}
            </Button>}
        </div>
      </SheetContent>
    </Sheet>
  )
}
