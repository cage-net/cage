import { useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { Connection, TrafficRateSample } from '@/types'
import { formatSpeed } from '@/types'
import { formatTime } from '@/lib/format'
import { advanceConnectionTraffic, CONNECTION_TRAFFIC_WINDOW, connectionRateSegments, emptyConnectionTraffic } from '@/lib/connection-traffic'
import { backend } from '@/lib/backend'
import { usePageVisible } from '@/hooks/use-page-visible'

export function ConnectionTrafficChart({ connection, suspended, historical, recordedRates }: {
  connection: Connection
  suspended: boolean
  historical: boolean
  recordedRates: boolean
}) {
  const { t } = useTranslation(['connections', 'common'])
  const [history, setHistory] = useState(emptyConnectionTraffic)
  const [recorded, setRecorded] = useState<TrafficRateSample[] | null>(null)
  const [hover, setHover] = useState<number | null>(null)
  const id = useId()
  const visible = usePageVisible()
  const { id: connectionId, instanceId, status } = connection
  useEffect(() => {
    if (historical || !connection.capabilities.traffic) return
    // oxlint-disable-next-line react/set-state-in-effect -- Record consecutive samples from external connection snapshots without separate polling.
    setHistory((current) => advanceConnectionTraffic(current, connection, Date.now(), suspended))
  }, [connection, suspended, historical])

  useEffect(() => {
    if (!backend || !recordedRates || !visible || suspended) return
    const source = backend
    let active = true
    let reading = false
    const refresh = async () => {
      if (reading) return
      reading = true
      try {
        const series = await source.connectionRates(connectionId, instanceId)
        if (active) setRecorded(series)
      } catch {
        // Keep the last chart while the service is temporarily unavailable.
      } finally {
        reading = false
      }
    }
    void refresh()
    const timer = !historical && status === 'active' ? window.setInterval(() => void refresh(), 1000) : undefined
    return () => {
      active = false
      window.clearInterval(timer)
    }
  }, [connectionId, instanceId, historical, recordedRates, status, suspended, visible])

  if (!connection.capabilities.traffic) return null
  const rates = recorded ?? history.rates
  const end = rates.at(-1)?.time ?? 0
  const start = end - CONNECTION_TRAFFIC_WINDOW
  const peak = Math.max(1024, ...rates.flatMap((rate) => [rate.upload, rate.download])) * 1.1
  const x = (time: number) => (time - start) / CONNECTION_TRAFFIC_WINDOW * 100
  const y = (rate: number, direction: 'upload' | 'download') => 50 + (direction === 'upload' ? -1 : 1) * rate / peak * 50
  const selected = hover === null ? rates.at(-1) : rates.reduce<(typeof rates)[number] | undefined>((nearest, rate) =>
    !nearest || Math.abs(x(rate.time) - hover) < Math.abs(x(nearest.time) - hover) ? rate : nearest, undefined)
  const segments = connectionRateSegments(rates)
  const empty = t(historical || history.finished ? 'trafficChart.emptyFinished' : suspended ? 'trafficChart.emptyPaused' : 'trafficChart.emptyWaiting')

  return (
    <section className="text-[11px]" aria-label={t('trafficChart.ariaLabel')}>
      <div className="mb-2 flex flex-wrap items-center justify-between gap-x-3 gap-y-1 tabular-nums">
        <span className="text-muted-foreground">{hover !== null && selected ? formatTime(selected.time) : t('trafficChart.last60s')}</span>
        <div className="flex gap-3">
          <span className="inline-flex items-center gap-1.5"><i className="size-1.5 rounded-full bg-sky-500" />{t('common:direction.upload')} <span>{selected ? formatSpeed(selected.upload) : '—'}</span></span>
          <span className="inline-flex items-center gap-1.5"><i className="size-1.5 rounded-full bg-emerald-500" />{t('common:direction.download')} <span>{selected ? formatSpeed(selected.download) : '—'}</span></span>
        </div>
      </div>
      <div className="relative h-32" onPointerMove={(event) => {
        const bounds = event.currentTarget.getBoundingClientRect()
        setHover(Math.max(0, Math.min(100, (event.clientX - bounds.left) / bounds.width * 100)))
      }} onPointerLeave={() => setHover(null)}>
        <svg viewBox="0 0 100 100" preserveAspectRatio="none" className="absolute inset-0 size-full overflow-visible" role="img" aria-label={t('trafficChart.chartAria')}>
          <defs>
            {['upload', 'download'].map((key) => <linearGradient key={key} id={`${id}-${key}`} className={key === 'upload' ? 'text-sky-500' : 'text-emerald-500'} x1="0" y1={key === 'upload' ? '0' : '1'} x2="0" y2={key === 'upload' ? '1' : '0'}>
              <stop offset="0%" stopColor="currentColor" stopOpacity="0.3" />
              <stop offset="100%" stopColor="currentColor" stopOpacity="0.02" />
            </linearGradient>)}
          </defs>
          {[0, 25, 50, 75, 100].map((value) => <line key={value} x1="0" x2="100" y1={value} y2={value} className="stroke-border" strokeDasharray={value === 50 ? undefined : '2 4'} vectorEffect="non-scaling-stroke" />)}
          {(['download', 'upload'] as const).map((key) => <g key={key} className={key === 'upload' ? 'text-sky-500' : 'text-emerald-500'}>
            {segments.map((segment) => {
              const points = segment.map((rate) => `${x(rate.time)},${y(rate[key], key)}`).join(' L')
              return <g key={segment[0].time}>
                <path d={`M${x(segment[0].time)},50 L${points} L${x(segment.at(-1)!.time)},50 Z`} fill={`url(#${id}-${key})`} />
                <path d={`M${points}`} fill="none" stroke="currentColor" strokeWidth="1.5" vectorEffect="non-scaling-stroke" />
              </g>
            })}
          </g>)}
        </svg>
        {rates.length > 0 ? <>
          <span className="pointer-events-none absolute left-0 top-0 bg-background/80 pr-1 text-[10px] tabular-nums text-muted-foreground">{t('common:direction.upload')} {formatSpeed(peak)}</span>
          <span className="pointer-events-none absolute bottom-0 left-0 bg-background/80 pr-1 text-[10px] tabular-nums text-muted-foreground">{t('common:direction.download')} {formatSpeed(peak)}</span>
          {hover !== null && selected && <div className="pointer-events-none absolute inset-y-0 border-l border-dashed border-muted-foreground/50" style={{ left: `${x(selected.time)}%` }} />}
          {selected && (['upload', 'download'] as const).map((key) => <span key={key} className={`pointer-events-none absolute size-1.5 -translate-x-1/2 -translate-y-1/2 rounded-full ${key === 'upload' ? 'bg-sky-500' : 'bg-emerald-500'}`} style={{ left: `${x(selected.time)}%`, top: `${y(selected[key], key)}%` }} />)}
        </> : <span className="absolute inset-0 flex items-center justify-center text-muted-foreground">{empty}</span>}
      </div>
      <div className="mt-1 flex justify-between text-[10px] tabular-nums text-muted-foreground"><span>−60 s</span><span>−30 s</span><span>0 s</span></div>
    </section>
  )
}
