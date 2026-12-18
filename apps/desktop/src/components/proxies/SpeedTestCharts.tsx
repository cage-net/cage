import { useTranslation } from 'react-i18next'
import type { BandwidthSample, RatePoint } from '@/lib/backend'
import { latencySegments, niceMax } from '@/lib/speedtest'
import { cn } from '@/lib/utils'

const LATENCY_SLOTS = 10
/** Sustained transfer duration matching the engine; keeps the x-axis fixed to this span during a test. */
const SUSTAIN_MS = 8000

const number = (value: number) => value.toFixed(1)
const dot = (value: number) => value < 300 ? 'bg-success'
  : value < 600 ? 'bg-amber-600 dark:bg-amber-400' : 'bg-destructive'

export function LatencyChart({ samples, median }: { samples: Array<number | null>; median: number | null }) {
  const { t } = useTranslation('proxies')
  if (samples.length === 0) return null
  const slots = Math.max(LATENCY_SLOTS, samples.length)
  const top = niceMax(Math.max(0, ...samples.filter((value) => value !== null), median ?? 0) * 1.1)
  const x = (index: number) => (index + 0.5) / slots * 100
  const y = (value: number) => 100 - value / top * 100
  const failures = samples.filter((value) => value === null).length

  return (
    <div role="img" aria-label={failures > 0 ? t('speedTest.chart.ariaWithFailures', { count: samples.length, failures }) : t('speedTest.chart.aria', { count: samples.length })}
      className="relative h-16 border-b border-border">
      <span className="absolute left-0 top-0 text-[10px] leading-none tabular-nums text-muted-foreground">{top} ms</span>
      {median !== null && <div className="absolute inset-x-0 border-t border-dashed border-muted-foreground/50" style={{ top: `${y(median)}%` }} />}
      <svg className="absolute inset-0 size-full overflow-visible text-muted-foreground/60" viewBox="0 0 100 100" preserveAspectRatio="none" aria-hidden>
        {latencySegments(samples).map((segment) => (
          <polyline key={segment[0]} points={segment.map((index) => `${x(index)},${y(samples[index]!)}`).join(' ')}
            fill="none" stroke="currentColor" strokeWidth={1.5} vectorEffect="non-scaling-stroke" />
        ))}
      </svg>
      {samples.map((value, index) => value === null
        ? <span key={index} title={t('speedTest.chart.tooltipFailed', { index: index + 1 })} className="absolute bottom-0 -translate-x-1/2 translate-y-1/2 text-[11px] leading-none text-destructive" style={{ left: `${x(index)}%` }}>×</span>
        : <span key={index} title={t('speedTest.chart.tooltipValue', { index: index + 1, value: number(value) })} className={cn('absolute size-1.5 -translate-x-1/2 -translate-y-1/2 rounded-full', dot(value))} style={{ left: `${x(index)}%`, top: `${y(value)}%` }} />)}
    </div>
  )
}

export function RateChart({ series, sustained, className }: { series: RatePoint[]; sustained: BandwidthSample | null; className: string }) {
  if (series.length === 0) return null
  const end = series[series.length - 1].elapsedMs
  const span = Math.max(SUSTAIN_MS, end)
  const top = Math.max(...series.map((point) => point.mbps)) * 1.15 || 1
  const points = series.map((point) => `${point.elapsedMs / span * 100},${100 - point.mbps / top * 100}`)
  const first = series[0].elapsedMs / span * 100
  const last = end / span * 100

  return (
    <div className="relative mt-2 h-10" aria-hidden>
      {sustained && <div className="absolute inset-y-0 bg-foreground/5" style={{ left: `${(end - sustained.durationMs) / span * 100}%`, width: `${sustained.durationMs / span * 100}%` }} />}
      <svg className={cn('absolute inset-0 size-full', className)} viewBox="0 0 100 100" preserveAspectRatio="none">
        <path d={`M${first},100 L${points.join(' L')} L${last},100 Z`} fill="currentColor" fillOpacity={0.15} />
        <polyline points={points.join(' ')} fill="none" stroke="currentColor" strokeWidth={1.5} vectorEffect="non-scaling-stroke" />
      </svg>
    </div>
  )
}
