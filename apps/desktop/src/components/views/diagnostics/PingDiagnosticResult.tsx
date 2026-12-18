import { useState, type CSSProperties } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'
import { TweenedNumber } from '@/components/common/TweenedNumber'
import { Badge } from '@/components/ui/badge'
import type { DiagnosticSnapshot } from '@/lib/network-diagnostics'
import { computePingModel, formatMsCompact, type PingBadgeTone } from '@/lib/ping-visual'
import { cn } from '@/lib/utils'

const badgeToneClasses: Record<PingBadgeTone, string> = {
  running: 'border-brand/35 bg-brand/10 text-brand',
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
  warn: 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400',
  fail: 'border-destructive/35 bg-destructive/10 text-destructive',
  neutral: 'border-border bg-muted/50 text-muted-foreground',
}

const hatchStyle = (color: string): CSSProperties => ({
  backgroundImage: `repeating-linear-gradient(-45deg, transparent 0 4px, ${color} 4px 7px)`,
})

const formatOneDecimal = (value: number) => value.toFixed(1)

function edgeAlignClass(percent: number): string {
  if (percent <= 8) return 'translate-x-0 text-left'
  if (percent >= 92) return '-translate-x-full text-right'
  return '-translate-x-1/2 text-center'
}

export function PingDiagnosticResult({ snapshot }: { snapshot: DiagnosticSnapshot }) {
  const { t } = useTranslation('diagnostics')
  const [hoveredSeq, setHoveredSeq] = useState<number | null>(null)
  const [pinnedSeq, setPinnedSeq] = useState<number | null>(null)

  const formatDelta = (rttMs: number, avgMs: number | null): string | null => {
    if (avgMs === null) return null
    const delta = rttMs - avgMs
    if (Math.abs(delta) < 0.05) return t('ping.deltaNearAvg')
    return t('ping.deltaVsAvg', { delta: `${delta > 0 ? '+' : ''}${delta.toFixed(1)}` })
  }

  const model = computePingModel(snapshot)
  const activeSeq = hoveredSeq ?? pinnedSeq
  const inspectedSlot =
    activeSeq !== null ? model.slots.find((slot) => slot.sequence === activeSeq) ?? null : null

  const hasSpikes = model.slots.some((slot) => slot.isSpike)
  const hasFailures = model.slots.some((slot) => slot.status === 'fail')

  return (
    <div className="space-y-4">
      <div className="space-y-5 rounded-xl border border-border p-5">
        {/* Primary verdict */}
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1.5">
            <div className="flex items-baseline gap-2">
              {model.headlineMs !== null ? (
                <>
                  <span className="text-3xl font-semibold tabular-nums tracking-tight text-foreground">
                    <TweenedNumber
                      initialValue={model.headlineMs}
                      value={model.headlineMs}
                      format={formatOneDecimal}
                    />
                  </span>
                  <span className="text-sm text-muted-foreground">{t('ping.msAvg')}</span>
                </>
              ) : (
                <span className="text-2xl font-medium text-muted-foreground">
                  {model.headlineFallback}
                </span>
              )}
            </div>

            {!model.dnsFailed && (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs tabular-nums text-muted-foreground">
                <span>
                  {t('ping.replies')} <strong className="font-medium text-foreground">{model.received}</strong> / {model.sent}
                  {model.pending > 0 && t(model.running ? 'ping.pendingCount' : 'ping.undecidedCount', { count: model.pending })}
                </span>
                {model.lossPercent !== null && (
                  <span
                    className={cn(
                      model.lossPercent >= 50
                        ? 'font-medium text-destructive'
                        : model.lossPercent > 0
                          ? 'font-medium text-amber-600 dark:text-amber-400'
                          : undefined,
                    )}
                  >
                    {t('ping.loss', { percent: model.lossPercent.toFixed(1) })}
                  </span>
                )}
                {model.jitterMs !== null && <span>{t('ping.jitter', { ms: model.jitterMs.toFixed(1) })}</span>}
                {model.stddevMs !== null && <span>{t('ping.stddev', { ms: model.stddevMs.toFixed(1) })}</span>}
                {model.minMs !== null && model.maxMs !== null && (
                  <span>
                    {t('ping.range', { min: model.minMs.toFixed(1), max: model.maxMs.toFixed(1) })}
                  </span>
                )}
              </div>
            )}
          </div>

          <Badge variant="outline" className={cn('shrink-0 font-normal', badgeToneClasses[model.badgeTone])}>
            {model.badgeText}
          </Badge>
        </div>

        {/* Per-probe latency pulse track */}
        {model.slots.length > 0 && (
          <div className="space-y-2">
            <div className="flex items-center justify-between text-[11px] tabular-nums text-muted-foreground">
              <span>{t('ping.perProbeRtt')}</span>
              <span className="font-mono">{formatMsCompact(model.yMax)} ms</span>
            </div>

            <div
              className="relative h-28 select-none"
              role="group"
              aria-label={
                model.avgMs !== null
                  ? t('ping.chartAriaAvg', { sent: model.sent, received: model.received, avg: model.avgMs.toFixed(1) })
                  : t('ping.chartAriaSent', { sent: model.sent })
              }
            >
              {/* Background grid lines */}
              <div aria-hidden="true" className="pointer-events-none absolute inset-0">
                <div className="absolute inset-x-0 top-0 border-t border-dashed border-border/60" />
                <div className="absolute inset-x-0 top-1/2 border-t border-dashed border-border/45" />
                <div className="absolute inset-x-0 bottom-0 border-t border-border" />
              </div>

              {/* Mean ± stddev variance band */}
              {model.bandLowPercent !== null && model.bandHighPercent !== null && (
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-x-0 bg-emerald-500/8 transition-[bottom,height] duration-500 ease-out motion-reduce:transition-none dark:bg-emerald-500/10"
                  style={{
                    bottom: `${model.bandLowPercent}%`,
                    height: `${Math.max(2, model.bandHighPercent - model.bandLowPercent)}%`,
                  }}
                />
              )}

              {/* Mean reference line */}
              {model.avgLinePercent !== null && model.avgMs !== null && (
                <div
                  aria-hidden="true"
                  className="pointer-events-none absolute inset-x-0 z-10 border-t border-dashed border-emerald-600/55 transition-[bottom] duration-500 ease-out motion-reduce:transition-none dark:border-emerald-400/55"
                  style={{ bottom: `${model.avgLinePercent}%` }}
                />
              )}

              {/* Sequence slot bars */}
              <div
                className="relative z-20 grid h-full items-end gap-1.5"
                style={{ gridTemplateColumns: `repeat(${model.slots.length}, minmax(0, 1fr))` }}
              >
                {model.slots.map((slot) => {
                  const interactive = slot.status === 'ok' || slot.status === 'fail'
                  const selected = activeSeq === slot.sequence
                  const dimmed = activeSeq !== null && !selected && interactive

                  if (!interactive) {
                    return (
                      <div
                        key={slot.sequence}
                        className="relative flex h-full flex-col items-center justify-end"
                      >
                        {slot.status === 'probing' ? (
                          <div className="relative flex h-full w-full items-center justify-center">
                            <span
                              aria-hidden="true"
                              className="absolute inset-y-2 left-1/2 -translate-x-1/2 border-l border-dashed border-brand/40"
                            />
                            <span className="relative flex size-4 items-center justify-center">
                              <span className="absolute inline-flex size-full rounded-full bg-brand/35 animate-ping motion-reduce:animate-none" />
                              <span className="relative size-2 rounded-full bg-brand ring-2 ring-background" />
                            </span>
                          </div>
                        ) : (
                          <span
                            aria-hidden="true"
                            className="mb-0.5 h-1 w-full max-w-8 rounded-full bg-muted-foreground/20"
                          />
                        )}
                      </div>
                    )
                  }

                  return (
                    <button
                      key={slot.sequence}
                      type="button"
                      aria-label={
                        slot.status === 'ok' && slot.rttMs !== null
                          ? t('ping.slotAriaOk', { seq: slot.sequence, rtt: slot.rttMs.toFixed(1) })
                          : t('ping.slotAriaFail', { seq: slot.sequence, error: slot.error ?? t('ping.noResponse') })
                      }
                      aria-pressed={pinnedSeq === slot.sequence}
                      onMouseEnter={() => setHoveredSeq(slot.sequence)}
                      onMouseLeave={() =>
                        setHoveredSeq((current) => (current === slot.sequence ? null : current))
                      }
                      onFocus={() => setHoveredSeq(slot.sequence)}
                      onBlur={() =>
                        setHoveredSeq((current) => (current === slot.sequence ? null : current))
                      }
                      onClick={() =>
                        setPinnedSeq((current) => (current === slot.sequence ? null : slot.sequence))
                      }
                      className={cn(
                        'group relative flex h-full cursor-pointer flex-col items-center justify-end rounded-t-md px-0.5 transition-[background-color,opacity] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring motion-reduce:transition-none',
                        selected ? 'bg-muted/55' : 'hover:bg-muted/35',
                        dimmed && 'opacity-50',
                      )}
                    >
                      {slot.status === 'ok' ? (
                        <div
                          className={cn(
                            'relative w-full max-w-8 rounded-t-md transition-[height,background-color] duration-300 ease-out motion-reduce:transition-none',
                            slot.isSpike
                              ? 'bg-amber-500/80 dark:bg-amber-400/80'
                              : 'bg-emerald-500/80 dark:bg-emerald-500/75',
                            selected && (slot.isSpike ? 'bg-amber-500' : 'bg-emerald-500'),
                          )}
                          style={{ height: `${slot.heightPercent}%` }}
                        >
                          {selected && (
                            <span
                              aria-hidden="true"
                              className={cn(
                                'absolute -top-1 left-1/2 size-2 -translate-x-1/2 rounded-full ring-2 ring-background',
                                slot.isSpike ? 'bg-amber-500' : 'bg-emerald-500',
                              )}
                            />
                          )}
                        </div>
                      ) : (
                        <div
                          className="relative flex h-full w-full max-w-8 flex-col items-center justify-end overflow-hidden rounded-t-md bg-destructive/12"
                          style={hatchStyle('color-mix(in oklab, var(--destructive) 28%, transparent)')}
                        >
                          <span
                            aria-hidden="true"
                            className={cn(
                              'mb-1.5 size-2 rounded-full bg-destructive ring-2 ring-background transition-transform duration-150 motion-reduce:transition-none',
                              selected && 'scale-125',
                            )}
                          />
                        </div>
                      )}
                    </button>
                  )
                })}
              </div>
            </div>

            {/* Sequence index ticks */}
            <div
              aria-hidden="true"
              className="grid gap-1.5 text-center font-mono text-[11px] tabular-nums text-muted-foreground"
              style={{ gridTemplateColumns: `repeat(${model.slots.length}, minmax(0, 1fr))` }}
            >
              {model.slots.map((slot) => (
                <span
                  key={slot.sequence}
                  className={cn(
                    activeSeq === slot.sequence && 'font-medium text-foreground',
                    slot.status === 'fail' && 'text-destructive/80',
                  )}
                >
                  {slot.sequence}
                </span>
              ))}
            </div>

            {/* Fixed-height inspector row */}
            <div className="flex min-h-5 flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs tabular-nums text-muted-foreground">
              {inspectedSlot ? (
                <>
                  <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span
                      aria-hidden="true"
                      className={cn(
                        'size-1.5 shrink-0 rounded-full',
                        inspectedSlot.status === 'fail'
                          ? 'bg-destructive'
                          : inspectedSlot.isSpike
                            ? 'bg-amber-500'
                            : 'bg-emerald-500',
                      )}
                    />
                    <span className="font-mono text-foreground">{t('ping.probeNumber', { seq: inspectedSlot.sequence })}</span>
                    <span>
                      {inspectedSlot.status === 'ok'
                        ? t('ping.replyReceived')
                        : inspectedSlot.error ?? t('ping.noResponse')}
                    </span>
                  </div>
                  <div className="flex shrink-0 items-center gap-2.5">
                    {inspectedSlot.status === 'ok' && inspectedSlot.rttMs !== null ? (
                      <>
                        <span className="font-mono text-foreground">
                          {inspectedSlot.rttMs.toFixed(1)} ms
                        </span>
                        {formatDelta(inspectedSlot.rttMs, model.avgMs) && (
                          <span>{formatDelta(inspectedSlot.rttMs, model.avgMs)}</span>
                        )}
                      </>
                    ) : (
                      <span>—</span>
                    )}
                  </div>
                </>
              ) : model.running ? (
                <span>
                  {t('ping.probingProgress', { current: Math.min(model.sent || 1, model.slots.length), total: model.slots.length })}
                </span>
              ) : (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]">
                  <span className="inline-flex items-center gap-1.5">
                    <span aria-hidden="true" className="size-1.5 rounded-full bg-emerald-500" />
                    {t('ping.legendNormal')}
                  </span>
                  {hasSpikes && (
                    <span className="inline-flex items-center gap-1.5">
                      <span aria-hidden="true" className="size-1.5 rounded-full bg-amber-500" />
                      {t('ping.legendSpike')}
                    </span>
                  )}
                  {hasFailures && (
                    <span className="inline-flex items-center gap-1.5">
                      <span aria-hidden="true" className="size-1.5 rounded-full bg-destructive" />
                      {t('ping.legendFail')}
                    </span>
                  )}
                  {model.bandLowPercent !== null && (
                    <span className="inline-flex items-center gap-1.5">
                      <span aria-hidden="true" className="h-0 w-3 border-t border-dashed border-emerald-600/70 dark:border-emerald-400/70" />
                      {t('ping.legendBand')}
                    </span>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {/* RTT distribution ruler (visually aligned with the Path MTU convergence ruler) */}
        {model.ruler && (
          <div className="space-y-1.5 border-t border-border/60 pt-4">
            <div className="flex items-center justify-between text-[11px] text-muted-foreground">
              <span>{t('ping.rulerTitle')}</span>
              <span className="font-mono tabular-nums">
                {t('ping.rulerSummary', { min: model.minMs?.toFixed(1), avg: model.avgMs?.toFixed(1), max: model.maxMs?.toFixed(1) })}
              </span>
            </div>
            <div className="relative pt-3 pb-5">
              <div className="relative h-2 w-full overflow-hidden rounded-full bg-muted">
                {/* Min-max span */}
                <div
                  className="absolute inset-y-0 bg-foreground/12 transition-[left,width] duration-500 ease-out motion-reduce:transition-none"
                  style={{
                    left: `${model.ruler.minPercent}%`,
                    width: `${Math.max(1.5, model.ruler.maxPercent - model.ruler.minPercent)}%`,
                  }}
                />
                {/* Mean ± stddev core range */}
                <div
                  className="absolute inset-y-0 bg-emerald-500/50 transition-[left,width] duration-500 ease-out motion-reduce:transition-none dark:bg-emerald-500/45"
                  style={{
                    left: `${model.ruler.bandStartPercent}%`,
                    width: `${Math.max(2, model.ruler.bandEndPercent - model.ruler.bandStartPercent)}%`,
                  }}
                />
              </div>

              {/* Mean tick mark */}
              <div
                aria-hidden="true"
                className="pointer-events-none absolute top-[9px] h-3.5 w-0.5 -translate-x-1/2 rounded-full bg-emerald-600 transition-[left] duration-500 ease-out motion-reduce:transition-none dark:bg-emerald-400"
                style={{ left: `${model.ruler.avgPercent}%` }}
              />

              {/* Valid response sample markers */}
              {model.ruler.dots.map((dot) => {
                const selected = activeSeq === dot.sequence
                return (
                  <button
                    key={dot.sequence}
                    type="button"
                    aria-label={t('ping.dotAria', { seq: dot.sequence, rtt: dot.rttMs.toFixed(1) })}
                    aria-pressed={pinnedSeq === dot.sequence}
                    onMouseEnter={() => setHoveredSeq(dot.sequence)}
                    onMouseLeave={() =>
                      setHoveredSeq((current) => (current === dot.sequence ? null : current))
                    }
                    onFocus={() => setHoveredSeq(dot.sequence)}
                    onBlur={() =>
                      setHoveredSeq((current) => (current === dot.sequence ? null : current))
                    }
                    onClick={() =>
                      setPinnedSeq((current) => (current === dot.sequence ? null : dot.sequence))
                    }
                    className={cn(
                      'absolute top-[16px] flex size-5 -translate-x-1/2 -translate-y-1/2 cursor-pointer items-center justify-center rounded-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                      selected ? 'z-25' : 'z-10',
                    )}
                    style={{ left: `clamp(5px, ${dot.percent}%, calc(100% - 5px))` }}
                  >
                    <span
                      className={cn(
                        'size-2 rounded-full ring-2 ring-background transition-transform duration-150 motion-reduce:transition-none',
                        dot.isSpike ? 'bg-amber-500' : 'bg-emerald-500',
                        selected &&
                          cn(
                            'scale-125 ring-4',
                            dot.isSpike ? 'ring-amber-500/35' : 'ring-emerald-500/35',
                          ),
                      )}
                    />
                  </button>
                )
              })}

              {/* Ruler scale ticks */}
              <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 bottom-0 h-4">
                {model.ruler.ticks.map((tick) => (
                  <span
                    key={`${tick.label}-${tick.percent.toFixed(1)}`}
                    className={cn(
                      'absolute top-0 whitespace-nowrap font-mono text-[11px] leading-none tabular-nums',
                      edgeAlignClass(tick.percent),
                      tick.emphasized ? 'font-medium text-foreground' : 'text-muted-foreground/80',
                    )}
                    style={{ left: `${tick.percent}%` }}
                  >
                    {tick.label} ms
                  </span>
                ))}
              </div>
            </div>
          </div>
        )}

        {model.fatalError && (
          <p
            role="status"
            className="rounded-lg border border-destructive/25 bg-destructive/5 px-3 py-2 text-xs leading-relaxed text-destructive"
          >
            {model.fatalError}
          </p>
        )}
      </div>

      {/* Probe details (collapsible fallback, bi-directionally linked with the bar chart and ruler above) */}
      {snapshot.report.samples.length > 0 && (
        <details className="group text-xs">
          <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-muted-foreground transition-colors hover:text-foreground [&::-webkit-details-marker]:hidden">
            <ChevronRight className="size-3.5 transition-transform duration-150 group-open:rotate-90 motion-reduce:transition-none" />
            <span>{t('ping.detailsSummary', { count: snapshot.report.samples.length })}</span>
          </summary>
          <div className="mt-3 overflow-x-auto">
            <table className="w-full whitespace-nowrap text-left text-xs tabular-nums">
              <thead className="text-muted-foreground">
                <tr>
                  {[t('ping.columns.attempt'), t('ping.columns.result'), t('ping.columns.rtt')].map((label) => (
                    <th key={label} className="px-3 py-2 font-normal">
                      {label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {snapshot.report.samples.map((sample) => {
                  const highlighted = activeSeq === sample.sequence
                  return (
                    <tr
                      key={sample.sequence}
                      onMouseEnter={() => setHoveredSeq(sample.sequence)}
                      onMouseLeave={() =>
                        setHoveredSeq((current) => (current === sample.sequence ? null : current))
                      }
                      onClick={() =>
                        setPinnedSeq((current) => (current === sample.sequence ? null : sample.sequence))
                      }
                      className={cn(
                        'cursor-pointer border-t border-border transition-colors',
                        highlighted ? 'bg-muted/60' : 'hover:bg-muted/30',
                      )}
                    >
                      <td className="px-3 py-2.5 font-mono">{sample.sequence}</td>
                      <td className="max-w-72 whitespace-normal px-3 py-2.5">
                        {sample.error ?? t('ping.replyReceived')}
                      </td>
                      <td className="px-3 py-2.5 font-mono">
                        {sample.error ? '—' : `${sample.elapsedMs.toFixed(1)} ms`}
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </details>
      )}

      <p className="text-xs leading-relaxed text-muted-foreground">
        {t('ping.footnote')}
      </p>
    </div>
  )
}
