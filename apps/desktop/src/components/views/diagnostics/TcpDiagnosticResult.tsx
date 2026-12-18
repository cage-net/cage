import { useState, type CSSProperties } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'
import { IP } from '@/components/common/IP'
import { TweenedNumber } from '@/components/common/TweenedNumber'
import { Badge } from '@/components/ui/badge'
import type { DiagnosticSnapshot } from '@/lib/network-diagnostics'
import { computeTcpModel, type TcpBadgeTone } from '@/lib/tcp-visual'
import { cn } from '@/lib/utils'

const badgeToneClasses: Record<TcpBadgeTone, string> = {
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

export function TcpDiagnosticResult({ snapshot }: { snapshot: DiagnosticSnapshot }) {
  const { t } = useTranslation('diagnostics')
  const [hoveredSeq, setHoveredSeq] = useState<number | null>(null)
  const [pinnedSeq, setPinnedSeq] = useState<number | null>(null)

  const model = computeTcpModel(snapshot)
  const activeSeq = hoveredSeq ?? pinnedSeq
  const inspectedSlot =
    activeSeq !== null ? model.slots.find((slot) => slot.sequence === activeSeq) ?? null : null

  const hasRefused = model.slots.some((slot) => slot.status === 'refused')
  const hasFail = model.slots.some((slot) => slot.status === 'fail')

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
                  <span className="text-sm text-muted-foreground">{t('tcp.msHandshake')}</span>
                </>
              ) : (
                <span className="text-2xl font-medium text-muted-foreground">
                  {model.headlineFallback}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs tabular-nums text-muted-foreground">
              {model.targetIp && (
                <span className="inline-flex items-center font-mono text-foreground/85">
                  <IP value={model.targetIp} className="font-mono" />
                  <span>:{model.port}</span>
                </span>
              )}
              {!model.dnsFailed && (
                <span>
                  {t('tcp.reachable')} <strong className="font-medium text-foreground">{model.succeeded}</strong> /{' '}
                  {model.running ? model.totalSlots : model.attempted || model.totalSlots}
                </span>
              )}
              {model.minMs !== null && model.maxMs !== null && model.succeeded >= 2 && (
                <span>
                  {t('tcp.range', { min: model.minMs.toFixed(1), max: model.maxMs.toFixed(1) })}
                </span>
              )}
              {model.resolveMs !== null && <span>{t('tcp.dnsDuration', { ms: model.resolveMs.toFixed(1) })}</span>}
            </div>
          </div>

          <Badge variant="outline" className={cn('shrink-0 font-normal', badgeToneClasses[model.badgeTone])}>
            {model.badgeText}
          </Badge>
        </div>

        {/* Multi-round handshake latency ruler */}
        {model.slots.length > 0 && (
          <div className="space-y-2">
            <div
              className="space-y-1"
              role="group"
              aria-label={t('tcp.barsAria', { port: model.port, succeeded: model.succeeded })}
            >
              {model.slots.map((slot) => {
                const interactive = slot.sample !== null
                const selected = activeSeq === slot.sequence
                const dimmed = activeSeq !== null && !selected && interactive

                return (
                  <div
                    key={slot.sequence}
                    role={interactive ? 'button' : undefined}
                    tabIndex={interactive ? 0 : undefined}
                    aria-pressed={interactive ? pinnedSeq === slot.sequence : undefined}
                    onMouseEnter={() => {
                      if (interactive) setHoveredSeq(slot.sequence)
                    }}
                    onMouseLeave={() =>
                      setHoveredSeq((current) => (current === slot.sequence ? null : current))
                    }
                    onFocus={() => {
                      if (interactive) setHoveredSeq(slot.sequence)
                    }}
                    onBlur={() =>
                      setHoveredSeq((current) => (current === slot.sequence ? null : current))
                    }
                    onClick={() => {
                      if (interactive) {
                        setPinnedSeq((current) => (current === slot.sequence ? null : slot.sequence))
                      }
                    }}
                    onKeyDown={(event) => {
                      if (interactive && (event.key === 'Enter' || event.key === ' ')) {
                        event.preventDefault()
                        setPinnedSeq((current) => (current === slot.sequence ? null : slot.sequence))
                      }
                    }}
                    className={cn(
                      'flex items-center gap-3 rounded-lg px-2 py-1.5 text-xs transition-[background-color,opacity] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring motion-reduce:transition-none',
                      interactive && 'cursor-pointer',
                      selected ? 'bg-muted/60' : interactive && 'hover:bg-muted/35',
                      dimmed && 'opacity-45',
                    )}
                  >
                    {/* Round index and status dot */}
                    <div className="flex w-12 shrink-0 items-center gap-2 font-mono tabular-nums">
                      {slot.status === 'probing' ? (
                        <span className="relative flex size-2.5 shrink-0 items-center justify-center">
                          <span className="absolute inline-flex size-full rounded-full bg-brand/40 animate-ping motion-reduce:animate-none" />
                          <span className="relative size-1.5 rounded-full bg-brand" />
                        </span>
                      ) : (
                        <span
                          aria-hidden="true"
                          className={cn(
                            'size-2 shrink-0 rounded-full',
                            slot.status === 'ok'
                              ? 'bg-emerald-500'
                              : slot.status === 'refused'
                                ? 'bg-amber-500'
                                : slot.status === 'fail'
                                  ? 'bg-destructive'
                                  : 'bg-muted-foreground/25',
                          )}
                        />
                      )}
                      <span
                        className={cn(
                          slot.status === 'pending' || slot.status === 'waiting'
                            ? 'text-muted-foreground/70'
                            : 'text-foreground',
                        )}
                      >
                        #{slot.sequence}
                      </span>
                    </div>

                    {/* Aligned latency track */}
                    <div className="relative flex h-5 flex-1 items-center">
                      {slot.status !== 'probing' && slot.status !== 'waiting' && (
                        <span
                          aria-hidden="true"
                          className="pointer-events-none absolute inset-x-0 top-1/2 h-px -translate-y-1/2 bg-muted"
                        />
                      )}
                      {model.avgPercent !== null && (
                        <span
                          aria-hidden="true"
                          className="pointer-events-none absolute inset-y-0 border-l border-dashed border-emerald-600/45 transition-[left] duration-500 ease-out motion-reduce:transition-none dark:border-emerald-400/45"
                          style={{ left: `${model.avgPercent}%` }}
                        />
                      )}

                      {slot.status === 'ok' ? (
                        <div
                          className="relative h-2.5 rounded-full bg-emerald-500/80 transition-[width] duration-300 ease-out motion-reduce:transition-none dark:bg-emerald-500/75"
                          style={{ width: `${slot.widthPercent}%`, minWidth: '6px' }}
                        >
                          {selected && (
                            <span
                              aria-hidden="true"
                              className="absolute top-1/2 -right-1 size-2.5 -translate-y-1/2 rounded-full bg-emerald-500 ring-2 ring-background"
                            />
                          )}
                        </div>
                      ) : slot.status === 'refused' || slot.status === 'fail' ? (
                        <div className="flex w-full items-center gap-2">
                          <div
                            className={cn(
                              'h-2.5 shrink-0 rounded-full border transition-[width] duration-500 ease-out motion-reduce:transition-none',
                              slot.status === 'refused'
                                ? 'border-amber-500/45 bg-amber-500/20'
                                : 'border-destructive/45 bg-destructive/20',
                            )}
                            style={{
                              width: `${Math.min(slot.widthPercent, 72)}%`,
                              minWidth: '16px',
                              ...hatchStyle(
                                slot.status === 'refused'
                                  ? 'rgba(245, 158, 11, 0.36)'
                                  : 'color-mix(in oklab, var(--destructive) 32%, transparent)',
                              ),
                            }}
                          />
                          <span
                            className={cn(
                              'truncate text-[11px]',
                              slot.status === 'refused'
                                ? 'text-amber-700 dark:text-amber-400'
                                : 'text-destructive',
                            )}
                          >
                            {slot.status === 'refused' ? t('tcp.rstRefused') : slot.error ?? t('tcp.failed')}
                          </span>
                        </div>
                      ) : slot.status === 'probing' ? (
                        <div className="flex w-full items-center gap-2">
                          <div className="flex h-2 w-24 overflow-hidden rounded-full bg-brand/12">
                            <span className="h-full w-1/2 rounded-full bg-brand/60 animate-pulse motion-reduce:animate-none" />
                          </div>
                          <span className="text-[11px] text-brand">SYN → SYN-ACK…</span>
                        </div>
                      ) : slot.status === 'waiting' ? (
                        <span className="text-[11px] text-muted-foreground">{t('tcp.waitingNext')}</span>
                      ) : null}
                    </div>

                    {/* Right-hand latency readout */}
                    <div className="w-18 shrink-0 text-right font-mono tabular-nums">
                      {slot.status === 'ok' && slot.connectMs !== null ? (
                        <span className="text-foreground">{slot.connectMs.toFixed(1)} ms</span>
                      ) : slot.elapsedMs !== null ? (
                        <span className="text-muted-foreground">{slot.elapsedMs.toFixed(1)} ms</span>
                      ) : (
                        <span className="text-muted-foreground/60">—</span>
                      )}
                    </div>
                  </div>
                )
              })}

              {/* Scale ruler */}
              <div className="flex items-center gap-3 px-2 pt-1">
                <span className="w-12 shrink-0" />
                <div aria-hidden="true" className="relative h-3.5 flex-1">
                  {model.ticks.map((tick) => (
                    <span
                      key={tick.percent}
                      className={cn(
                        'absolute top-0 whitespace-nowrap font-mono text-[11px] leading-none tabular-nums text-muted-foreground/80',
                        tick.percent === 0
                          ? 'translate-x-0'
                          : tick.percent === 100
                            ? '-translate-x-full'
                            : '-translate-x-1/2',
                      )}
                      style={{ left: `${tick.percent}%` }}
                    >
                      {tick.label}
                    </span>
                  ))}
                </div>
                <span className="w-18 shrink-0" />
              </div>
            </div>

            {/* Fixed-height inspector row */}
            <div className="flex min-h-5 flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-border/60 pt-3 text-xs tabular-nums text-muted-foreground">
              {inspectedSlot ? (
                <>
                  <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span
                      aria-hidden="true"
                      className={cn(
                        'size-1.5 shrink-0 rounded-full',
                        inspectedSlot.status === 'ok'
                          ? 'bg-emerald-500'
                          : inspectedSlot.status === 'refused'
                            ? 'bg-amber-500'
                            : 'bg-destructive',
                      )}
                    />
                    <span className="font-mono text-foreground">{t('tcp.probeNumber', { seq: inspectedSlot.sequence })}</span>
                    <span>
                      {inspectedSlot.status === 'ok'
                        ? t('tcp.handshakeOk')
                        : inspectedSlot.error ?? t('tcp.connectFailed')}
                    </span>
                  </div>
                  <div className="flex shrink-0 items-center gap-2.5 font-mono">
                    {inspectedSlot.connectMs !== null ? (
                      <>
                        <span className="text-foreground">
                          {inspectedSlot.connectMs.toFixed(1)} ms
                        </span>
                        {model.avgMs !== null && Math.abs(inspectedSlot.connectMs - model.avgMs) >= 0.05 && (
                          <span className="font-sans">
                            {t('tcp.deltaVsAvg', { delta: `${inspectedSlot.connectMs > model.avgMs ? '+' : ''}${(inspectedSlot.connectMs - model.avgMs).toFixed(1)}` })}
                          </span>
                        )}
                      </>
                    ) : inspectedSlot.elapsedMs !== null ? (
                      <span>{t('tcp.elapsed', { ms: inspectedSlot.elapsedMs.toFixed(1) })}</span>
                    ) : null}
                  </div>
                </>
              ) : model.running ? (
                <span>
                  {t('tcp.runningProgress', { current: Math.min(model.attempted + 1, model.totalSlots), total: model.totalSlots })}
                </span>
              ) : (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]">
                  <span className="inline-flex items-center gap-1.5">
                    <span aria-hidden="true" className="size-1.5 rounded-full bg-emerald-500" />
                    {t('tcp.legendOpen')}
                  </span>
                  {hasRefused && (
                    <span className="inline-flex items-center gap-1.5">
                      <span aria-hidden="true" className="size-1.5 rounded-full bg-amber-500" />
                      {t('tcp.legendRefused')}
                    </span>
                  )}
                  {hasFail && (
                    <span className="inline-flex items-center gap-1.5">
                      <span aria-hidden="true" className="size-1.5 rounded-full bg-destructive" />
                      {t('tcp.legendFail')}
                    </span>
                  )}
                  {model.avgPercent !== null && (
                    <span className="inline-flex items-center gap-1.5">
                      <span
                        aria-hidden="true"
                        className="h-3 w-0 border-l border-dashed border-emerald-600/70 dark:border-emerald-400/70"
                      />
                      {t('tcp.legendAvg')}
                    </span>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {(model.fatalError || model.summaryNote) && (
          <p
            role="status"
            className={cn(
              'rounded-lg border px-3 py-2 text-xs leading-relaxed',
              model.badgeTone === 'fail'
                ? 'border-destructive/25 bg-destructive/5 text-destructive'
                : 'border-amber-500/25 bg-amber-500/5 text-amber-800 dark:text-amber-300',
            )}
          >
            {model.fatalError ?? model.summaryNote}
          </p>
        )}
      </div>

      {/* Probe details (collapsible fallback, bi-directionally linked with the ruler above) */}
      {snapshot.report.samples.length > 0 && (
        <details className="group text-xs">
          <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-muted-foreground transition-colors hover:text-foreground [&::-webkit-details-marker]:hidden">
            <ChevronRight className="size-3.5 transition-transform duration-150 group-open:rotate-90 motion-reduce:transition-none" />
            <span>{t('tcp.detailsSummary', { count: snapshot.report.samples.length })}</span>
          </summary>
          <div className="mt-3 overflow-x-auto">
            <table className="w-full whitespace-nowrap text-left text-xs tabular-nums">
              <thead className="text-muted-foreground">
                <tr>
                  {[
                    t('tcp.columns.attempt'),
                    t('tcp.columns.result'),
                    t('tcp.columns.connect'),
                    t('tcp.columns.total'),
                  ].map((label) => (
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
                      <td className="max-w-64 whitespace-normal px-3 py-2.5">
                        {sample.error ?? t('view.samplesTable.connected')}
                      </td>
                      <td className="px-3 py-2.5 font-mono">
                        {sample.connectMs === null ? '—' : `${sample.connectMs.toFixed(1)} ms`}
                      </td>
                      <td className="px-3 py-2.5 font-mono">{sample.elapsedMs.toFixed(1)} ms</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  )
}
