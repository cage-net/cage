import { useState, type CSSProperties } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'
import { i18n } from '@/lib/i18n'
import { IP } from '@/components/common/IP'
import { TweenedNumber } from '@/components/common/TweenedNumber'
import { Badge } from '@/components/ui/badge'
import type { PathMtuProbe, PathMtuReport } from '@/lib/network-diagnostics'
import { computeRulerModel, type RulerTone } from '@/lib/path-mtu-visual'
import { cn } from '@/lib/utils'

function formatProbeOutcome(probe: PathMtuProbe): string {
  switch (probe.outcome) {
    case 'succeeded':
      return i18n.t('diagnostics:pathMtu.probeOutcome.succeeded')
    case 'packetTooBig':
      return probe.reportedMtu !== null
        ? i18n.t('diagnostics:pathMtu.probeOutcome.packetTooBigAdvised', { mtu: probe.reportedMtu })
        : i18n.t('diagnostics:pathMtu.probeOutcome.packetTooBig')
    case 'localTooBig':
      return i18n.t('diagnostics:pathMtu.probeOutcome.localTooBig')
    case 'timeout':
      return probe.attempts > 1
        ? i18n.t('diagnostics:pathMtu.probeOutcome.timeoutRetries', { count: probe.attempts })
        : i18n.t('diagnostics:pathMtu.probeOutcome.timeout')
    case 'deadline':
      return i18n.t('diagnostics:pathMtu.probeOutcome.timeout')
    case 'icmpReply':
      return probe.error ?? i18n.t('diagnostics:pathMtu.probeOutcome.unexpectedReply')
  }
}

function edgeAlignClass(percent: number): string {
  if (percent <= 6) return 'translate-x-0 text-left'
  if (percent >= 94) return '-translate-x-full text-right'
  return '-translate-x-1/2 text-center'
}

const hatchStyle = (color: string): CSSProperties => ({
  backgroundImage: `repeating-linear-gradient(-45deg, transparent 0 4px, ${color} 4px 7px)`,
})

const markerColors: Record<RulerTone, { dot: string; ring: string }> = {
  pass: { dot: 'bg-emerald-500', ring: 'ring-emerald-500/35' },
  limit: { dot: 'bg-amber-500', ring: 'ring-amber-500/35' },
  fail: { dot: 'bg-destructive', ring: 'ring-destructive/35' },
}

const segmentColors = {
  ip: 'bg-foreground/30',
  icmp: 'bg-brand/75',
  payload: 'bg-emerald-500/85',
  headroom: 'bg-muted-foreground/20',
} as const

export function PathMtuDiagnosticResult({ report, running }: { report: PathMtuReport; running: boolean }) {
  const { t } = useTranslation('diagnostics')
  const formatInteger = (value: number) => `${Math.round(value)}`
  const [hoveredSeq, setHoveredSeq] = useState<number | null>(null)
  const [pinnedSeq, setPinnedSeq] = useState<number | null>(null)

  const model = computeRulerModel(report, running)
  const activeSeq = hoveredSeq ?? pinnedSeq
  const inspectedProbe = activeSeq !== null
    ? report.probes.find((probe) => probe.sequence === activeSeq) ?? null
    : null

  const badgeText = running
    ? t('pathMtu.probingBadge')
    : report.limit
      ? t(`pathMtu.limits.${report.limit}`)
      : report.outcome
        ? t(`pathMtu.outcomes.${report.outcome}`)
        : null

  const badgeTone = running
    ? 'border-brand/35 bg-brand/10 text-brand'
    : report.limit === 'reachedMax'
      ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
      : report.limit === 'routerTooBig' || report.limit === 'localInterface'
        ? 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400'
        : report.limit === 'blackhole' || (report.outcome !== null && report.outcome !== 'found')
          ? 'border-destructive/35 bg-destructive/10 text-destructive'
          : 'border-border bg-muted/50 text-muted-foreground'

  const warningNote =
    report.limit === 'blackhole'
      ? t('pathMtu.notes.blackhole')
      : report.outcome && report.outcome !== 'found' && report.outcome !== 'executionFailed'
        ? t(`pathMtu.notes.${report.outcome}`)
        : null

  const rejectedWidth = Math.max(0, 100 - model.rejectedStartPercent)
  const showCalibratedCut =
    !running &&
    model.confirmedMtu !== null &&
    model.confirmedMtu < report.maxMtu &&
    model.passPercent > 0 &&
    model.passPercent < 100

  const hasRejected = model.markers.some((m) => m.tone !== 'pass')

  return (
    <div className="space-y-4">
      <div className="space-y-5 rounded-xl border border-border p-5">
        {/* Primary result */}
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 space-y-1.5">
            <div className="flex items-baseline gap-2">
              {model.confirmedMtu !== null ? (
                <>
                  <span className="text-3xl font-semibold tabular-nums tracking-tight text-foreground">
                    <TweenedNumber
                      initialValue={report.maxMtu}
                      value={model.confirmedMtu}
                      format={formatInteger}
                    />
                  </span>
                  <span className="text-sm text-muted-foreground">{t('pathMtu.bytesUnit')}</span>
                </>
              ) : running && model.cursorMtu !== null ? (
                <>
                  <span className="text-3xl font-semibold tabular-nums tracking-tight text-muted-foreground">
                    <TweenedNumber
                      initialValue={report.maxMtu}
                      value={model.cursorMtu}
                      format={formatInteger}
                    />
                  </span>
                  <span className="text-sm text-muted-foreground">{t('pathMtu.bytesUnit')}</span>
                </>
              ) : (
                <span className="text-2xl font-medium text-muted-foreground">{t('pathMtu.notDetermined')}</span>
              )}
            </div>
            {(model.suggestedMss !== null || report.limitingRouter) && (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs tabular-nums text-muted-foreground">
                {model.suggestedMss !== null && <span>TCP MSS {model.suggestedMss} B</span>}
                {report.limitingRouter && (
                  <span className="inline-flex items-center gap-1">
                    <span>{t('pathMtu.advisingRouter')}</span>
                    <IP value={report.limitingRouter} className="font-mono text-foreground/80" />
                  </span>
                )}
              </div>
            )}
          </div>

          {badgeText && (
            <Badge variant="outline" className={cn('shrink-0 font-normal', badgeTone)}>
              {badgeText}
            </Badge>
          )}
        </div>

        {/* Convergence ruler */}
        <div className="space-y-2">
          <div
            className="relative pt-5 pb-5"
            role="img"
            aria-label={
              model.confirmedMtu !== null
                ? t('pathMtu.rulerAriaConfirmed', { mtu: model.confirmedMtu, min: report.minMtu, max: report.maxMtu })
                : t('pathMtu.rulerAriaProbing', { min: report.minMtu, max: report.maxMtu })
            }
          >
            {/* Dynamic cursor readout while probing */}
            {running && model.cursorPercent !== null && model.cursorMtu !== null && (
              <div
                className={cn(
                  'pointer-events-none absolute top-0 whitespace-nowrap transition-[left] duration-300 ease-out motion-reduce:transition-none',
                  edgeAlignClass(model.cursorPercent),
                )}
                style={{ left: `${model.cursorPercent}%` }}
              >
                <span className="font-mono text-[11px] font-medium tabular-nums text-brand">
                  {model.cursorMtu} B
                </span>
              </div>
            )}

            {/* Main track */}
            <div className="relative h-2.5 w-full overflow-hidden rounded-full bg-muted">
              <div
                className="absolute inset-y-0 left-0 bg-emerald-500/80 transition-[width] duration-500 ease-out motion-reduce:transition-none dark:bg-emerald-500/75"
                style={{ width: `${model.passPercent}%` }}
              />
              {rejectedWidth > 0 && (
                <div
                  className={cn(
                    'absolute inset-y-0 transition-[left,width] duration-500 ease-out motion-reduce:transition-none',
                    model.rejectedTone === 'fail' ? 'bg-destructive/20' : 'bg-amber-500/20',
                  )}
                  style={{
                    left: `${model.rejectedStartPercent}%`,
                    width: `${rejectedWidth}%`,
                    ...hatchStyle(
                      model.rejectedTone === 'fail'
                        ? 'color-mix(in oklab, var(--destructive) 32%, transparent)'
                        : 'rgba(245, 158, 11, 0.34)',
                    ),
                  }}
                />
              )}
            </div>

            {/* Convergence boundary marker */}
            {showCalibratedCut && (
              <div
                aria-hidden="true"
                className="pointer-events-none absolute top-[17px] h-4 w-0.5 -translate-x-1/2 rounded-full bg-emerald-600 transition-[left] duration-500 ease-out motion-reduce:transition-none dark:bg-emerald-400"
                style={{ left: `${model.passPercent}%` }}
              />
            )}

            {/* Active probe cursor */}
            {running && model.cursorPercent !== null && (
              <div
                aria-hidden="true"
                className="pointer-events-none absolute top-[25px] z-30 flex -translate-x-1/2 -translate-y-1/2 items-center justify-center transition-[left] duration-300 ease-out motion-reduce:transition-none"
                style={{ left: `${model.cursorPercent}%` }}
              >
                <span className="relative flex size-4 items-center justify-center">
                  <span className="absolute inline-flex size-full rounded-full bg-brand/35 animate-ping motion-reduce:animate-none" />
                  <span className="relative size-2 rounded-full bg-brand ring-2 ring-background" />
                </span>
              </div>
            )}

            {/* Per-step probe markers */}
            {model.markers.map(({ probe, percent, tone }) => {
              const selected = activeSeq === probe.sequence
              const isConverged = !running && model.confirmedMtu === probe.mtu && tone === 'pass'
              const dense = model.markers.length > 5
              const colors = markerColors[tone]
              const clampedLeft = `clamp(5px, ${percent}%, calc(100% - 5px))`
              return (
                <button
                  key={probe.sequence}
                  type="button"
                  aria-label={t('pathMtu.markerAria', { seq: probe.sequence, mtu: probe.mtu, outcome: formatProbeOutcome(probe) })}
                  aria-pressed={pinnedSeq === probe.sequence}
                  onMouseEnter={() => setHoveredSeq(probe.sequence)}
                  onMouseLeave={() => setHoveredSeq((current) => (current === probe.sequence ? null : current))}
                  onFocus={() => setHoveredSeq(probe.sequence)}
                  onBlur={() => setHoveredSeq((current) => (current === probe.sequence ? null : current))}
                  onClick={() => setPinnedSeq((current) => (current === probe.sequence ? null : probe.sequence))}
                  className={cn(
                    'absolute top-[25px] flex size-5 -translate-x-1/2 -translate-y-1/2 cursor-pointer items-center justify-center rounded-full focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring',
                    selected ? 'z-25' : isConverged ? 'z-15' : 'z-10',
                  )}
                  style={{ left: clampedLeft }}
                >
                  <span
                    className={cn(
                      'rounded-full ring-background transition-transform duration-150 motion-reduce:transition-none',
                      dense && !isConverged && !selected ? 'size-2 ring-[1.5px]' : 'size-2.5 ring-2',
                      colors.dot,
                      selected && cn('scale-125 ring-4', colors.ring),
                    )}
                  />
                </button>
              )
            })}

            {/* Clean numeric ticks */}
            <div aria-hidden="true" className="pointer-events-none absolute inset-x-0 bottom-0 h-4">
              {model.ticks.map((tick) => (
                <span
                  key={tick.mtu}
                  className={cn(
                    'absolute top-0 whitespace-nowrap font-mono text-[11px] leading-none tabular-nums',
                    edgeAlignClass(tick.percent),
                    tick.emphasized ? 'font-medium text-foreground' : 'text-muted-foreground/80',
                  )}
                  style={{ left: `${tick.percent}%` }}
                >
                  {tick.mtu}
                </span>
              ))}
            </div>
          </div>

          {/* Fixed-height status row: shows step details inline on marker hover, or a compact legend when idle */}
          <div className="flex min-h-5 flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs tabular-nums text-muted-foreground">
            {inspectedProbe ? (
              <>
                <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                  <span
                    aria-hidden="true"
                    className={cn(
                      'size-1.5 shrink-0 rounded-full',
                      markerColors[model.markers.find((m) => m.probe.sequence === inspectedProbe.sequence)?.tone ?? 'pass'].dot,
                    )}
                  />
                  <span className="font-mono text-foreground">{inspectedProbe.mtu} B</span>
                  <span>{formatProbeOutcome(inspectedProbe)}</span>
                </div>
                <div className="flex shrink-0 items-center gap-2.5">
                  {inspectedProbe.address ? (
                    <IP value={inspectedProbe.address} className="font-mono" />
                  ) : inspectedProbe.outcome === 'localTooBig' ? (
                    <span>{t('pathMtu.localInterface')}</span>
                  ) : null}
                  <span>{inspectedProbe.rttMs === null ? '—' : `${inspectedProbe.rttMs.toFixed(1)} ms`}</span>
                </div>
              </>
            ) : running && model.cursorMtu !== null ? (
              <>
                <span>{t('pathMtu.probingSize', { mtu: model.cursorMtu })}</span>
                {model.confirmedMtu !== null && model.rejectedFrom !== null && (
                  <span className="font-mono">{model.confirmedMtu}–{model.rejectedFrom - 1} B</span>
                )}
              </>
            ) : (
              <div className="flex items-center gap-4 text-[11px]">
                <span className="inline-flex items-center gap-1.5">
                  <span aria-hidden="true" className="size-1.5 rounded-full bg-emerald-500" />
                  {t('pathMtu.legendPass')}
                </span>
                {hasRejected && (
                  <span className="inline-flex items-center gap-1.5">
                    <span
                      aria-hidden="true"
                      className={cn('size-1.5 rounded-full', model.rejectedTone === 'fail' ? 'bg-destructive' : 'bg-amber-500')}
                    />
                    {model.rejectedTone === 'fail' ? t('pathMtu.legendTimeout') : t('pathMtu.legendTooBig')}
                  </span>
                )}
              </div>
            )}
          </div>
        </div>

        {/* Per-packet byte breakdown bar */}
        {model.segments.length > 0 && (
          <div className="space-y-2 border-t border-border/60 pt-4">
            <div className="flex h-1.5 w-full gap-0.5 overflow-hidden rounded-full bg-muted/60">
              {model.segments.map((segment) => (
                <div
                  key={segment.key}
                  title={`${segment.label} ${segment.bytes} B`}
                  className={cn(
                    'h-full transition-[width] duration-500 ease-out motion-reduce:transition-none first:rounded-l-full last:rounded-r-full',
                    segmentColors[segment.key],
                  )}
                  style={{
                    width: `${segment.percent}%`,
                    minWidth: segment.key === 'ip' || segment.key === 'icmp' ? '6px' : undefined,
                    ...(segment.key === 'headroom'
                      ? hatchStyle('color-mix(in oklab, var(--muted-foreground) 32%, transparent)')
                      : undefined),
                  }}
                />
              ))}
            </div>
            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs tabular-nums text-muted-foreground">
              {model.segments.map((segment) => (
                <span key={segment.key} className="inline-flex items-center gap-1.5">
                  <span aria-hidden="true" className={cn('size-1.5 rounded-xs', segmentColors[segment.key])} />
                  <span>{segment.label}</span>
                  <span className="font-mono text-foreground/85">{segment.bytes} B</span>
                </span>
              ))}
            </div>
          </div>
        )}

        {warningNote && (
          <p
            role="status"
            className="rounded-lg border border-destructive/25 bg-destructive/5 px-3 py-2 text-xs leading-relaxed text-destructive"
          >
            {warningNote}
          </p>
        )}
      </div>

      {/* Probe details (collapsible fallback; hover links with the ruler above) */}
      {report.probes.length > 0 && (
        <details className="group text-xs">
          <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-muted-foreground transition-colors hover:text-foreground [&::-webkit-details-marker]:hidden">
            <ChevronRight className="size-3.5 transition-transform duration-150 group-open:rotate-90 motion-reduce:transition-none" />
            <span>{t('pathMtu.detailsSummary', { count: report.probes.length })}</span>
          </summary>
          <div className="mt-3 overflow-x-auto">
            <table className="w-full whitespace-nowrap text-left text-xs tabular-nums">
              <thead className="text-muted-foreground">
                <tr>
                  {[
                    t('pathMtu.columns.step'),
                    t('pathMtu.columns.ipSize'),
                    t('pathMtu.columns.icmpPayload'),
                    t('pathMtu.columns.result'),
                    t('pathMtu.columns.responder'),
                    t('pathMtu.columns.rtt'),
                  ].map((label) => (
                    <th key={label} className="px-3 py-2 font-normal">{label}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {report.probes.map((probe) => {
                  const highlighted = activeSeq === probe.sequence
                  return (
                    <tr
                      key={probe.sequence}
                      onMouseEnter={() => setHoveredSeq(probe.sequence)}
                      onMouseLeave={() => setHoveredSeq((current) => (current === probe.sequence ? null : current))}
                      onClick={() => setPinnedSeq((current) => (current === probe.sequence ? null : probe.sequence))}
                      className={cn(
                        'cursor-pointer border-t border-border transition-colors',
                        highlighted ? 'bg-muted/60' : 'hover:bg-muted/30',
                      )}
                    >
                      <td className="px-3 py-2.5">{probe.sequence}</td>
                      <td className="px-3 py-2.5 font-mono">{probe.mtu} B</td>
                      <td className="px-3 py-2.5 font-mono">{probe.payloadBytes} B</td>
                      <td className="max-w-72 whitespace-normal px-3 py-2.5">{formatProbeOutcome(probe)}</td>
                      <td className="px-3 py-2.5 font-mono">
                        {probe.address
                          ? <IP value={probe.address} className="break-all font-mono" />
                          : probe.outcome === 'localTooBig'
                            ? <span className="font-sans text-muted-foreground">{t('pathMtu.localInterface')}</span>
                            : '—'}
                      </td>
                      <td className="px-3 py-2.5">{probe.rttMs === null ? '—' : `${probe.rttMs.toFixed(1)} ms`}</td>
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
