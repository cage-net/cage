import { useState, type CSSProperties } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'
import { formatNumber } from '@/lib/format'
import { TweenedNumber } from '@/components/common/TweenedNumber'
import { Badge } from '@/components/ui/badge'
import {
  computeHttpModel,
  formatBodySize,
  type HttpBadgeTone,
  type HttpPhaseKey,
} from '@/lib/http-visual'
import type { DiagnosticSnapshot } from '@/lib/network-diagnostics'
import { formatMsCompact } from '@/lib/ping-visual'
import { cn } from '@/lib/utils'

const badgeToneClasses: Record<HttpBadgeTone, string> = {
  running: 'border-brand/35 bg-brand/10 text-brand',
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
  info: 'border-brand/35 bg-brand/10 text-brand',
  warn: 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400',
  fail: 'border-destructive/35 bg-destructive/10 text-destructive',
  neutral: 'border-border bg-muted/50 text-muted-foreground',
}

const phaseColors: Record<HttpPhaseKey, { bar: string; dot: string }> = {
  dns: { bar: 'bg-chart-1', dot: 'bg-chart-1' },
  connect: { bar: 'bg-chart-2', dot: 'bg-chart-2' },
  tls: { bar: 'bg-chart-3', dot: 'bg-chart-3' },
  ttfb: { bar: 'bg-chart-4', dot: 'bg-chart-4' },
  body: { bar: 'bg-emerald-500/85', dot: 'bg-emerald-500' },
}

const hatchStyle = (color: string): CSSProperties => ({
  backgroundImage: `repeating-linear-gradient(-45deg, transparent 0 4px, ${color} 4px 7px)`,
})

const formatOneDecimal = (value: number) => value.toFixed(1)
const ms = (value: number | null) => (value === null ? '—' : `${value.toFixed(1)} ms`)

export function HttpDiagnosticResult({ snapshot }: { snapshot: DiagnosticSnapshot }) {
  const { t } = useTranslation('diagnostics')
  const [hoveredKey, setHoveredKey] = useState<HttpPhaseKey | null>(null)
  const [pinnedKey, setPinnedKey] = useState<HttpPhaseKey | null>(null)

  const model = computeHttpModel(snapshot)
  const activeKey = hoveredKey ?? pinnedKey
  const inspectedPhase = activeKey ? model.phases.find((phase) => phase.key === activeKey) ?? null : null
  const timedPhases = model.phases.filter(
    (phase) => (phase.status === 'done' || phase.status === 'failed') && phase.durationMs !== null,
  )

  return (
    <div className="space-y-4">
      <div className="space-y-5 rounded-xl border border-border p-5">
        {/* Primary verdict */}
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1.5">
            <div className="flex items-baseline gap-2">
              {model.totalMs !== null ? (
                <>
                  <span className="text-3xl font-semibold tabular-nums tracking-tight text-foreground">
                    <TweenedNumber
                      initialValue={0}
                      value={model.totalMs}
                      format={formatOneDecimal}
                    />
                  </span>
                  <span className="text-sm text-muted-foreground">ms</span>
                </>
              ) : (
                <span className="text-2xl font-medium text-muted-foreground">
                  {model.headlineFallback}
                </span>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1 text-xs tabular-nums text-muted-foreground">
              <span className="font-mono text-foreground/85">{model.method}</span>
              <span>{model.tlsLabel}</span>
              {model.responseHeadMs !== null && (
                <span>{t('http.headersSummary', { ms: model.responseHeadMs.toFixed(1) })}</span>
              )}
              {model.bodyBytes !== null && (
                <span>
                  {t('http.bodySummary', { size: formatBodySize(model.bodyBytes) })}
                  {model.bodyTruncated && t('http.truncatedShort')}
                </span>
              )}
              {model.bottleneck && (
                <span className="text-amber-700 dark:text-amber-400">
                  {t('http.bottleneck', { label: model.bottleneck.label, percent: model.bottleneck.sharePercent })}
                </span>
              )}
            </div>
          </div>

          <Badge variant="outline" className={cn('shrink-0 font-normal', badgeToneClasses[model.badgeTone])}>
            {model.badgeText}
          </Badge>
        </div>

        {/* Per-phase timing waterfall */}
        <div className="space-y-1.5" role="group" aria-label={t('http.waterfallAria', { total: ms(model.totalMs) })}>
          {model.phases.map((phase) => {
            const colors = phaseColors[phase.key]
            const interactive =
              model.sample !== null && (phase.status === 'done' || phase.status === 'failed')
            const selected = activeKey === phase.key
            const dimmed = activeKey !== null && !selected && interactive
            const showBar = interactive && phase.durationMs !== null

            return (
              <div
                key={phase.key}
                role={interactive ? 'button' : undefined}
                tabIndex={interactive ? 0 : undefined}
                aria-pressed={interactive ? pinnedKey === phase.key : undefined}
                onMouseEnter={() => {
                  if (interactive) setHoveredKey(phase.key)
                }}
                onMouseLeave={() =>
                  setHoveredKey((current) => (current === phase.key ? null : current))
                }
                onFocus={() => {
                  if (interactive) setHoveredKey(phase.key)
                }}
                onBlur={() =>
                  setHoveredKey((current) => (current === phase.key ? null : current))
                }
                onClick={() => {
                  if (interactive) setPinnedKey((current) => (current === phase.key ? null : phase.key))
                }}
                onKeyDown={(event) => {
                  if (interactive && (event.key === 'Enter' || event.key === ' ')) {
                    event.preventDefault()
                    setPinnedKey((current) => (current === phase.key ? null : phase.key))
                  }
                }}
                className={cn(
                  'flex items-center gap-3 rounded-lg px-2 py-1.5 text-xs transition-[background-color,opacity] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring motion-reduce:transition-none',
                  interactive && 'cursor-pointer',
                  selected ? 'bg-muted/60' : interactive && 'hover:bg-muted/35',
                  dimmed && 'opacity-45',
                )}
              >
                {/* Phase name */}
                <div className="flex w-24 shrink-0 items-center gap-2 sm:w-28">
                  {phase.status === 'active' ? (
                    <span className="relative flex size-2.5 shrink-0 items-center justify-center">
                      <span className="absolute inline-flex size-full rounded-full bg-brand/40 animate-ping motion-reduce:animate-none" />
                      <span className="relative size-1.5 rounded-full bg-brand" />
                    </span>
                  ) : (
                    <span
                      aria-hidden="true"
                      className={cn(
                        'size-2 shrink-0 rounded-full',
                        phase.status === 'done'
                          ? colors.dot
                          : phase.status === 'failed'
                            ? 'bg-destructive'
                            : 'bg-muted-foreground/30',
                      )}
                    />
                  )}
                  <span
                    className={cn(
                      'truncate',
                      phase.status === 'skipped' || phase.status === 'pending'
                        ? 'text-muted-foreground/70'
                        : 'font-medium text-foreground',
                    )}
                  >
                    {phase.label}
                  </span>
                </div>

                {/* Timeline track */}
                <div className="relative h-5 flex-1">
                  {/* 25% / 50% / 75% grid guide lines */}
                  <div aria-hidden="true" className="pointer-events-none absolute inset-0">
                    {[25, 50, 75].map((pct) => (
                      <span
                        key={pct}
                        className="absolute inset-y-0 border-l border-dashed border-border/50"
                        style={{ left: `${pct}%` }}
                      />
                    ))}
                    <span className="absolute inset-x-0 top-1/2 h-px -translate-y-1/2 bg-muted" />
                  </div>

                  {showBar ? (
                    phase.status === 'failed' ? (
                      <div
                        className="absolute top-1/2 h-2.5 -translate-y-1/2 rounded-full border border-destructive/45 bg-destructive/20 transition-[left,width] duration-300 ease-out motion-reduce:transition-none"
                        style={{
                          left: `${phase.startPercent}%`,
                          width: `${Math.max(phase.widthPercent, 2)}%`,
                          minWidth: '8px',
                          ...hatchStyle('color-mix(in oklab, var(--destructive) 34%, transparent)'),
                        }}
                      />
                    ) : (
                      <div
                        className={cn(
                          'absolute top-1/2 h-2.5 -translate-y-1/2 rounded-full transition-[left,width] duration-300 ease-out motion-reduce:transition-none',
                          colors.bar,
                        )}
                        style={{
                          left: `${phase.startPercent}%`,
                          width: `${phase.widthPercent}%`,
                          minWidth: phase.durationMs! > 0 ? '4px' : '2px',
                        }}
                      />
                    )
                  ) : phase.status === 'active' ? (
                    <div className="absolute inset-x-0 top-1/2 flex h-2.5 -translate-y-1/2 overflow-hidden rounded-full bg-brand/12">
                      <span className="h-full w-1/3 rounded-full bg-brand/60 animate-pulse motion-reduce:animate-none" />
                    </div>
                  ) : phase.status === 'done' && model.sample === null ? (
                    <div className={cn('absolute top-1/2 left-0 h-2 w-12 -translate-y-1/2 rounded-full opacity-75', colors.bar)} />
                  ) : null}
                </div>

                {/* Phase duration */}
                <div className="w-20 shrink-0 text-right font-mono tabular-nums">
                  {phase.status === 'active' ? (
                    <span className="font-sans text-brand">{t('http.phaseInProgress')}</span>
                  ) : phase.status === 'failed' ? (
                    <span className="text-destructive">
                      {phase.durationMs !== null ? `${phase.durationMs.toFixed(1)} ms` : t('http.phaseFailed')}
                    </span>
                  ) : phase.status === 'done' && phase.durationMs !== null ? (
                    <span className="text-foreground">{phase.durationMs.toFixed(1)} ms</span>
                  ) : (
                    <span className="text-muted-foreground/60">—</span>
                  )}
                </div>
              </div>
            )
          })}

          {/* Bottom time scale (aligned with the middle track) */}
          {model.sample !== null && model.totalMs !== null && (
            <div className="flex items-center gap-3 px-2 pt-1">
              <span className="w-24 shrink-0 sm:w-28" />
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
                    {tick.percent === 0 ? '0' : `${formatMsCompact(tick.ms)} ms`}
                  </span>
                ))}
              </div>
              <span className="w-20 shrink-0" />
            </div>
          )}
        </div>

        {/* Timing breakdown bar + fixed-height inspector row */}
        {model.sample !== null && timedPhases.length > 0 && (
          <div className="space-y-2 border-t border-border/60 pt-4">
            <div className="flex h-1.5 w-full gap-0.5 overflow-hidden rounded-full bg-muted/60">
              {timedPhases.map((phase) => {
                const selected = activeKey === phase.key
                const dimmed = activeKey !== null && !selected
                return (
                  <button
                    key={phase.key}
                    type="button"
                    aria-label={t('http.shareBarAria', { label: phase.label, ms: phase.durationMs?.toFixed(1) })}
                    onMouseEnter={() => setHoveredKey(phase.key)}
                    onMouseLeave={() =>
                      setHoveredKey((current) => (current === phase.key ? null : current))
                    }
                    onClick={() =>
                      setPinnedKey((current) => (current === phase.key ? null : phase.key))
                    }
                    className={cn(
                      'h-full cursor-pointer transition-[width,opacity] duration-500 ease-out first:rounded-l-full last:rounded-r-full focus-visible:outline-none motion-reduce:transition-none',
                      phase.status === 'failed' ? 'bg-destructive/80' : phaseColors[phase.key].bar,
                      dimmed && 'opacity-30',
                    )}
                    style={{
                      width: `${phase.sharePercent}%`,
                      minWidth: (phase.durationMs ?? 0) > 0 ? '4px' : undefined,
                    }}
                  />
                )
              })}
            </div>

            <div className="flex min-h-5 flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs tabular-nums text-muted-foreground">
              {inspectedPhase ? (
                <>
                  <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span
                      aria-hidden="true"
                      className={cn(
                        'size-1.5 shrink-0 rounded-full',
                        inspectedPhase.status === 'failed'
                          ? 'bg-destructive'
                          : phaseColors[inspectedPhase.key].dot,
                      )}
                    />
                    <span className="font-medium text-foreground">{inspectedPhase.label}</span>
                    {inspectedPhase.detail && <span>{inspectedPhase.detail}</span>}
                    {inspectedPhase.error && (
                      <span className="text-destructive">{inspectedPhase.error}</span>
                    )}
                  </div>
                  <div className="flex shrink-0 items-center gap-2.5 font-mono">
                    {inspectedPhase.durationMs !== null && (
                      <>
                        <span className="text-foreground">
                          {inspectedPhase.durationMs.toFixed(1)} ms
                        </span>
                        <span className="text-muted-foreground">
                          {inspectedPhase.startMs.toFixed(1)} →{' '}
                          {(inspectedPhase.startMs + inspectedPhase.durationMs).toFixed(1)} ms
                        </span>
                        <span>{Math.round(inspectedPhase.sharePercent)}%</span>
                      </>
                    )}
                  </div>
                </>
              ) : (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs">
                  {timedPhases.map((phase) => (
                    <span key={phase.key} className="inline-flex items-center gap-1.5">
                      <span
                        aria-hidden="true"
                        className={cn(
                          'size-1.5 rounded-xs',
                          phase.status === 'failed'
                            ? 'bg-destructive'
                            : phaseColors[phase.key].dot,
                        )}
                      />
                      <span>{phase.label}</span>
                      <span className="font-mono text-foreground/85">
                        {phase.durationMs?.toFixed(1)} ms
                      </span>
                    </span>
                  ))}
                </div>
              )}
            </div>
          </div>
        )}

        {model.errorMessage && (
          <p
            role="status"
            className="rounded-lg border border-destructive/25 bg-destructive/5 px-3 py-2 text-xs leading-relaxed text-destructive"
          >
            {model.errorMessage}
          </p>
        )}
      </div>

      {/* Raw probe details (collapsible fallback) */}
      {snapshot.report.samples.length > 0 && (
        <details className="group text-xs">
          <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-muted-foreground transition-colors hover:text-foreground [&::-webkit-details-marker]:hidden">
            <ChevronRight className="size-3.5 transition-transform duration-150 group-open:rotate-90 motion-reduce:transition-none" />
            <span>{t('http.rawDetails', { count: snapshot.report.samples.length })}</span>
          </summary>
          <div className="mt-3 overflow-x-auto">
            <table className="w-full whitespace-nowrap text-left text-xs tabular-nums">
              <thead className="text-muted-foreground">
                <tr>
                  {[
                    t('http.columns.attempt'),
                    t('http.columns.result'),
                    t('http.columns.connect'),
                    t('http.columns.tls'),
                    t('http.columns.headers'),
                    t('http.columns.body'),
                    t('http.columns.total'),
                  ].map((label) => (
                    <th key={label} className="px-3 py-2 font-normal">
                      {label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {snapshot.report.samples.map((sample) => (
                  <tr key={sample.sequence} className="border-t border-border">
                    <td className="px-3 py-2.5 font-mono">{sample.sequence}</td>
                    <td className="max-w-64 whitespace-normal px-3 py-2.5">
                      {sample.error ??
                        (sample.statusCode !== null ? `HTTP ${sample.statusCode}` : t('view.samplesTable.connected'))}
                    </td>
                    <td className="px-3 py-2.5 font-mono">{ms(sample.connectMs)}</td>
                    <td className="px-3 py-2.5 font-mono">
                      {ms(sample.tlsMs)}
                      {sample.tlsVersion && (
                        <span className="ml-2 font-sans text-muted-foreground">
                          {sample.tlsVersion}
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2.5 font-mono">{ms(sample.responseHeadMs)}</td>
                    <td className="px-3 py-2.5 font-mono">
                      {sample.statusCode === null
                        ? '—'
                        : `${formatNumber(sample.bodyBytes)} B${sample.bodyTruncated ? t('http.bodyIncomplete') : ''}`}
                    </td>
                    <td className="px-3 py-2.5 font-mono">{ms(sample.elapsedMs)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}

      <p className="text-xs leading-relaxed text-muted-foreground">
        {t('http.footnote')}
      </p>
    </div>
  )
}
