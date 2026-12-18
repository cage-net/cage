import { useMemo } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronRight } from 'lucide-react'
import { IP } from '@/components/common/IP'
import { IpAttribution } from '@/components/common/IpAttribution'
import { Badge } from '@/components/ui/badge'
import type { DiagnosticHop } from '@/lib/network-diagnostics'
import { formatMsCompact } from '@/lib/ping-visual'
import type { TracerouteMapModel } from '@/lib/traceroute-map'
import { computeTracerouteVisual } from '@/lib/traceroute-visual'
import { cn } from '@/lib/utils'

const ms = (value: number | null) => (value === null ? '—' : `${value.toFixed(1)} ms`)

const outcomeMeta = {
  reached: { key: 'traceroute.outcomes.reached', tone: 'ok' },
  notReached: { key: 'traceroute.outcomes.notReached', tone: 'warn' },
  deadline: { key: 'traceroute.outcomes.deadline', tone: 'warn' },
  executionFailed: { key: 'traceroute.outcomes.executionFailed', tone: 'fail' },
  unreachable: { key: 'traceroute.outcomes.unreachable', tone: 'fail' },
  networkError: { key: 'traceroute.outcomes.networkError', tone: 'fail' },
  parameterProblem: { key: 'traceroute.outcomes.parameterProblem', tone: 'fail' },
  packetTooBig: { key: 'traceroute.outcomes.packetTooBig', tone: 'warn' },
} as const

const badgeToneClasses = {
  running: 'border-brand/35 bg-brand/10 text-brand',
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
  warn: 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400',
  fail: 'border-destructive/35 bg-destructive/10 text-destructive',
  neutral: 'border-border bg-muted/50 text-muted-foreground',
} as const

function formatHopRtt(minRtt: number | null, maxRtt: number | null, upperBound: boolean): string {
  if (minRtt === null || maxRtt === null) return '—'
  const prefix = upperBound ? '< ' : ''
  if (Math.abs(maxRtt - minRtt) < 0.25) return `${prefix}${minRtt.toFixed(1)} ms`
  return `${prefix}${minRtt.toFixed(1)}–${maxRtt.toFixed(1)} ms`
}

interface TracerouteHopListProps {
  hops: DiagnosticHop[]
  traceOutcome?: string | null
  running: boolean
  traceMap: TracerouteMapModel
  selectedCountry: string | null
  selectedTtl: number | null
  hoveredTtl: number | null
  activeCountry: string | null
  onHoverTtl: (ttl: number | null) => void
  onSelectHop: (ttl: number, hopRegions: string[]) => void
}

export function TracerouteHopList({
  hops,
  traceOutcome,
  running,
  traceMap,
  selectedCountry,
  selectedTtl,
  hoveredTtl,
  activeCountry,
  onHoverTtl,
  onSelectHop,
}: TracerouteHopListProps) {
  const { t } = useTranslation('diagnostics')
  const model = useMemo(() => computeTracerouteVisual(hops, running), [hops, running])

  const entry = traceOutcome && traceOutcome in outcomeMeta
    ? outcomeMeta[traceOutcome as keyof typeof outcomeMeta]
    : null
  const outcome = running
    ? { text: t('traceroute.outcomes.running'), tone: 'running' as const }
    : entry
      ? { text: t(entry.key), tone: entry.tone }
      : null

  return (
    <div className="space-y-3">
      {/* Per-hop latency profile card */}
      {model.rows.length > 0 && (
        <div className="@container overflow-hidden rounded-xl border border-border">
          {/* Top summary strip */}
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-border bg-muted/25 px-4 py-2.5 text-xs">
            <div className="flex flex-wrap items-center gap-x-3.5 gap-y-1 tabular-nums text-muted-foreground">
              <span className="font-medium text-foreground">{t('traceroute.profileTitle')}</span>
              <span>{t('traceroute.hopCount', { count: model.hopCount })}</span>
              {model.finalRttMs !== null && (
                <span>
                  {t('traceroute.finalRtt')} <span className="font-mono text-foreground">{model.finalRttMs.toFixed(1)} ms</span>
                </span>
              )}
              {model.biggestJump && (
                <span className="text-amber-700 dark:text-amber-400">
                  {t('traceroute.biggestJump', { ttl: model.biggestJump.ttl, delta: model.biggestJump.deltaMs.toFixed(1) })}
                </span>
              )}
              {model.ecmpHops > 0 && <span>{t('traceroute.ecmpHops', { count: model.ecmpHops })}</span>}
            </div>
            <div className="flex items-center gap-2.5">
              <span className="hidden font-mono text-[11px] tabular-nums text-muted-foreground sm:inline">
                {t('traceroute.scale', { max: formatMsCompact(model.axisMaxMs) })}
              </span>
              {outcome && (
                <Badge
                  variant="outline"
                  className={cn('shrink-0 font-normal', badgeToneClasses[outcome.tone])}
                >
                  {outcome.text}
                </Badge>
              )}
            </div>
          </div>

          {/* Aggregated per-hop list */}
          <div className="divide-y divide-border/70">
            {model.rows.map((row) => {
              const hopRegions = traceMap.hopRegions.get(row.ttl) ?? []
              const rowSelected =
                selectedTtl === row.ttl ||
                (selectedCountry !== null && hopRegions.includes(selectedCountry))
              const rowHighlighted =
                rowSelected ||
                hoveredTtl === row.ttl ||
                (activeCountry !== null && hopRegions.includes(activeCountry))
              const clickable = hopRegions.length > 0

              return (
                <div
                  key={row.ttl}
                  onMouseEnter={() => {
                    if (clickable) onHoverTtl(row.ttl)
                  }}
                  onMouseLeave={() => {
                    if (hoveredTtl === row.ttl) onHoverTtl(null)
                  }}
                  onClick={() => {
                    if (!clickable || window.getSelection()?.toString()) return
                    onSelectHop(row.ttl, hopRegions)
                  }}
                  className={cn(
                    'grid grid-cols-[2.25rem_minmax(0,1fr)_auto] items-center gap-x-3 gap-y-1.5 px-4 py-2.5 text-xs transition-colors @lg:grid-cols-[2.25rem_minmax(10.5rem,1.35fr)_minmax(7rem,0.9fr)_auto]',
                    clickable && 'cursor-pointer',
                    rowSelected
                      ? 'bg-muted/70'
                      : rowHighlighted
                        ? 'bg-muted/45'
                        : clickable
                          ? 'hover:bg-muted/30'
                          : '',
                  )}
                >
                  {/* Hop number badge */}
                  <div className="flex items-center justify-center">
                    <span
                      className={cn(
                        'inline-flex size-6 items-center justify-center rounded-full font-mono text-[11px] tabular-nums',
                        row.reached
                          ? 'bg-brand text-brand-foreground font-medium'
                          : row.allTimeout
                            ? 'bg-muted/70 text-muted-foreground/70'
                            : row.isJump
                              ? 'bg-amber-500/15 text-amber-700 font-medium dark:text-amber-300'
                              : 'bg-muted text-foreground/85',
                      )}
                    >
                      {row.ttl}
                    </span>
                  </div>

                  {/* Deduplicated node IPs and geolocation */}
                  <div className="min-w-0 space-y-1">
                    {row.allTimeout ? (
                      <div className="flex items-center gap-2 whitespace-nowrap text-muted-foreground/75">
                        <span className="font-mono">* * *</span>
                        <span>{t('traceroute.noResponse')}</span>
                      </div>
                    ) : (
                      row.endpoints.map((ep) => (
                        <div key={ep.ip} className="min-w-0">
                          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                            <IP
                              value={ep.ip}
                              className={cn(
                                'font-mono font-medium text-foreground',
                                ep.ip.includes(':') ? 'break-all' : 'whitespace-nowrap',
                              )}
                            />
                            {row.reached && (
                              <span className="shrink-0 rounded bg-brand/15 px-1.5 py-0.25 text-[10px] font-medium text-brand">
                                {t('traceroute.targetBadge')}
                              </span>
                            )}
                            {row.isEcmp && (
                              <span className="shrink-0 rounded bg-muted px-1 py-0.25 text-[10px] text-muted-foreground">
                                ×{ep.count}
                              </span>
                            )}
                            {ep.notes.map((note) => (
                              <span key={note} className="text-[11px] text-amber-700 dark:text-amber-400">
                                {note}
                              </span>
                            ))}
                          </div>
                          <IpAttribution ip={ep.ip} />
                        </div>
                      ))
                    )}
                  </div>

                  {/* Latency profile bar + 3 probe dots */}
                  <div className="col-span-2 col-start-2 flex flex-col gap-1 @lg:col-span-1 @lg:col-start-3">
                    <div className="relative h-2 w-full overflow-hidden rounded-full bg-muted/70">
                      {row.avgPercent !== null && (
                        <>
                          <div
                            className={cn(
                              'absolute inset-y-0 left-0 rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none',
                              row.reached
                                ? 'bg-brand/80'
                                : row.isJump
                                  ? 'bg-amber-500/80 dark:bg-amber-400/80'
                                  : 'bg-emerald-500/75',
                            )}
                            style={{ width: `${Math.max(2, row.avgPercent)}%` }}
                          />
                          {row.barEndPercent - row.barStartPercent > 2 && (
                            <div
                              aria-hidden="true"
                              className="absolute inset-y-0 bg-foreground/25"
                              style={{
                                left: `${row.barStartPercent}%`,
                                width: `${row.barEndPercent - row.barStartPercent}%`,
                              }}
                            />
                          )}
                        </>
                      )}
                    </div>
                    <div className="flex items-center justify-between gap-2 text-[10px] tabular-nums text-muted-foreground">
                      <span className="inline-flex items-center gap-1" title={t('traceroute.probeDotsTitle')}>
                        {row.probes.map((dot) => (
                          <span
                            key={dot.index}
                            title={
                              dot.state === 'ok'
                                ? t('traceroute.probeDotOk', { index: dot.index + 1, ip: dot.ip, rtt: ms(dot.rttMs) })
                                : dot.state === 'timeout'
                                  ? t('traceroute.probeDotTimeout', { index: dot.index + 1 })
                                  : t('traceroute.probeDotWaiting', { index: dot.index + 1 })
                            }
                            className={cn(
                              'size-1.5 rounded-full',
                              dot.state === 'ok'
                                ? row.reached
                                  ? 'bg-brand'
                                  : 'bg-emerald-500'
                                : dot.state === 'waiting'
                                  ? 'bg-brand/40 animate-pulse motion-reduce:animate-none'
                                  : 'bg-muted-foreground/30',
                            )}
                          />
                        ))}
                      </span>
                      {row.deltaMs !== null && row.deltaMs >= 15 && (
                        <span
                          className={cn(
                            'font-mono',
                            row.isJump
                              ? 'font-medium text-amber-700 dark:text-amber-400'
                              : 'text-muted-foreground',
                          )}
                        >
                          +{row.deltaMs.toFixed(0)} ms
                        </span>
                      )}
                    </div>
                  </div>

                  {/* Right-hand RTT range */}
                  <div className="col-start-3 row-start-1 whitespace-nowrap text-right font-mono tabular-nums @lg:col-start-4">
                    <div className={row.allTimeout ? 'text-muted-foreground/60' : 'text-foreground'}>
                      {formatHopRtt(row.minRtt, row.maxRtt, row.upperBound)}
                    </div>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}

      {/* Raw 3-probe details (collapsible fallback) */}
      {hops.length > 0 && (
        <details className="group text-xs">
          <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-muted-foreground transition-colors hover:text-foreground [&::-webkit-details-marker]:hidden">
            <ChevronRight className="size-3.5 transition-transform duration-150 group-open:rotate-90 motion-reduce:transition-none" />
            <span>{t('traceroute.rawDetailsSummary', { count: hops.length })}</span>
          </summary>
          <div className="mt-3 overflow-x-auto">
            <table className="w-full whitespace-nowrap text-left text-xs tabular-nums">
              <thead className="text-muted-foreground">
                <tr>
                  {[t('traceroute.columns.hop'), t('traceroute.columns.probe1'), t('traceroute.columns.probe2'), t('traceroute.columns.probe3')].map((label) => (
                    <th key={label} className="px-3 py-2 font-normal">
                      {label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {hops.map((hop) => (
                  <tr key={hop.ttl} className="border-t border-border">
                    <td className="px-3 py-2.5 font-mono">
                      {hop.ttl}
                      {hop.reached && <span className="ml-2 font-sans text-brand">{t('traceroute.targetBadge')}</span>}
                    </td>
                    {Array.from({ length: 3 }, (_, index) => {
                      const probe = hop.probes[index]
                      return (
                        <td key={index} className="px-3 py-2.5 align-top">
                          {probe?.ip ? (
                            <>
                              <IP value={probe.ip} className="font-mono" />
                              <div className="mt-0.5 text-muted-foreground">
                                {probe.upperBound ? '< ' : ''}
                                {ms(probe.rttMs)}
                                {probe.note && <span className="ml-2">{probe.note}</span>}
                              </div>
                            </>
                          ) : (
                            <span className="text-muted-foreground">
                              {probe?.note ?? (!probe ? (running ? t('traceroute.waitingProbe') : t('traceroute.unprobed')) : t('traceroute.noResponse'))}
                            </span>
                          )}
                        </td>
                      )
                    })}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </details>
      )}
    </div>
  )
}
