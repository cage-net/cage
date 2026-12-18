import { useState, type CSSProperties } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowRight, Check, ChevronRight } from 'lucide-react'
import { Copyable } from '@/components/common/Copyable'
import { TweenedNumber } from '@/components/common/TweenedNumber'
import { Badge } from '@/components/ui/badge'
import type { DiagnosticSnapshot } from '@/lib/network-diagnostics'
import {
  computeStunModel,
  type NatMatrixCell,
  type NatProbeTone,
  type SplitAddress,
  type StunBadgeTone,
  type TranslationRelation,
} from '@/lib/stun-visual'
import { cn } from '@/lib/utils'

const badgeToneClasses: Record<StunBadgeTone, string> = {
  running: 'border-brand/35 bg-brand/10 text-brand',
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
  info: 'border-brand/35 bg-brand/10 text-brand',
  warn: 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400',
  fail: 'border-destructive/35 bg-destructive/10 text-destructive',
  neutral: 'border-border bg-muted/50 text-muted-foreground',
}

const matrixActiveClasses: Record<NatMatrixCell['tone'], string> = {
  ok: 'border-emerald-500/50 bg-emerald-500/12 text-emerald-700 ring-1 ring-emerald-500/30 dark:text-emerald-300',
  info: 'border-brand/50 bg-brand/12 text-brand ring-1 ring-brand/30',
  warn: 'border-amber-500/50 bg-amber-500/12 text-amber-700 ring-1 ring-amber-500/30 dark:text-amber-300',
  fail: 'border-destructive/50 bg-destructive/12 text-destructive ring-1 ring-destructive/30',
}

const probeDotClasses: Record<NatProbeTone, string> = {
  ok: 'bg-emerald-500',
  blocked: 'bg-amber-500',
  warn: 'bg-amber-500',
  fail: 'bg-destructive',
}

const probeLabelClasses: Record<NatProbeTone, string> = {
  ok: 'text-emerald-700 dark:text-emerald-400',
  blocked: 'text-amber-700 dark:text-amber-400',
  warn: 'text-amber-700 dark:text-amber-400',
  fail: 'text-destructive',
}

const hatchStyle = (color: string): CSSProperties => ({
  backgroundImage: `repeating-linear-gradient(-45deg, transparent 0 4px, ${color} 4px 7px)`,
})

const formatOneDecimal = (value: number) => value.toFixed(1)

function AddressEndpoint({
  label,
  addr,
  portHighlight,
}: {
  label: string
  addr: SplitAddress | null
  portHighlight?: 'same' | 'changed' | 'none'
}) {
  const isIpv6 = addr ? addr.host.includes(':') : false
  return (
    <div className="min-w-0 space-y-1">
      <div className="text-[11px] text-muted-foreground">{label}</div>
      {addr ? (
        <div className="flex flex-wrap items-center gap-1 font-mono text-xs tabular-nums">
          <Copyable value={addr.raw} className="inline-flex min-w-0 flex-wrap items-center gap-0.5 font-medium text-foreground">
            <span className={isIpv6 ? 'break-all' : 'whitespace-nowrap'}>{addr.host}</span>
            {addr.port !== null && (
              <span
                className={cn(
                  'shrink-0 whitespace-nowrap rounded px-1 py-0.25',
                  portHighlight === 'changed'
                    ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                    : portHighlight === 'same'
                      ? 'bg-emerald-500/15 text-emerald-700 dark:text-emerald-300'
                      : 'text-muted-foreground',
                )}
              >
                :{addr.port}
              </span>
            )}
          </Copyable>
        </div>
      ) : (
        <div className="font-mono text-xs text-muted-foreground">—</div>
      )}
    </div>
  )
}

function translationBadgeClass(relation: TranslationRelation, running: boolean): string {
  if (running && relation === 'unknown') return 'border-brand/35 bg-brand/10 text-brand'
  if (relation === 'direct' || relation === 'portPreserved') {
    return 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
  }
  if (relation === 'portRewritten') {
    return 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400'
  }
  return 'border-border bg-muted/50 text-muted-foreground'
}

export function StunDiagnosticResult({ snapshot }: { snapshot: DiagnosticSnapshot }) {
  const { t } = useTranslation('diagnostics')
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null)
  const [pinnedIdx, setPinnedIdx] = useState<number | null>(null)

  const model = computeStunModel(snapshot)
  const probes = snapshot.report.stun?.probes ?? []
  const activeIdx = hoveredIdx ?? pinnedIdx
  const inspectedProbe = activeIdx !== null ? probes[activeIdx] ?? null : null
  const inspectedNatItem =
    activeIdx !== null
      ? model.natGroups.flatMap((group) => group.items).find((item) => item.index === activeIdx) ??
        null
      : null

  const portHighlight: 'same' | 'changed' | 'none' =
    model.translation === 'portRewritten'
      ? 'changed'
      : model.translation === 'direct' || model.translation === 'portPreserved'
        ? 'same'
        : 'none'

  const showBridge = Boolean(model.local || model.mapped || model.running)

  return (
    <div className="space-y-4">
      <div className="space-y-5 rounded-xl border border-border p-5">
        {/* Primary verdict */}
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1.5">
            {model.nat ? (
              <>
                <h3 className="text-xl font-semibold tracking-tight text-foreground">
                  {model.headline}
                </h3>
                {model.subtitle && (
                  <p className="text-xs leading-relaxed text-muted-foreground">{model.subtitle}</p>
                )}
              </>
            ) : (
              <>
                <div className="flex items-baseline gap-2">
                  {model.headlineMs !== null ? (
                    <>
                      <span className="text-3xl font-semibold tabular-nums tracking-tight text-foreground">
                        <TweenedNumber
                          initialValue={0}
                          value={model.headlineMs}
                          format={formatOneDecimal}
                        />
                      </span>
                      <span className="text-sm text-muted-foreground">{t('stun.ui.msAvg')}</span>
                    </>
                  ) : (
                    <span className="text-2xl font-medium text-muted-foreground">
                      {model.headline}
                    </span>
                  )}
                </div>
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs tabular-nums text-muted-foreground">
                  <span>
                    {t('stun.ui.succeeded')} <strong className="font-medium text-foreground">{model.stunSucceeded}</strong> /{' '}
                    {model.running ? model.stunTotalSlots : model.stunAttempted || model.stunTotalSlots}
                  </span>
                  {model.stunMinMs !== null && model.stunMaxMs !== null && model.stunSucceeded >= 2 && (
                    <span>
                      {t('stun.ui.range', { min: model.stunMinMs.toFixed(1), max: model.stunMaxMs.toFixed(1) })}
                    </span>
                  )}
                  {model.stunConsistent !== null && (
                    <span
                      className={
                        model.stunConsistent
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : 'text-amber-700 dark:text-amber-400'
                      }
                    >
                      {model.stunConsistent
                        ? t('stun.ui.consistentMapping')
                        : t('stun.ui.distinctMappings', { count: model.stunUniqueMapped })}
                    </span>
                  )}
                  <span className="font-mono">{model.server}</span>
                </div>
              </>
            )}
          </div>

          <Badge variant="outline" className={cn('shrink-0 font-normal', badgeToneClasses[model.badgeTone])}>
            {model.badgeText}
          </Badge>
        </div>

        {/* Address translation bridge (Local Socket → NAT → Public Mapping) */}
        {showBridge && (
          <div className="@container space-y-2.5 rounded-lg border border-border/70 bg-muted/15 p-3.5">
            <div className="grid grid-cols-1 items-center gap-2.5 @lg:grid-cols-[minmax(0,1fr)_auto_minmax(0,1fr)] @lg:gap-3">
              <AddressEndpoint label={t('stun.ui.localSocket')} addr={model.local} portHighlight={portHighlight} />

              <div className="flex items-center gap-2 @lg:flex-col @lg:gap-1">
                <span
                  className={cn(
                    'inline-flex items-center gap-1.5 rounded-full border px-2.5 py-0.5 text-[11px] whitespace-nowrap',
                    translationBadgeClass(model.translation, model.running),
                  )}
                >
                  {model.running && model.translation === 'unknown' ? (
                    <span className="relative flex size-2 items-center justify-center">
                      <span className="absolute inline-flex size-full rounded-full bg-brand/45 animate-ping motion-reduce:animate-none" />
                      <span className="relative size-1.5 rounded-full bg-brand" />
                    </span>
                  ) : (
                    <ArrowRight className="size-3 shrink-0" aria-hidden="true" />
                  )}
                  <span>{model.translationLabel}</span>
                </span>
              </div>

              <div className="@lg:text-right">
                <div className="@lg:flex @lg:flex-col @lg:items-end">
                  <AddressEndpoint
                    label={t('stun.ui.publicMapping')}
                    addr={model.mapped}
                    portHighlight={portHighlight}
                  />
                </div>
              </div>
            </div>

            {model.nat && (
              <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border/50 pt-2 text-[11px] tabular-nums text-muted-foreground">
                <span>
                  {t('stun.ui.primaryServer')} <span className="font-mono text-foreground/80">{model.server}</span>
                </span>
                {model.other && (
                  <span>
                    {t('stun.ui.alternateAddress')} <span className="font-mono text-foreground/80">{model.other.raw}</span>
                  </span>
                )}
                <span>{t('stun.ui.serverCapability', { label: model.supportLabel })}</span>
              </div>
            )}
          </div>
        )}

        {/* NAT mode: RFC 5780 3×3 behavior matrix + grouped probe trace */}
        {model.nat && !model.earlyError && (
          <>
            <div className="space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-medium text-foreground">{t('stun.ui.matrixTitle')}</span>
                <span className="text-[11px] text-muted-foreground">
                  {t('stun.ui.mappingLabel', { value: model.mapping ? t(`stun.behavior.${model.mapping}.label`) : model.scanningAxis === 'mapping' ? t('stun.ui.testing') : '—' })}
                  {' · '}
                  {t('stun.ui.filteringLabel', { value: model.filtering ? t(`stun.behavior.${model.filtering}.label`) : model.scanningAxis === 'filtering' ? t('stun.ui.testing') : '—' })}
                </span>
              </div>

              {model.natType === 'noNat' && (
                <div className="rounded-lg border border-emerald-500/25 bg-emerald-500/5 px-3 py-2 text-xs text-emerald-800 dark:text-emerald-300">
                  {t('stun.ui.noNatNotice')}
                </div>
              )}

              <div
                className="overflow-x-auto"
                role="group"
                aria-label={t('stun.ui.matrixAria')}
              >
                <div className="grid min-w-[20rem] grid-cols-[5.5rem_repeat(3,minmax(0,1fr))] gap-1.5 text-xs sm:grid-cols-[6.75rem_repeat(3,minmax(0,1fr))]">
                  {/* Matrix corner header */}
                  <div className="flex items-end justify-start px-1.5 pb-1 text-[11px] text-muted-foreground">
                    {t('stun.ui.matrixCorner')}
                  </div>

                  {/* Column headers: filtering behavior */}
                  {model.matrixCols.map((col) => (
                    <div
                      key={col.behavior}
                      className={cn(
                        'flex items-center justify-center gap-1 rounded-md px-2 py-1.5 text-center text-[11px] transition-colors',
                        col.matched
                          ? 'bg-muted font-medium text-foreground'
                          : model.scanningAxis === 'filtering'
                            ? 'bg-brand/8 text-brand'
                            : 'text-muted-foreground',
                      )}
                    >
                      {model.scanningAxis === 'filtering' && !col.matched && (
                        <span className="size-1.5 rounded-full bg-brand animate-pulse motion-reduce:animate-none" />
                      )}
                      <span className="truncate">{col.shortLabel}</span>
                    </div>
                  ))}

                  {/* Matrix rows: mapping behavior × filtering behavior */}
                  {model.matrixRows.map((row) => (
                    <div key={row.behavior} className="contents">
                      <div
                        className={cn(
                          'flex items-center gap-1.5 rounded-md px-2 py-2 text-[11px] transition-colors',
                          row.matched
                            ? 'bg-muted font-medium text-foreground'
                            : model.scanningAxis === 'mapping'
                              ? 'bg-brand/8 text-brand'
                              : 'text-muted-foreground',
                        )}
                      >
                        {model.scanningAxis === 'mapping' && !row.matched && (
                          <span className="size-1.5 shrink-0 rounded-full bg-brand animate-pulse motion-reduce:animate-none" />
                        )}
                        <span className="truncate">{row.shortLabel}</span>
                      </div>

                      {row.cells.map((cell) => {
                        const unsupported = model.support === 'unsupported'
                        const axisHighlight =
                          !cell.active &&
                          !unsupported &&
                          ((cell.rowMatched && !model.filtering) ||
                            (cell.colMatched && !model.mapping) ||
                            cell.rowMatched ||
                            cell.colMatched)
                        return (
                          <div
                            key={`${cell.mapping}-${cell.filtering}`}
                            style={
                              unsupported
                                ? hatchStyle('color-mix(in oklab, var(--muted-foreground) 16%, transparent)')
                                : undefined
                            }
                            className={cn(
                              'flex min-h-10 items-center justify-center gap-1 rounded-lg border px-2 py-2 text-center text-xs transition-[background-color,border-color,color,box-shadow] duration-300 motion-reduce:transition-none',
                              cell.active
                                ? cn('font-medium', matrixActiveClasses[cell.tone])
                                : unsupported
                                  ? 'border-border/50 bg-muted/20 text-muted-foreground/55'
                                  : axisHighlight
                                    ? 'border-border bg-muted/35 text-foreground/80'
                                    : 'border-border/50 bg-background/50 text-muted-foreground/65',
                            )}
                          >
                            {cell.active && <Check className="size-3.5 shrink-0" aria-hidden="true" />}
                            <span className="truncate">{cell.shortLabel}</span>
                          </div>
                        )
                      })}
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Staged probe trace */}
            {(probes.length > 0 || model.running) && (
              <div className="space-y-3 border-t border-border/60 pt-4">
                <div className="space-y-2.5" role="group" aria-label={t('stun.ui.natStepsAria')}>
                  {model.natGroups.map((group) => {
                    if (group.items.length === 0 && !group.active) return null
                    return (
                      <div key={group.id} className="space-y-1.5">
                        <div className="flex items-center justify-between gap-2 text-[11px] text-muted-foreground">
                          <span className="inline-flex items-center gap-1.5 font-medium text-foreground/85">
                            {group.active && (
                              <span className="relative flex size-2 items-center justify-center">
                                <span className="absolute inline-flex size-full rounded-full bg-brand/45 animate-ping motion-reduce:animate-none" />
                                <span className="relative size-1.5 rounded-full bg-brand" />
                              </span>
                            )}
                            <span>{group.title}</span>
                          </span>
                          <span>{group.description}</span>
                        </div>

                        {group.items.length > 0 ? (
                          <div className="flex flex-wrap gap-1.5">
                            {group.items.map((item) => {
                              const selected = activeIdx === item.index
                              const dimmed = activeIdx !== null && !selected
                              return (
                                <button
                                  key={item.index}
                                  type="button"
                                  aria-pressed={pinnedIdx === item.index}
                                  onMouseEnter={() => setHoveredIdx(item.index)}
                                  onMouseLeave={() =>
                                    setHoveredIdx((cur) => (cur === item.index ? null : cur))
                                  }
                                  onFocus={() => setHoveredIdx(item.index)}
                                  onBlur={() =>
                                    setHoveredIdx((cur) => (cur === item.index ? null : cur))
                                  }
                                  onClick={() =>
                                    setPinnedIdx((cur) => (cur === item.index ? null : item.index))
                                  }
                                  className={cn(
                                    'inline-flex cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-1.5 text-xs tabular-nums transition-[background-color,border-color,opacity] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring motion-reduce:transition-none',
                                    selected
                                      ? 'border-foreground/30 bg-muted/70'
                                      : 'border-border/70 bg-background/60 hover:bg-muted/35',
                                    dimmed && 'opacity-50',
                                  )}
                                >
                                  <span
                                    aria-hidden="true"
                                    className={cn('size-1.5 shrink-0 rounded-full', probeDotClasses[item.tone])}
                                  />
                                  <span className="text-foreground">{item.stepLabel}</span>
                                  <span className={cn('text-[11px]', probeLabelClasses[item.tone])}>
                                    {item.statusLabel}
                                  </span>
                                  <span className="font-mono text-[11px] text-muted-foreground">
                                    {item.probe.elapsedMs.toFixed(0)} ms
                                  </span>
                                </button>
                              )
                            })}
                          </div>
                        ) : (
                          <div className="text-[11px] text-brand">{t('stun.ui.sendingProbes')}</div>
                        )}
                      </div>
                    )
                  })}
                </div>

                {/* Fixed-height inspector row */}
                <div className="flex min-h-5 flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs tabular-nums text-muted-foreground">
                  {inspectedProbe && inspectedNatItem ? (
                    <>
                      <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                        <span
                          aria-hidden="true"
                          className={cn(
                            'size-1.5 shrink-0 rounded-full',
                            probeDotClasses[inspectedNatItem.tone],
                          )}
                        />
                        <span className="font-medium text-foreground">
                          {inspectedNatItem.stepLabel}
                        </span>
                        <span className={probeLabelClasses[inspectedNatItem.tone]}>
                          {inspectedNatItem.statusLabel}
                        </span>
                        {inspectedProbe.mappedAddress && (
                          <span className="font-mono text-foreground/85">
                            {t('stun.ui.inspectMapped', { addr: inspectedProbe.mappedAddress })}
                          </span>
                        )}
                      </div>
                      <div className="flex shrink-0 flex-wrap items-center gap-2.5 font-mono text-[11px]">
                        <span>{t('stun.ui.inspectTarget', { addr: inspectedProbe.destination })}</span>
                        {inspectedProbe.source && <span>{t('stun.ui.inspectSource', { addr: inspectedProbe.source })}</span>}
                        <span>{inspectedProbe.elapsedMs.toFixed(1)} ms</span>
                        {inspectedProbe.transmissions > 1 && (
                          <span className="font-sans">{t('stun.ui.transmissions', { count: inspectedProbe.transmissions })}</span>
                        )}
                      </div>
                    </>
                  ) : (
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]">
                      <span className="inline-flex items-center gap-1.5">
                        <span aria-hidden="true" className="size-1.5 rounded-full bg-emerald-500" />
                        {t('stun.ui.natLegendOk')}
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span aria-hidden="true" className="size-1.5 rounded-full bg-amber-500" />
                        {t('stun.ui.natLegendWarn')}
                      </span>
                      <span className="inline-flex items-center gap-1.5">
                        <span aria-hidden="true" className="size-1.5 rounded-full bg-destructive" />
                        {t('stun.ui.natLegendFail')}
                      </span>
                    </div>
                  )}
                </div>
              </div>
            )}
          </>
        )}

        {/* STUN mode: multi-round binding latency and mapping consistency ruler */}
        {!model.nat && model.stunSlots.length > 0 && (
          <div className="space-y-2">
            <div className="space-y-1" role="group" aria-label={t('stun.ui.stunBarsAria')}>
              {model.stunSlots.map((slot) => {
                const interactive = slot.probeIndex !== null
                const selected = interactive && activeIdx === slot.probeIndex
                const dimmed = activeIdx !== null && !selected && interactive

                return (
                  <div
                    key={slot.sequence}
                    role={interactive ? 'button' : undefined}
                    tabIndex={interactive ? 0 : undefined}
                    aria-pressed={interactive ? pinnedIdx === slot.probeIndex : undefined}
                    onMouseEnter={() => {
                      if (slot.probeIndex !== null) setHoveredIdx(slot.probeIndex)
                    }}
                    onMouseLeave={() =>
                      setHoveredIdx((cur) => (cur === slot.probeIndex ? null : cur))
                    }
                    onFocus={() => {
                      if (slot.probeIndex !== null) setHoveredIdx(slot.probeIndex)
                    }}
                    onBlur={() =>
                      setHoveredIdx((cur) => (cur === slot.probeIndex ? null : cur))
                    }
                    onClick={() => {
                      if (slot.probeIndex !== null) {
                        setPinnedIdx((cur) => (cur === slot.probeIndex ? null : slot.probeIndex))
                      }
                    }}
                    onKeyDown={(event) => {
                      if (
                        slot.probeIndex !== null &&
                        (event.key === 'Enter' || event.key === ' ')
                      ) {
                        event.preventDefault()
                        setPinnedIdx((cur) => (cur === slot.probeIndex ? null : slot.probeIndex))
                      }
                    }}
                    className={cn(
                      'flex items-center gap-3 rounded-lg px-2 py-1.5 text-xs transition-[background-color,opacity] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring motion-reduce:transition-none',
                      interactive && 'cursor-pointer',
                      selected ? 'bg-muted/60' : interactive && 'hover:bg-muted/35',
                      dimmed && 'opacity-45',
                    )}
                  >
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
                              : slot.status === 'drifted'
                                ? 'bg-amber-500'
                                : slot.status === 'fail'
                                  ? 'bg-destructive'
                                  : 'bg-muted-foreground/25',
                          )}
                        />
                      )}
                      <span
                        className={
                          slot.status === 'pending' ? 'text-muted-foreground/70' : 'text-foreground'
                        }
                      >
                        #{slot.sequence}
                      </span>
                    </div>

                    <div className="relative flex h-5 flex-1 items-center">
                      {slot.status !== 'probing' && (
                        <span
                          aria-hidden="true"
                          className="pointer-events-none absolute inset-x-0 top-1/2 h-px -translate-y-1/2 bg-muted"
                        />
                      )}
                      {model.stunAvgPercent !== null && (
                        <span
                          aria-hidden="true"
                          className="pointer-events-none absolute inset-y-0 border-l border-dashed border-emerald-600/45 transition-[left] duration-300 ease-out motion-reduce:transition-none dark:border-emerald-400/45"
                          style={{ left: `${model.stunAvgPercent}%` }}
                        />
                      )}

                      {slot.status === 'ok' || slot.status === 'drifted' ? (
                        <div
                          className={cn(
                            'relative h-2.5 shrink-0 rounded-full transition-[width] duration-300 ease-out motion-reduce:transition-none',
                            slot.status === 'drifted'
                              ? 'bg-amber-500/80 dark:bg-amber-400/80'
                              : 'bg-emerald-500/80 dark:bg-emerald-500/75',
                          )}
                          style={{ width: `${slot.widthPercent}%`, minWidth: '8px' }}
                        >
                          {selected && (
                            <span
                              aria-hidden="true"
                              className={cn(
                                'absolute top-1/2 -right-1 size-2.5 -translate-y-1/2 rounded-full ring-2 ring-background',
                                slot.status === 'drifted' ? 'bg-amber-500' : 'bg-emerald-500',
                              )}
                            />
                          )}
                        </div>
                      ) : slot.status === 'fail' ? (
                        <div className="flex w-full items-center gap-2">
                          <div
                            className="h-2.5 shrink-0 rounded-full border border-destructive/45 bg-destructive/20 transition-[width] duration-300 ease-out motion-reduce:transition-none"
                            style={{
                              width: `${Math.min(slot.widthPercent, 72)}%`,
                              minWidth: '16px',
                              ...hatchStyle('color-mix(in oklab, var(--destructive) 32%, transparent)'),
                            }}
                          />
                          <span className="truncate text-[11px] text-destructive">
                            {slot.statusLabel}
                          </span>
                        </div>
                      ) : slot.status === 'probing' ? (
                        <div className="flex items-center gap-2">
                          <div className="flex h-2 w-24 overflow-hidden rounded-full bg-brand/12">
                            <span className="h-full w-1/2 rounded-full bg-brand/60 animate-pulse motion-reduce:animate-none" />
                          </div>
                          <span className="text-[11px] text-brand">{t('stun.ui.bindingRequesting')}</span>
                        </div>
                      ) : null}
                    </div>

                    <div className="flex w-32 shrink-0 items-center justify-end gap-2 font-mono tabular-nums">
                      {slot.mapped?.port && (
                        <span
                          className={cn(
                            'rounded px-1 text-[11px]',
                            slot.status === 'drifted'
                              ? 'bg-amber-500/15 text-amber-700 dark:text-amber-300'
                              : 'text-muted-foreground',
                          )}
                        >
                          :{slot.mapped.port}
                        </span>
                      )}
                      <span
                        className={cn(
                          'w-16 text-right',
                          slot.elapsedMs === null
                            ? 'text-muted-foreground/60'
                            : slot.status === 'fail'
                              ? 'text-muted-foreground'
                              : 'text-foreground',
                        )}
                      >
                        {slot.elapsedMs !== null ? `${slot.elapsedMs.toFixed(1)} ms` : '—'}
                      </span>
                    </div>
                  </div>
                )
              })}

              {/* Scale ruler */}
              <div className="flex items-center gap-3 px-2 pt-1">
                <span className="w-12 shrink-0" />
                <div aria-hidden="true" className="relative h-3.5 flex-1">
                  {model.stunTicks.map((tick) => (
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
                <span className="w-32 shrink-0" />
              </div>
            </div>

            {/* Fixed-height inspector row */}
            <div className="flex min-h-5 flex-wrap items-center justify-between gap-x-3 gap-y-1 border-t border-border/60 pt-3 text-xs tabular-nums text-muted-foreground">
              {inspectedProbe ? (
                <>
                  <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
                    <span className="font-mono text-foreground">{t('stun.ui.inspectAttempt', { seq: (activeIdx ?? 0) + 1 })}</span>
                    <span>{t(`stun.outcomes.${inspectedProbe.outcome}`)}</span>
                    {inspectedProbe.mappedAddress && (
                      <span className="font-mono text-foreground/85">
                        {inspectedProbe.mappedAddress}
                      </span>
                    )}
                  </div>
                  <div className="flex shrink-0 items-center gap-2.5 font-mono text-[11px]">
                    {inspectedProbe.transmissions > 1 && (
                      <span className="font-sans">{t('stun.ui.transmissions', { count: inspectedProbe.transmissions })}</span>
                    )}
                    <span>{inspectedProbe.elapsedMs.toFixed(1)} ms</span>
                  </div>
                </>
              ) : model.running ? (
                <span>{t('stun.ui.stunRunning')}</span>
              ) : (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px]">
                  <span className="inline-flex items-center gap-1.5">
                    <span aria-hidden="true" className="size-1.5 rounded-full bg-emerald-500" />
                    {t('stun.ui.stunLegendConsistent')}
                  </span>
                  {model.stunConsistent === false && (
                    <span className="inline-flex items-center gap-1.5">
                      <span aria-hidden="true" className="size-1.5 rounded-full bg-amber-500" />
                      {t('stun.ui.stunLegendChanged')}
                    </span>
                  )}
                  {model.stunSucceeded < model.stunAttempted && (
                    <span className="inline-flex items-center gap-1.5">
                      <span aria-hidden="true" className="size-1.5 rounded-full bg-destructive" />
                      {t('stun.ui.stunLegendFail')}
                    </span>
                  )}
                </div>
              )}
            </div>
          </div>
        )}

        {/* Error / unsupported notice */}
        {model.issueText && (
          <p
            role="status"
            className={cn(
              'rounded-lg border px-3 py-2 text-xs leading-relaxed',
              model.badgeTone === 'fail'
                ? 'border-destructive/25 bg-destructive/5 text-destructive'
                : 'border-amber-500/25 bg-amber-500/5 text-amber-800 dark:text-amber-300',
            )}
          >
            {model.issueText}
          </p>
        )}
      </div>

      {/* Full probe details (collapsible fallback, bi-directionally linked with the chips / bar chart above) */}
      {probes.length > 0 && (
        <details className="group text-xs">
          <summary className="inline-flex cursor-pointer list-none items-center gap-1 text-muted-foreground transition-colors hover:text-foreground [&::-webkit-details-marker]:hidden">
            <ChevronRight className="size-3.5 transition-transform duration-150 group-open:rotate-90 motion-reduce:transition-none" />
            <span>{t('stun.ui.detailsSummary', { count: probes.length })}</span>
          </summary>
          <div className="mt-3 overflow-x-auto">
            <table className="w-full whitespace-nowrap text-left text-xs tabular-nums">
              <thead className="text-muted-foreground">
                <tr>
                  {[t('stun.ui.columns.step'), t('stun.ui.columns.target'), t('stun.ui.columns.source'), t('stun.ui.columns.mapped'), t('stun.ui.columns.result'), t('stun.ui.columns.duration')].map((label) => (
                    <th key={label} className="px-3 py-2 font-normal">
                      {label}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {probes.map((probe, index) => {
                  const highlighted = activeIdx === index
                  return (
                    <tr
                      key={index}
                      onMouseEnter={() => setHoveredIdx(index)}
                      onMouseLeave={() => setHoveredIdx((cur) => (cur === index ? null : cur))}
                      onClick={() => setPinnedIdx((cur) => (cur === index ? null : index))}
                      className={cn(
                        'cursor-pointer border-t border-border transition-colors',
                        highlighted ? 'bg-muted/60' : 'hover:bg-muted/30',
                      )}
                    >
                      <td className="px-3 py-2.5">{t(`stun.steps.${probe.step}`)}</td>
                      <td className="px-3 py-2.5 font-mono">{probe.destination}</td>
                      <td className="px-3 py-2.5 font-mono">{probe.source ?? '—'}</td>
                      <td className="px-3 py-2.5 font-mono">{probe.mappedAddress ?? '—'}</td>
                      <td className="px-3 py-2.5">
                        {probe.errorCode !== null
                          ? t('stun.outcomeWithCode', { label: t(`stun.outcomes.${probe.outcome}`), code: probe.errorCode })
                          : t(`stun.outcomes.${probe.outcome}`)}
                      </td>
                      <td className="px-3 py-2.5 font-mono">{probe.elapsedMs.toFixed(1)} ms</td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        </details>
      )}

      <p className="text-xs leading-relaxed text-muted-foreground">
        {model.nat ? t('stun.ui.natFootnote') : t('stun.ui.stunFootnote')}
      </p>
    </div>
  )
}
