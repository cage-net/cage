import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, GitFork, Minus, ShieldCheck, ShieldOff, X } from 'lucide-react'
import { IP } from '@/components/common/IP'
import { Badge } from '@/components/ui/badge'
import {
  computeEchModel,
  type EchBadgeTone,
  type EchLaneStep,
  type EchStepStatus,
} from '@/lib/ech-visual'
import type { DiagnosticSnapshot } from '@/lib/network-diagnostics'
import { cn } from '@/lib/utils'

const badgeToneClasses: Record<EchBadgeTone, string> = {
  running: 'border-brand/35 bg-brand/10 text-brand',
  ok: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400',
  warn: 'border-amber-500/35 bg-amber-500/10 text-amber-700 dark:text-amber-400',
  fail: 'border-destructive/35 bg-destructive/10 text-destructive',
  neutral: 'border-border bg-muted/50 text-muted-foreground',
}

function StepIcon({ status }: { status: EchStepStatus }) {
  if (status === 'active') {
    return (
      <span className="relative flex size-5 shrink-0 items-center justify-center">
        <span className="absolute inline-flex size-full rounded-full bg-brand/35 animate-ping motion-reduce:animate-none" />
        <span className="relative size-2 rounded-full bg-brand" />
      </span>
    )
  }
  if (status === 'ok') {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-emerald-500/15 text-emerald-600 dark:text-emerald-400">
        <Check className="size-3" />
      </span>
    )
  }
  if (status === 'fail') {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-destructive/15 text-destructive">
        <X className="size-3" />
      </span>
    )
  }
  if (status === 'shared') {
    return (
      <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-muted text-muted-foreground">
        <GitFork className="size-3" />
      </span>
    )
  }
  return (
    <span className="flex size-5 shrink-0 items-center justify-center rounded-full bg-muted/70 text-muted-foreground/60">
      <Minus className="size-3" />
    </span>
  )
}

function connectorClass(prev: EchStepStatus, next: EchStepStatus): string {
  if ((prev === 'ok' || prev === 'shared') && (next === 'ok' || next === 'fail')) {
    return next === 'fail'
      ? 'border-destructive/45'
      : 'border-emerald-500/55 dark:border-emerald-400/50'
  }
  if (prev === 'active' || next === 'active') {
    return 'border-dashed border-brand/50'
  }
  return 'border-dashed border-border'
}

export function EchDiagnosticResult({ snapshot }: { snapshot: DiagnosticSnapshot }) {
  const { t } = useTranslation('diagnostics')
  const [hoveredId, setHoveredId] = useState<string | null>(null)
  const [pinnedId, setPinnedId] = useState<string | null>(null)

  const model = computeEchModel(snapshot)
  const activeId = hoveredId ?? pinnedId

  let inspected: { laneLabel: string; step: EchLaneStep } | null = null
  if (activeId) {
    for (const lane of model.lanes) {
      const found = lane.steps.find((step) => `${lane.id}:${step.key}` === activeId)
      if (found) {
        inspected = { laneLabel: lane.label, step: found }
        break
      }
    }
  }

  return (
    <div className="space-y-4">
      <div className="space-y-5 rounded-xl border border-border p-5">
        {/* Primary verdict */}
        <div className="flex items-start justify-between gap-3">
          <div className="min-w-0 flex-1 space-y-1.5">
            <div className="flex items-center gap-2.5">
              {model.badgeTone === 'ok' ? (
                <ShieldCheck className="size-5 shrink-0 text-emerald-600 dark:text-emerald-400" />
              ) : model.badgeTone === 'fail' || model.badgeTone === 'warn' ? (
                <ShieldOff
                  className={cn(
                    'size-5 shrink-0',
                    model.badgeTone === 'fail'
                      ? 'text-destructive'
                      : 'text-amber-600 dark:text-amber-400',
                  )}
                />
              ) : null}
              <h3 className="text-xl font-semibold tracking-tight text-foreground">
                {model.headline}
              </h3>
            </div>

            <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs tabular-nums text-muted-foreground">
              <span className="font-mono text-foreground/85">{model.target}</span>
              {model.endpoint && (
                <span className="inline-flex items-center gap-1">
                  <span>{t('ech.endpoint')}</span>
                  <IP value={model.endpoint} className="font-mono text-foreground/80" />
                </span>
              )}
              {model.iface && (
                <span>
                  {t('ech.egressInterface')} <span className="font-mono text-foreground/80">{model.iface}</span>
                </span>
              )}
              {model.transparentProxyVerified !== null && (
                <span>
                  {model.transparentProxyVerified ? t('ech.directBypassVerified') : t('ech.transparentProxyUnverified')}
                </span>
              )}
            </div>
          </div>

          <Badge variant="outline" className={cn('shrink-0 font-normal', badgeToneClasses[model.badgeTone])}>
            {model.badgeText}
          </Badge>
        </div>

        {/* Dual-lane, three-stage pipeline: ECH vs plain TLS */}
        <div className="space-y-3" role="group" aria-label={t('ech.pipelineAria', { headline: model.headline })}>
          {model.lanes.map((lane) => (
            <div key={lane.id} className="space-y-2 rounded-lg border border-border/70 bg-muted/15 p-3">
              <div className="flex items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2">
                  <span className="font-medium text-foreground">{lane.label}</span>
                  <span className="rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">
                    {lane.tag}
                  </span>
                </div>
                <span
                  className={cn(
                    'text-[11px]',
                    lane.outcome === 'ok'
                      ? 'text-emerald-700 dark:text-emerald-400'
                      : lane.outcome === 'fail'
                        ? 'text-destructive'
                        : lane.outcome === 'running'
                          ? 'text-brand'
                          : 'text-muted-foreground',
                  )}
                >
                  {lane.outcome === 'ok'
                    ? t('ech.laneOutcome.ok')
                    : lane.outcome === 'fail'
                      ? t('ech.laneOutcome.fail')
                      : lane.outcome === 'running'
                        ? t('ech.laneOutcome.running')
                        : t('ech.laneOutcome.skipped')}
                </span>
              </div>

              <div className="flex flex-col gap-2 sm:flex-row sm:items-center sm:gap-0">
                {lane.steps.map((step, index) => {
                  const id = `${lane.id}:${step.key}`
                  const selected = activeId === id
                  const interactive = step.message !== null
                  const prevStep = index > 0 ? lane.steps[index - 1] : null

                  return (
                    <div key={step.key} className="flex min-w-0 flex-1 items-center">
                      {prevStep && (
                        <div
                          aria-hidden="true"
                          className={cn(
                            'hidden w-5 shrink-0 border-t-2 transition-colors duration-300 sm:block motion-reduce:transition-none',
                            connectorClass(prevStep.status, step.status),
                          )}
                        />
                      )}
                      <button
                        type="button"
                        disabled={!interactive}
                        aria-pressed={interactive ? pinnedId === id : undefined}
                        onMouseEnter={() => {
                          if (interactive) setHoveredId(id)
                        }}
                        onMouseLeave={() =>
                          setHoveredId((current) => (current === id ? null : current))
                        }
                        onFocus={() => {
                          if (interactive) setHoveredId(id)
                        }}
                        onBlur={() =>
                          setHoveredId((current) => (current === id ? null : current))
                        }
                        onClick={() => {
                          if (interactive) {
                            setPinnedId((current) => (current === id ? null : id))
                          }
                        }}
                        className={cn(
                          'flex min-w-0 flex-1 items-center gap-2.5 rounded-lg border px-2.5 py-2 text-left transition-[border-color,background-color] duration-150 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-default motion-reduce:transition-none',
                          interactive && 'cursor-pointer',
                          step.status === 'ok'
                            ? 'border-emerald-500/25 bg-emerald-500/[0.04]'
                            : step.status === 'fail'
                              ? 'border-destructive/35 bg-destructive/[0.05]'
                              : step.status === 'active'
                                ? 'border-brand/35 bg-brand/[0.05]'
                                : 'border-border/60 bg-background/60',
                          selected && 'ring-2 ring-ring/50',
                        )}
                      >
                        <StepIcon status={step.status} />
                        <div className="min-w-0">
                          <div
                            className={cn(
                              'truncate text-xs font-medium',
                              step.status === 'skipped' || step.status === 'pending'
                                ? 'text-muted-foreground/75'
                                : 'text-foreground',
                            )}
                          >
                            {step.label}
                          </div>
                          <div className="truncate text-[11px] text-muted-foreground">
                            {step.subtitle}
                          </div>
                        </div>
                      </button>
                    </div>
                  )
                })}
              </div>
            </div>
          ))}
        </div>

        {/* Fixed-height inspector row */}
        <div className="flex min-h-5 flex-wrap items-center justify-between gap-x-3 gap-y-1 text-xs text-muted-foreground">
          {inspected ? (
            <div className="flex min-w-0 flex-wrap items-center gap-x-2 gap-y-0.5">
              <span className="font-medium text-foreground">
                {inspected.laneLabel} · {inspected.step.label}
              </span>
              <span className={inspected.step.status === 'fail' ? 'text-destructive' : undefined}>
                {inspected.step.message}
              </span>
            </div>
          ) : (
            <span className="text-[11px]">
              {model.running
                ? t('ech.inspectRunning')
                : t('ech.inspectHint')}
            </span>
          )}
        </div>

        {/* Diagnostic verdict and raw failure output */}
        {model.diagnosis && (
          <div
            role="status"
            className={cn(
              'space-y-1 rounded-lg border px-3 py-2.5 text-xs leading-relaxed',
              model.badgeTone === 'ok'
                ? 'border-emerald-500/25 bg-emerald-500/5 text-emerald-800 dark:text-emerald-300'
                : model.badgeTone === 'warn'
                  ? 'border-amber-500/25 bg-amber-500/5 text-amber-800 dark:text-amber-300'
                  : 'border-destructive/25 bg-destructive/5 text-destructive',
            )}
          >
            <p>{model.diagnosis}</p>
            {model.failureDetail && model.failureDetail !== model.diagnosis && (
              <p className="break-all font-mono text-[11px] opacity-85">
                {t('ech.reason', { detail: model.failureDetail })}
              </p>
            )}
          </div>
        )}
      </div>

      <p className="text-xs leading-relaxed text-muted-foreground">
        {t('ech.footnote')}
      </p>
    </div>
  )
}
