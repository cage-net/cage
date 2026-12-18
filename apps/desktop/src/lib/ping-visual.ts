import { i18n } from './i18n'
import type { DiagnosticSample, DiagnosticSnapshot } from './network-diagnostics'

export type PingSlotStatus = 'ok' | 'fail' | 'probing' | 'pending' | 'undecided'

export type PingSlot = {
  sequence: number
  status: PingSlotStatus
  sample: DiagnosticSample | null
  rttMs: number | null
  heightPercent: number
  isSpike: boolean
  error: string | null
}

export type PingRulerDot = {
  sequence: number
  rttMs: number
  percent: number
  isSpike: boolean
}

export type PingRulerTick = {
  value: number
  label: string
  percent: number
  emphasized: boolean
}

export type PingBadgeTone = 'running' | 'ok' | 'warn' | 'fail' | 'neutral'

export type PingVisualModel = {
  running: boolean
  dnsFailed: boolean
  executionFailed: boolean
  fatalError: string | null
  badgeText: string
  badgeTone: PingBadgeTone
  headlineMs: number | null
  headlineFallback: string
  sent: number
  received: number
  failed: number
  pending: number
  lossPercent: number | null
  minMs: number | null
  avgMs: number | null
  maxMs: number | null
  stddevMs: number | null
  jitterMs: number | null
  yMax: number
  avgLinePercent: number | null
  bandLowPercent: number | null
  bandHighPercent: number | null
  slots: PingSlot[]
  ruler: {
    scaleMin: number
    scaleMax: number
    minPercent: number
    avgPercent: number
    maxPercent: number
    bandStartPercent: number
    bandEndPercent: number
    dots: PingRulerDot[]
    ticks: PingRulerTick[]
  } | null
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value))
}

function toPercent(value: number, min: number, max: number): number {
  if (max <= min) return 50
  return clamp(((value - min) / (max - min)) * 100, 0, 100)
}

/** Rounds up to a clean millisecond axis ceiling (1/2/2.5/5 × 10^n). */
export function niceMsCeiling(value: number): number {
  if (!Number.isFinite(value) || value <= 0) return 10
  const exponent = Math.floor(Math.log10(value))
  const magnitude = 10 ** exponent
  const normalized = value / magnitude
  const step = normalized <= 1 ? 1 : normalized <= 2 ? 2 : normalized <= 2.5 ? 2.5 : normalized <= 5 ? 5 : 10
  return step * magnitude
}

export function formatMsCompact(value: number): string {
  if (value >= 100) return `${Math.round(value)}`
  if (value >= 10) return value.toFixed(1).replace(/\.0$/, '')
  return value.toFixed(1)
}

function selectRulerTicks(
  scaleMin: number,
  scaleMax: number,
  minMs: number,
  avgMs: number,
  maxMs: number,
): PingRulerTick[] {
  const candidates: { value: number; priority: number; emphasized: boolean }[] = [
    { value: avgMs, priority: 4, emphasized: true },
    { value: minMs, priority: 3, emphasized: false },
    { value: maxMs, priority: 3, emphasized: false },
    { value: scaleMin, priority: 1, emphasized: false },
    { value: scaleMax, priority: 1, emphasized: false },
  ]
  const ordered = candidates.sort((a, b) => b.priority - a.priority || a.value - b.value)
  const kept: PingRulerTick[] = []
  const minGap = 13
  for (const candidate of ordered) {
    const percent = toPercent(candidate.value, scaleMin, scaleMax)
    if (kept.every((other) => Math.abs(other.percent - percent) >= minGap)) {
      kept.push({
        value: candidate.value,
        label: formatMsCompact(candidate.value),
        percent,
        emphasized: candidate.emphasized,
      })
    }
  }
  return kept.sort((a, b) => a.percent - b.percent)
}

export function computePingModel(snapshot: DiagnosticSnapshot): PingVisualModel {
  const running = snapshot.state === 'running'
  const ping = snapshot.report.ping ?? null
  const samples = snapshot.report.samples
  const executionFailed = snapshot.report.traceOutcome === 'executionFailed'
  const dnsFailed =
    !ping &&
    samples.length > 0 &&
    samples.every((sample) => sample.error !== null)

  const fatalSample = executionFailed
    ? [...samples].reverse().find((sample) => sample.error !== null) ?? null
    : dnsFailed
      ? samples[0] ?? null
      : null
  const fatalError = fatalSample?.error ?? snapshot.error ?? null

  const bySeq = new Map<number, DiagnosticSample>()
  for (const sample of samples) {
    if (executionFailed && sample === fatalSample && ping && sample.sequence > ping.sent) continue
    bySeq.set(sample.sequence, sample)
  }

  const totalSlots = dnsFailed
    ? 0
    : Math.max(snapshot.params.attempts, ping?.sent ?? 0, bySeq.size, 1)

  const okSamples = [...bySeq.values()].filter((sample) => sample.error === null)
  const okRtts = okSamples.map((sample) => sample.elapsedMs)
  const avgMs = ping?.avgMs ?? (okRtts.length > 0 ? okRtts.reduce((sum, v) => sum + v, 0) / okRtts.length : null)
  const minMs = ping?.minMs ?? (okRtts.length > 0 ? Math.min(...okRtts) : null)
  const maxMs = ping?.maxMs ?? (okRtts.length > 0 ? Math.max(...okRtts) : null)
  const stddevMs = ping?.stddevMs ?? null
  const jitterMs = ping?.jitterMs ?? null

  const sent = ping?.sent ?? samples.length
  const received = ping?.received ?? okSamples.length
  const failed = ping?.failed ?? [...bySeq.values()].filter((s) => s.error !== null).length
  const pending = ping?.pending ?? Math.max(0, sent - bySeq.size)
  const lossPercent = ping?.lossPercent ?? (bySeq.size > 0 ? (failed / bySeq.size) * 100 : null)

  const rawTop = okRtts.length > 0
    ? Math.max(
        maxMs ?? 0,
        avgMs !== null && stddevMs !== null ? avgMs + stddevMs : 0,
      ) * 1.18
    : 10
  const yMax = niceMsCeiling(Math.max(rawTop, 1))

  const spikeThreshold =
    avgMs !== null && okRtts.length >= 3
      ? avgMs + Math.max((stddevMs ?? 0) * 1.5, avgMs * 0.45, 15)
      : Number.POSITIVE_INFINITY

  const slots: PingSlot[] = []
  for (let seq = 1; seq <= totalSlots; seq++) {
    const sample = bySeq.get(seq) ?? null
    if (sample) {
      if (sample.error === null) {
        const isSpike = sample.elapsedMs > spikeThreshold
        slots.push({
          sequence: seq,
          status: 'ok',
          sample,
          rttMs: sample.elapsedMs,
          heightPercent: clamp((sample.elapsedMs / yMax) * 100, 8, 100),
          isSpike,
          error: null,
        })
      } else {
        slots.push({
          sequence: seq,
          status: 'fail',
          sample,
          rttMs: null,
          heightPercent: 0,
          isSpike: false,
          error: sample.error,
        })
      }
    } else if (running && ping && seq <= ping.sent) {
      slots.push({
        sequence: seq,
        status: 'probing',
        sample: null,
        rttMs: null,
        heightPercent: 0,
        isSpike: false,
        error: null,
      })
    } else if (!running && ping && seq <= ping.sent) {
      slots.push({
        sequence: seq,
        status: 'undecided',
        sample: null,
        rttMs: null,
        heightPercent: 0,
        isSpike: false,
        error: null,
      })
    } else {
      slots.push({
        sequence: seq,
        status: 'pending',
        sample: null,
        rttMs: null,
        heightPercent: 0,
        isSpike: false,
        error: null,
      })
    }
  }

  const avgLinePercent = avgMs !== null ? clamp((avgMs / yMax) * 100, 2, 98) : null
  const hasBand = avgMs !== null && stddevMs !== null && stddevMs > 0.05 && okRtts.length >= 2
  const bandLowPercent = hasBand ? clamp(((avgMs - stddevMs) / yMax) * 100, 0, 100) : null
  const bandHighPercent = hasBand ? clamp(((avgMs + stddevMs) / yMax) * 100, 0, 100) : null

  let ruler: PingVisualModel['ruler'] = null
  if (minMs !== null && avgMs !== null && maxMs !== null) {
    const spread = maxMs - minMs
    const pad = spread < 0.5 ? Math.max(1, avgMs * 0.2) : spread * 0.14
    const scaleMin = Math.max(0, minMs - pad)
    const scaleMax = Math.max(scaleMin + 1, maxMs + pad)
    const minPercent = toPercent(minMs, scaleMin, scaleMax)
    const avgPercent = toPercent(avgMs, scaleMin, scaleMax)
    const maxPercent = toPercent(maxMs, scaleMin, scaleMax)
    const bandStart = stddevMs !== null ? Math.max(minMs, avgMs - stddevMs) : minMs
    const bandEnd = stddevMs !== null ? Math.min(maxMs, avgMs + stddevMs) : maxMs
    ruler = {
      scaleMin,
      scaleMax,
      minPercent,
      avgPercent,
      maxPercent,
      bandStartPercent: toPercent(bandStart, scaleMin, scaleMax),
      bandEndPercent: toPercent(bandEnd, scaleMin, scaleMax),
      dots: slots
        .filter((slot): slot is PingSlot & { rttMs: number } => slot.status === 'ok' && slot.rttMs !== null)
        .map((slot) => ({
          sequence: slot.sequence,
          rttMs: slot.rttMs,
          percent: toPercent(slot.rttMs, scaleMin, scaleMax),
          isSpike: slot.isSpike,
        })),
      ticks: selectRulerTicks(scaleMin, scaleMax, minMs, avgMs, maxMs),
    }
  }

  let badgeText = i18n.t('diagnostics:ping.badges.completed')
  let badgeTone: PingBadgeTone = 'neutral'
  if (running) {
    badgeText = snapshot.report.stage === 'resolving' ? i18n.t('diagnostics:ping.badges.resolving') : i18n.t('diagnostics:ping.badges.probing')
    badgeTone = 'running'
  } else if (dnsFailed) {
    badgeText = i18n.t('diagnostics:ping.badges.dnsFailed')
    badgeTone = 'fail'
  } else if (executionFailed) {
    badgeText = i18n.t('diagnostics:ping.badges.probeFailed')
    badgeTone = 'fail'
  } else if (snapshot.state === 'cancelled') {
    badgeText = i18n.t('diagnostics:ping.badges.cancelled')
    badgeTone = 'neutral'
  } else if (snapshot.state === 'interrupted') {
    badgeText = i18n.t('diagnostics:ping.badges.interrupted')
    badgeTone = 'warn'
  } else if (lossPercent !== null && lossPercent >= 100) {
    badgeText = i18n.t('diagnostics:ping.badges.allTimedOut')
    badgeTone = 'fail'
  } else if (lossPercent !== null && lossPercent > 0) {
    badgeText = i18n.t('diagnostics:ping.badges.loss', { percent: lossPercent.toFixed(lossPercent % 1 === 0 ? 0 : 1) })
    badgeTone = lossPercent >= 50 ? 'fail' : 'warn'
  } else if (received > 0) {
    const highJitter =
      jitterMs !== null &&
      avgMs !== null &&
      (jitterMs >= 25 || (avgMs > 0 && jitterMs / avgMs >= 0.4 && jitterMs >= 5))
    badgeText = highJitter ? i18n.t('diagnostics:ping.badges.highJitter') : i18n.t('diagnostics:ping.badges.reachable')
    badgeTone = highJitter ? 'warn' : 'ok'
  }

  const headlineFallback = running
    ? snapshot.report.stage === 'resolving'
      ? i18n.t('diagnostics:ping.headline.resolving')
      : i18n.t('diagnostics:ping.headline.waiting')
    : dnsFailed
      ? i18n.t('diagnostics:ping.headline.dnsFailed')
      : executionFailed
        ? i18n.t('diagnostics:ping.headline.failed')
        : i18n.t('diagnostics:ping.headline.noResponse')

  return {
    running,
    dnsFailed,
    executionFailed,
    fatalError,
    badgeText,
    badgeTone,
    headlineMs: avgMs,
    headlineFallback,
    sent,
    received,
    failed,
    pending,
    lossPercent,
    minMs,
    avgMs,
    maxMs,
    stddevMs,
    jitterMs,
    yMax,
    avgLinePercent,
    bandLowPercent,
    bandHighPercent,
    slots,
    ruler,
  }
}
