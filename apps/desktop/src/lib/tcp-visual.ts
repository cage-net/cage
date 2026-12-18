import type { DiagnosticSample, DiagnosticSnapshot } from './network-diagnostics'
import { i18n } from './i18n'
import { formatMsCompact, niceMsCeiling } from './ping-visual'

export type TcpSlotStatus = 'ok' | 'refused' | 'fail' | 'probing' | 'waiting' | 'pending'
export type TcpBadgeTone = 'running' | 'ok' | 'warn' | 'fail' | 'neutral'

export type TcpSlot = {
  sequence: number
  status: TcpSlotStatus
  sample: DiagnosticSample | null
  connectMs: number | null
  elapsedMs: number | null
  widthPercent: number
  error: string | null
  errorKind: string | null
}

export type TcpVisualModel = {
  running: boolean
  dnsFailed: boolean
  port: number
  targetIp: string | null
  resolveMs: number | null
  totalSlots: number
  attempted: number
  succeeded: number
  failed: number
  refusedCount: number
  avgMs: number | null
  minMs: number | null
  maxMs: number | null
  axisMaxMs: number
  avgPercent: number | null
  ticks: { ms: number; label: string; percent: number }[]
  badgeText: string
  badgeTone: TcpBadgeTone
  headlineMs: number | null
  headlineFallback: string
  summaryNote: string | null
  fatalError: string | null
  slots: TcpSlot[]
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value))
}

export function computeTcpModel(snapshot: DiagnosticSnapshot): TcpVisualModel {
  const running = snapshot.state === 'running'
  const port = snapshot.params.port ?? 443
  const samples = snapshot.report.samples
  const resolveMs = snapshot.report.resolveMs
  const targetIp = snapshot.report.selectedIp

  const dnsFailed =
    samples.length > 0 &&
    samples.every(
      (sample) =>
        sample.error !== null &&
        (sample.errorKind === 'resolve' ||
          sample.errorKind === 'noAddress' ||
          (sample.errorKind === 'timeout' && !targetIp && snapshot.report.addresses.length === 0)),
    )

  const bySeq = new Map<number, DiagnosticSample>()
  for (const sample of samples) bySeq.set(sample.sequence, sample)

  const totalSlots = dnsFailed ? 0 : Math.max(snapshot.params.attempts, bySeq.size, 1)

  const okSamples = samples.filter((sample) => sample.error === null)
  const okTimes = okSamples.map((sample) => sample.connectMs ?? sample.elapsedMs)
  const failSamples = samples.filter((sample) => sample.error !== null)
  const refusedCount = failSamples.filter((sample) => sample.errorKind === 'refused').length
  const timeoutCount = failSamples.filter((sample) => sample.errorKind === 'timeout').length

  const avgMs = okTimes.length > 0 ? okTimes.reduce((sum, v) => sum + v, 0) / okTimes.length : null
  const minMs = okTimes.length > 0 ? Math.min(...okTimes) : null
  const maxMs = okTimes.length > 0 ? Math.max(...okTimes) : null

  const scaleSource = okTimes.length > 0
    ? Math.max(...okTimes)
    : failSamples.length > 0
      ? Math.max(...failSamples.map((sample) => sample.elapsedMs))
      : 10
  const axisMaxMs = niceMsCeiling(Math.max(scaleSource * 1.15, 1))

  const slots: TcpSlot[] = []
  for (let seq = 1; seq <= totalSlots; seq++) {
    const sample = bySeq.get(seq) ?? null
    if (sample) {
      if (sample.error === null) {
        const connectMs = sample.connectMs ?? sample.elapsedMs
        slots.push({
          sequence: seq,
          status: 'ok',
          sample,
          connectMs,
          elapsedMs: sample.elapsedMs,
          widthPercent: clamp((connectMs / axisMaxMs) * 100, 3, 100),
          error: null,
          errorKind: null,
        })
      } else {
        const isRefused = sample.errorKind === 'refused'
        slots.push({
          sequence: seq,
          status: isRefused ? 'refused' : 'fail',
          sample,
          connectMs: null,
          elapsedMs: sample.elapsedMs,
          widthPercent: clamp((sample.elapsedMs / axisMaxMs) * 100, 8, 100),
          error: sample.error,
          errorKind: sample.errorKind,
        })
      }
    } else if (running && seq === bySeq.size + 1) {
      slots.push({
        sequence: seq,
        status: snapshot.report.stage === 'waiting' ? 'waiting' : 'probing',
        sample: null,
        connectMs: null,
        elapsedMs: null,
        widthPercent: 0,
        error: null,
        errorKind: null,
      })
    } else {
      slots.push({
        sequence: seq,
        status: 'pending',
        sample: null,
        connectMs: null,
        elapsedMs: null,
        widthPercent: 0,
        error: null,
        errorKind: null,
      })
    }
  }

  const t = (key: string, options?: Record<string, unknown>) => i18n.t(`diagnostics:${key}` as never, options as never) as unknown as string
  let badgeText = t('tcp.badges.completed')
  let badgeTone: TcpBadgeTone = 'neutral'
  let summaryNote: string | null = null

  if (running) {
    badgeText =
      snapshot.report.stage === 'resolving'
        ? t('tcp.badges.resolving')
        : snapshot.report.stage === 'waiting'
          ? t('tcp.badges.waiting')
          : t('tcp.badges.connecting')
    badgeTone = 'running'
  } else if (dnsFailed) {
    badgeText = t('tcp.badges.dnsFailed')
    badgeTone = 'fail'
  } else if (snapshot.state === 'cancelled') {
    badgeText = t('tcp.badges.cancelled')
    badgeTone = 'neutral'
  } else if (snapshot.state === 'interrupted') {
    badgeText = t('tcp.badges.interrupted')
    badgeTone = 'warn'
  } else if (okSamples.length > 0 && failSamples.length === 0) {
    badgeText = t('tcp.badges.portOpen')
    badgeTone = 'ok'
  } else if (okSamples.length > 0 && failSamples.length > 0) {
    badgeText = t('tcp.badges.unstable')
    badgeTone = 'warn'
    summaryNote = t('tcp.notes.unstable', { total: samples.length, ok: okSamples.length, fail: failSamples.length })
  } else if (failSamples.length > 0) {
    if (refusedCount === failSamples.length) {
      badgeText = t('tcp.badges.refused')
      badgeTone = 'warn'
      summaryNote = t('tcp.notes.refused')
    } else if (timeoutCount === failSamples.length) {
      badgeText = t('tcp.badges.timeout')
      badgeTone = 'fail'
      summaryNote = t('tcp.notes.timeout')
    } else {
      badgeText = failSamples[0]?.error ?? t('tcp.badges.connectFailed')
      badgeTone = 'fail'
    }
  }

  const headlineFallback = running
    ? snapshot.report.stage === 'resolving'
      ? t('tcp.headline.resolving')
      : t('tcp.headline.connecting')
    : dnsFailed
      ? t('tcp.headline.dnsFailed')
      : refusedCount > 0 && refusedCount === failSamples.length
        ? t('tcp.headline.refused')
        : timeoutCount > 0 && timeoutCount === failSamples.length
          ? t('tcp.headline.timeout')
          : t('tcp.headline.unreachable')

  const ticks = [0, 0.5, 1].map((ratio) => {
    const value = axisMaxMs * ratio
    return {
      ms: value,
      label: ratio === 0 ? '0' : `${formatMsCompact(value)} ms`,
      percent: ratio * 100,
    }
  })

  return {
    running,
    dnsFailed,
    port,
    targetIp,
    resolveMs,
    totalSlots,
    attempted: samples.length,
    succeeded: okSamples.length,
    failed: failSamples.length,
    refusedCount,
    avgMs,
    minMs,
    maxMs,
    axisMaxMs,
    avgPercent: avgMs !== null ? clamp((avgMs / axisMaxMs) * 100, 0, 100) : null,
    ticks,
    badgeText,
    badgeTone,
    headlineMs: avgMs,
    headlineFallback,
    summaryNote,
    fatalError: dnsFailed ? (samples[0]?.error ?? snapshot.error ?? null) : snapshot.error,
    slots,
  }
}
