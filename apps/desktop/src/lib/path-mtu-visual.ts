import { i18n } from './i18n'
import type { PathMtuLimit, PathMtuProbe, PathMtuReport } from './network-diagnostics'

export type RulerTone = 'pass' | 'limit' | 'fail'

export type RulerMarker = {
  probe: PathMtuProbe
  percent: number
  tone: RulerTone
}

export type RulerTick = {
  mtu: number
  percent: number
  emphasized: boolean
}

export type PacketSegment = {
  key: 'ip' | 'icmp' | 'payload' | 'headroom'
  label: string
  bytes: number
  percent: number
}

export type PathMtuRulerModel = {
  viewMin: number
  viewMax: number
  confirmedMtu: number | null
  rejectedFrom: number | null
  passPercent: number
  rejectedStartPercent: number
  rejectedTone: 'limit' | 'fail'
  cursorMtu: number | null
  cursorPercent: number | null
  markers: RulerMarker[]
  ticks: RulerTick[]
  tcpHeaderBytes: number
  suggestedMss: number | null
  segments: PacketSegment[]
}

const REFERENCE_TICKS = [576, 1280, 1420, 1492, 1500, 9000] as const

export function probeTone(probe: PathMtuProbe): RulerTone {
  switch (probe.outcome) {
    case 'succeeded':
      return 'pass'
    case 'packetTooBig':
    case 'localTooBig':
      return 'limit'
    case 'timeout':
    case 'deadline':
    case 'icmpReply':
      return 'fail'
  }
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value))
}

function toPercent(value: number, min: number, max: number): number {
  if (max <= min) return value >= max ? 100 : 0
  return clamp(((value - min) / (max - min)) * 100, 0, 100)
}

/** Selects non-overlapping clean numeric ticks, prioritizing the converged MTU and range endpoints. */
export function selectTicks(
  viewMin: number,
  viewMax: number,
  confirmedMtu: number | null,
): RulerTick[] {
  const unique = new Set<number>([viewMin, viewMax])
  if (confirmedMtu !== null && confirmedMtu >= viewMin && confirmedMtu <= viewMax) {
    unique.add(confirmedMtu)
  }
  for (const mtu of REFERENCE_TICKS) {
    if (mtu >= viewMin && mtu <= viewMax) unique.add(mtu)
  }
  const candidates: RulerTick[] = [...unique].map((mtu) => ({
    mtu,
    percent: toPercent(mtu, viewMin, viewMax),
    emphasized: confirmedMtu === mtu,
  }))
  const minGap = 9
  const priority = (tick: RulerTick) => {
    if (tick.emphasized) return 4
    if (tick.mtu === viewMin || tick.mtu === viewMax) return 3
    if (tick.mtu === 1500 || tick.mtu === 1280) return 2
    return 1
  }
  const ordered = [...candidates].sort((a, b) => priority(b) - priority(a) || a.mtu - b.mtu)
  const kept: RulerTick[] = []
  for (const tick of ordered) {
    if (kept.every((other) => Math.abs(other.percent - tick.percent) >= minGap)) {
      kept.push(tick)
    }
  }
  return kept.sort((a, b) => a.mtu - b.mtu)
}

export function computeRulerModel(report: PathMtuReport, running: boolean): PathMtuRulerModel {
  const ipv6 = report.headerBytes === 48
  const ipHeaderBytes = ipv6 ? 40 : 20
  const icmpHeaderBytes = 8
  const tcpHeaderBytes = ipv6 ? 60 : 40

  const probeMtus = report.probes.map((probe) => probe.mtu)
  const observedSizes = [
    ...probeMtus,
    ...(report.mtu !== null ? [report.mtu] : []),
    ...(report.reportedMtu !== null ? [report.reportedMtu] : []),
    ...(running && report.currentMtu !== null ? [report.currentMtu] : []),
  ]

  const focusFloor = 1200
  const canZoom =
    report.minMtu < focusFloor &&
    report.maxMtu >= focusFloor + 100 &&
    report.maxMtu <= 1600 &&
    observedSizes.every((size) => size >= focusFloor)

  const lowestObserved = observedSizes.length > 0 ? Math.min(...observedSizes) : report.minMtu
  const viewMin = canZoom ? focusFloor : Math.min(report.minMtu, lowestObserved)
  const viewMax = Math.max(report.maxMtu, ...observedSizes, viewMin + 1)

  const confirmedMtu = report.mtu

  let minRejected: number | null = null
  let minRejectedTone: 'limit' | 'fail' = 'limit'
  for (const probe of report.probes) {
    const tone = probeTone(probe)
    if (tone === 'pass') continue
    if (minRejected === null || probe.mtu < minRejected) {
      minRejected = probe.mtu
      minRejectedTone = tone
    }
  }
  const limitKind: PathMtuLimit | null = report.limit
  let rejectedFrom = minRejected
  if (!running && confirmedMtu !== null && confirmedMtu < report.maxMtu) {
    const tightFrom = confirmedMtu + 1
    if (rejectedFrom === null || tightFrom < rejectedFrom) {
      rejectedFrom = tightFrom
    }
    if (limitKind === 'blackhole') {
      minRejectedTone = 'fail'
    } else if (limitKind === 'routerTooBig' || limitKind === 'localInterface') {
      minRejectedTone = 'limit'
    }
  } else if (
    confirmedMtu === null &&
    report.reportedMtu !== null &&
    report.reportedMtu >= report.minMtu &&
    report.reportedMtu < report.maxMtu
  ) {
    const hintRejected = report.reportedMtu + 1
    if (rejectedFrom === null || hintRejected < rejectedFrom) {
      rejectedFrom = hintRejected
      minRejectedTone = 'limit'
    }
  }

  const passPercent = confirmedMtu !== null ? toPercent(confirmedMtu, viewMin, viewMax) : 0
  const rejectedAnchor =
    !running && confirmedMtu !== null && rejectedFrom !== null && rejectedFrom === confirmedMtu + 1
      ? confirmedMtu
      : rejectedFrom
  const rejectedStartPercent =
    rejectedAnchor !== null ? toPercent(rejectedAnchor, viewMin, viewMax) : 100

  const cursorMtu = running ? report.currentMtu : null
  const cursorPercent = cursorMtu !== null ? toPercent(cursorMtu, viewMin, viewMax) : null

  const markers: RulerMarker[] = report.probes.map((probe) => ({
    probe,
    percent: toPercent(probe.mtu, viewMin, viewMax),
    tone: probeTone(probe),
  }))

  const ticks = selectTicks(viewMin, viewMax, !running ? confirmedMtu : null)

  const suggestedMss =
    confirmedMtu !== null && confirmedMtu > tcpHeaderBytes ? confirmedMtu - tcpHeaderBytes : null

  const segments: PacketSegment[] = []
  if (confirmedMtu !== null) {
    const total = Math.max(report.maxMtu, confirmedMtu, 1)
    const payload = Math.max(0, confirmedMtu - report.headerBytes)
    const headroom = Math.max(0, total - confirmedMtu)
    segments.push(
      { key: 'ip', label: 'IP', bytes: ipHeaderBytes, percent: (ipHeaderBytes / total) * 100 },
      { key: 'icmp', label: 'ICMP', bytes: icmpHeaderBytes, percent: (icmpHeaderBytes / total) * 100 },
      { key: 'payload', label: i18n.t('diagnostics:pathMtu.segments.payload'), bytes: payload, percent: (payload / total) * 100 },
    )
    if (headroom > 0) {
      segments.push({
        key: 'headroom',
        label: running ? i18n.t('diagnostics:pathMtu.segments.untested') : i18n.t('diagnostics:pathMtu.segments.limited'),
        bytes: headroom,
        percent: (headroom / total) * 100,
      })
    }
  }

  return {
    viewMin,
    viewMax,
    confirmedMtu,
    rejectedFrom,
    passPercent,
    rejectedStartPercent,
    rejectedTone: minRejectedTone,
    cursorMtu,
    cursorPercent,
    markers,
    ticks,
    tcpHeaderBytes,
    suggestedMss,
    segments,
  }
}
