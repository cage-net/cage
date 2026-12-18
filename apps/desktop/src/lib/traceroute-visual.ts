import type { DiagnosticHop } from './network-diagnostics'
import { niceMsCeiling } from './ping-visual'

export type TracerouteHopEndpoint = {
  ip: string
  rtts: number[]
  minRtt: number | null
  maxRtt: number | null
  upperBound: boolean
  notes: string[]
  count: number
}

export type TracerouteProbeDot = {
  index: number
  state: 'ok' | 'timeout' | 'waiting' | 'unprobed'
  ip: string | null
  rttMs: number | null
  upperBound: boolean
  note: string | null
}

export type TracerouteHopRow = {
  ttl: number
  reached: boolean
  endpoints: TracerouteHopEndpoint[]
  isEcmp: boolean
  allTimeout: boolean
  minRtt: number | null
  avgRtt: number | null
  maxRtt: number | null
  upperBound: boolean
  deltaMs: number | null
  isJump: boolean
  barStartPercent: number
  barEndPercent: number
  avgPercent: number | null
  respondedCount: number
  probes: TracerouteProbeDot[]
}

export type TracerouteVisualModel = {
  rows: TracerouteHopRow[]
  axisMaxMs: number
  hopCount: number
  reached: boolean
  finalRttMs: number | null
  timeoutHops: number
  ecmpHops: number
  biggestJump: { ttl: number; deltaMs: number } | null
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value))
}

export function computeTracerouteVisual(
  hops: DiagnosticHop[],
  running: boolean,
): TracerouteVisualModel {
  const sorted = [...hops].sort((a, b) => a.ttl - b.ttl)

  let globalMax = 0
  for (const hop of sorted) {
    for (const probe of hop.probes) {
      if (probe.rttMs !== null && probe.rttMs > globalMax) globalMax = probe.rttMs
    }
  }
  const axisMaxMs = niceMsCeiling(Math.max(globalMax * 1.12, 10))

  let prevAvgRtt: number | null = null
  let timeoutHops = 0
  let ecmpHops = 0
  let biggestJump: { ttl: number; deltaMs: number } | null = null
  let finalRttMs: number | null = null

  const rows: TracerouteHopRow[] = sorted.map((hop) => {
    const endpointMap = new Map<string, TracerouteHopEndpoint>()
    const allRtts: number[] = []
    let upperBound = false

    const probes: TracerouteProbeDot[] = Array.from({ length: 3 }, (_, index) => {
      const probe = hop.probes[index]
      if (!probe) {
        return {
          index,
          state: running ? 'waiting' : 'unprobed',
          ip: null,
          rttMs: null,
          upperBound: false,
          note: null,
        }
      }
      if (!probe.ip) {
        return {
          index,
          state: 'timeout',
          ip: null,
          rttMs: probe.rttMs,
          upperBound: probe.upperBound,
          note: probe.note,
        }
      }
      let ep = endpointMap.get(probe.ip)
      if (!ep) {
        ep = {
          ip: probe.ip,
          rtts: [],
          minRtt: null,
          maxRtt: null,
          upperBound: false,
          notes: [],
          count: 0,
        }
        endpointMap.set(probe.ip, ep)
      }
      ep.count++
      if (probe.rttMs !== null) {
        ep.rtts.push(probe.rttMs)
        allRtts.push(probe.rttMs)
      }
      if (probe.upperBound) {
        ep.upperBound = true
        upperBound = true
      }
      if (probe.note && !ep.notes.includes(probe.note)) ep.notes.push(probe.note)
      return {
        index,
        state: 'ok',
        ip: probe.ip,
        rttMs: probe.rttMs,
        upperBound: probe.upperBound,
        note: probe.note,
      }
    })

    const endpoints = [...endpointMap.values()].map((ep) => ({
      ...ep,
      minRtt: ep.rtts.length > 0 ? Math.min(...ep.rtts) : null,
      maxRtt: ep.rtts.length > 0 ? Math.max(...ep.rtts) : null,
    }))

    const allTimeout = endpoints.length === 0
    const isEcmp = endpoints.length > 1
    if (allTimeout) timeoutHops++
    if (isEcmp) ecmpHops++

    const minRtt = allRtts.length > 0 ? Math.min(...allRtts) : null
    const maxRtt = allRtts.length > 0 ? Math.max(...allRtts) : null
    const avgRtt =
      allRtts.length > 0 ? allRtts.reduce((sum, v) => sum + v, 0) / allRtts.length : null

    let deltaMs: number | null = null
    if (avgRtt !== null && prevAvgRtt !== null) {
      deltaMs = avgRtt - prevAvgRtt
    }
    const isJump = deltaMs !== null && deltaMs >= 30
    if (deltaMs !== null && deltaMs >= 20) {
      if (!biggestJump || deltaMs > biggestJump.deltaMs) {
        biggestJump = { ttl: hop.ttl, deltaMs }
      }
    }
    if (avgRtt !== null) {
      prevAvgRtt = avgRtt
      if (hop.reached) finalRttMs = avgRtt
    }

    const barStartPercent = minRtt !== null ? clamp((minRtt / axisMaxMs) * 100, 0, 100) : 0
    const barEndPercent = maxRtt !== null ? clamp((maxRtt / axisMaxMs) * 100, 0, 100) : 0
    const avgPercent = avgRtt !== null ? clamp((avgRtt / axisMaxMs) * 100, 0, 100) : null

    return {
      ttl: hop.ttl,
      reached: hop.reached,
      endpoints,
      isEcmp,
      allTimeout,
      minRtt,
      avgRtt,
      maxRtt,
      upperBound,
      deltaMs,
      isJump,
      barStartPercent,
      barEndPercent,
      avgPercent,
      respondedCount: probes.filter((p) => p.state === 'ok').length,
      probes,
    }
  })

  return {
    rows,
    axisMaxMs,
    hopCount: rows.length,
    reached: rows.some((row) => row.reached),
    finalRttMs,
    timeoutHops,
    ecmpHops,
    biggestJump,
  }
}
