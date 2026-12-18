import { expect, test } from 'bun:test'
import type { PathMtuReport } from '../src/lib/network-diagnostics'
import { computeRulerModel, selectTicks } from '../src/lib/path-mtu-visual'

const baseReport = (overrides: Partial<PathMtuReport> = {}): PathMtuReport => ({
  minMtu: 68,
  maxMtu: 1500,
  headerBytes: 28,
  currentMtu: null,
  mtu: null,
  payloadBytes: null,
  reportedMtu: null,
  limitingRouter: null,
  limit: null,
  outcome: null,
  probes: [],
  ...overrides,
})

test('focuses typical high-range IPv4 convergence on 1200–1500 and joins pass and rejected regions at the converged MTU', () => {
  const model = computeRulerModel(
    baseReport({
      mtu: 1420,
      payloadBytes: 1392,
      reportedMtu: 1420,
      limitingRouter: '202.97.33.10',
      limit: 'routerTooBig',
      outcome: 'found',
      probes: [
        { sequence: 1, mtu: 1500, payloadBytes: 1472, attempts: 1, address: '202.97.33.10', rttMs: 9.2, outcome: 'packetTooBig', reportedMtu: 1420, error: null },
        { sequence: 2, mtu: 1420, payloadBytes: 1392, attempts: 1, address: '140.82.112.33', rttMs: 24.1, outcome: 'succeeded', reportedMtu: null, error: null },
      ],
    }),
    false,
  )
  expect(model.viewMin).toBe(1200)
  expect(model.viewMax).toBe(1500)
  expect(model.passPercent).toBeCloseTo(((1420 - 1200) / 300) * 100, 4)
  expect(model.rejectedStartPercent).toBeCloseTo(model.passPercent, 4)
  expect(model.rejectedTone).toBe('limit')
  expect(model.suggestedMss).toBe(1380)
  expect(model.segments.map((s) => [s.key, s.bytes])).toEqual([
    ['ip', 20],
    ['icmp', 8],
    ['payload', 1392],
    ['headroom', 80],
  ])
})

test('expands to the full lower bound when blackhole binary search probes 68 B, preserving all markers and failure tone', () => {
  const model = computeRulerModel(
    baseReport({
      mtu: 1400,
      payloadBytes: 1372,
      limit: 'blackhole',
      outcome: 'found',
      probes: [
        { sequence: 1, mtu: 1500, payloadBytes: 1472, attempts: 2, address: null, rttMs: null, outcome: 'timeout', reportedMtu: null, error: null },
        { sequence: 2, mtu: 68, payloadBytes: 40, attempts: 1, address: '1.1.1.1', rttMs: 12, outcome: 'succeeded', reportedMtu: null, error: null },
        { sequence: 3, mtu: 1400, payloadBytes: 1372, attempts: 1, address: '1.1.1.1', rttMs: 14, outcome: 'succeeded', reportedMtu: null, error: null },
      ],
    }),
    false,
  )
  expect(model.viewMin).toBe(68)
  expect(model.viewMax).toBe(1500)
  expect(model.markers).toHaveLength(3)
  expect(model.markers[1].percent).toBe(0)
  expect(model.rejectedTone).toBe('fail')
})

test('maintains minimum tick spacing across any range and prioritizes the converged MTU value', () => {
  for (const [min, max, matched] of [
    [1200, 1500, 1492],
    [1280, 1500, 1420],
    [68, 1500, 1400],
    [68, 9000, 1500],
  ] as const) {
    const ticks = selectTicks(min, max, matched)
    expect(ticks.some((t) => t.mtu === matched && t.emphasized)).toBe(true)
    for (let i = 1; i < ticks.length; i++) {
      expect(ticks[i].percent - ticks[i - 1].percent).toBeGreaterThanOrEqual(9 - 1e-6)
    }
  }
})

test('produces no headroom segment when IPv6 reaches the upper MTU bound directly', () => {
  const model = computeRulerModel(
    baseReport({
      minMtu: 1280,
      maxMtu: 1500,
      headerBytes: 48,
      mtu: 1500,
      payloadBytes: 1452,
      limit: 'reachedMax',
      outcome: 'found',
      probes: [
        { sequence: 1, mtu: 1500, payloadBytes: 1452, attempts: 1, address: '2606:4700:4700::1111', rttMs: 16, outcome: 'succeeded', reportedMtu: null, error: null },
      ],
    }),
    false,
  )
  expect(model.passPercent).toBe(100)
  expect(model.rejectedStartPercent).toBe(100)
  expect(model.suggestedMss).toBe(1440)
  expect(model.segments.map((s) => [s.key, s.bytes])).toEqual([
    ['ip', 40],
    ['icmp', 8],
    ['payload', 1452],
  ])
})
