import { expect, test } from 'bun:test'
import { buildDnsExitMap } from '../src/lib/dns-exit-map'
import { computeDnsExitModel } from '../src/lib/dns-exit-visual'
import type { LinkCheckPath } from '../src/lib/link-check'
import type { DiagnosticHop, DnsExitReport } from '../src/lib/network-diagnostics'
import { buildLinkPathStatusBars, STATUS_SLOT_COUNT } from '../src/lib/proxy-status-bars'
import { computeTracerouteVisual } from '../src/lib/traceroute-visual'

test('traceroute visual model deduplicates IPs per hop and flags ECMP and largest latency jump', () => {
  const hops: DiagnosticHop[] = [
    {
      ttl: 1,
      reached: false,
      probes: [
        { ip: '192.168.1.1', rttMs: 1.4, upperBound: false, note: null },
        { ip: '192.168.1.1', rttMs: 1.2, upperBound: false, note: null },
        { ip: '192.168.1.1', rttMs: 1.6, upperBound: false, note: null },
      ],
    },
    {
      ttl: 2,
      reached: false,
      probes: [
        { ip: null, rttMs: null, upperBound: false, note: null },
        { ip: null, rttMs: null, upperBound: false, note: null },
        { ip: null, rttMs: null, upperBound: false, note: null },
      ],
    },
    {
      ttl: 3,
      reached: false,
      probes: [
        { ip: '59.43.187.12', rttMs: 34.8, upperBound: false, note: null },
        { ip: '203.208.151.34', rttMs: 52.2, upperBound: false, note: null },
        { ip: null, rttMs: null, upperBound: false, note: null },
      ],
    },
    {
      ttl: 4,
      reached: true,
      probes: [
        { ip: '140.82.112.33', rttMs: 164.0, upperBound: false, note: null },
        { ip: '140.82.112.33', rttMs: 165.0, upperBound: false, note: null },
        { ip: '140.82.112.33', rttMs: 163.0, upperBound: false, note: null },
      ],
    },
  ]

  const model = computeTracerouteVisual(hops, false)
  expect(model.hopCount).toBe(4)
  expect(model.reached).toBe(true)
  expect(model.timeoutHops).toBe(1)
  expect(model.ecmpHops).toBe(1)
  expect(model.rows[0].endpoints).toHaveLength(1)
  expect(model.rows[0].endpoints[0].count).toBe(3)
  expect(model.rows[1].allTimeout).toBe(true)
  expect(model.rows[2].isEcmp).toBe(true)
  expect(model.rows[3].isJump).toBe(true)
  expect(model.biggestJump?.ttl).toBe(4)
  expect(model.biggestJump?.deltaMs).toBeGreaterThan(100)
})

test('DNS exit visual model computes share percentages, distinguishes roles, and highlights ECS exposure warnings', () => {
  const report: DnsExitReport = {
    provider: 'dnsleak.dev',
    scope: 'cage',
    testId: 'test01',
    expectedQueries: 6,
    observedQueries: 6,
    queries: [],
    resolvers: [
      { ip: '172.69.134.12', operator: 'Cloudflare', org: 'Cloudflare, Inc.', country: 'SG', asn: 13335, ecs: null, role: 'resolver', count: 6 },
      { ip: '74.125.19.130', operator: 'Google Public DNS', org: 'Google LLC', country: 'US', asn: 15169, ecs: '203.208.151.0/24', role: 'resolver', count: 3 },
      { ip: '185.228.168.9', operator: 'CleanBrowsing', org: 'CleanBrowsing', country: 'NL', asn: 41887, ecs: null, role: 'observer', count: 1 },
    ],
    truncated: false,
    issue: null,
  }
  const map = buildDnsExitMap(report.resolvers, new Map(), false)
  const model = computeDnsExitModel(report, map, false, 'finished')

  expect(model.primaryCount).toBe(2)
  expect(model.observerCount).toBe(1)
  expect(model.ecsCount).toBe(1)
  expect(model.badgeText).toBe('ECS Subnet Detected')
  expect(model.badgeTone).toBe('warn')
  expect(model.totalHits).toBe(10)
  expect(model.resolverBars[0].sharePercent).toBeCloseTo(60, 5)
  expect(model.resolverBars[2].isObserver).toBe(true)
})

test('link-check path status bars map ok, degraded, and failed samples accurately', () => {
  const path: LinkCheckPath = {
    id: 'mock-hk-01',
    name: 'Hong Kong 01',
    revision: 'r1',
    coreVersion: '0.3.0',
    selected: true,
    state: 'available',
    latest: null,
    count: 3,
    succeeded: 2,
    recent: [
      { time: 1_000, latencyMs: 42, error: null, event: null, failures: 0, successes: 1, unhealthy: false, networkUnavailable: false },
      { time: 2_000, latencyMs: null, error: 'Connection timed out', event: null, failures: 1, successes: 0, unhealthy: false, networkUnavailable: false },
      { time: 3_000, latencyMs: 1200, error: null, event: null, failures: 0, successes: 1, unhealthy: false, networkUnavailable: false },
    ],
  }

  const bars = buildLinkPathStatusBars(path)
  expect(bars.source).toBe('linkCheck')
  expect(bars.slots).toHaveLength(STATUS_SLOT_COUNT)
  expect(bars.slots.slice(-3).map((s) => s.state)).toEqual(['ok', 'failed', 'degraded'])
  expect(bars.summary).toContain('1 of last 3 checks failed')
})
