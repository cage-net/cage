import { expect, test } from 'bun:test'
import type { IpInfo } from '../src/lib/ip-info'
import type { DiagnosticHop } from '../src/lib/network-diagnostics'
import { countryCenter } from '../src/lib/route-map'
import { buildTracerouteMap, formatHopRanges, optimalCenter } from '../src/lib/traceroute-map'

const info = (overrides: Partial<IpInfo>): IpInfo => ({
  lan: false,
  country: null,
  asn: null,
  organization: null,
  network: null,
  ...overrides,
})

const hop = (ttl: number, ips: Array<string | null>, reached = false): DiagnosticHop => ({
  ttl,
  reached,
  probes: ips.map((ip, index) => ({
    ip,
    rttMs: ip ? 10 + ttl * 5 + index : null,
    upperBound: false,
    note: null,
  })),
})

test('merges consecutive hops in the same region, filters LAN and timed-out hops, and marks path gaps with dashed lines', () => {
  const hops: DiagnosticHop[] = [
    hop(1, ['192.168.1.1', '192.168.1.1', '192.168.1.1']),
    hop(2, ['202.97.1.1', '202.97.1.1', '202.97.1.1']),
    hop(3, ['202.97.2.2', '202.97.2.2', null]),
    hop(4, [null, null, null]),
    hop(5, ['203.0.113.10', '203.0.113.10', '203.0.113.10']),
    hop(6, ['1.1.1.1', '1.1.1.1', '1.1.1.1'], true),
  ]
  const ipInfos = new Map<string, IpInfo | null>([
    ['192.168.1.1', info({ lan: true })],
    ['202.97.1.1', info({ country: 'CN', asn: 4134, organization: 'Chinanet' })],
    ['202.97.2.2', info({ country: 'CN', asn: 4134, organization: 'Chinanet' })],
    ['203.0.113.10', info({ country: 'JP', asn: 2914, organization: 'NTT' })],
    ['1.1.1.1', info({ country: 'US', asn: 13335, organization: 'Cloudflare' })],
  ])

  const model = buildTracerouteMap(hops, ipInfos, '1.1.1.1')

  expect(model.lanHops).toBe(1)
  expect(model.timeoutHops).toBe(1)
  expect(model.locatedHops).toBe(4)
  expect(model.unknownHops).toBe(0)
  expect(model.hasReached).toBe(true)
  expect(model.hasGap).toBe(true)

  expect(model.regions.map((r) => [r.country, r.confirmedTtls, r.reached])).toEqual([
    ['CN', [2, 3], false],
    ['JP', [5], false],
    ['US', [6], true],
  ])
  expect(model.regions[0].ips.map((item) => item.ip)).toEqual(['202.97.1.1', '202.97.2.2'])
  expect(formatHopRanges(model.regions[0].ttls)).toBe('#2–3')

  // Leading LAN hops do not create a dashed prefix; CN -> JP crosses timed-out hop 4 (dashed), while JP -> US is contiguous (solid).
  expect(model.segments.map((s) => [s.from, s.to, s.dashed])).toEqual([
    ['CN', 'JP', true],
    ['JP', 'US', false],
  ])
})

test('marks multi-region hops at the same TTL as candidates only without chaining or guessing branch edges', () => {
  const hops: DiagnosticHop[] = [
    hop(1, ['202.97.1.1', '202.97.1.1', '202.97.1.1']),
    hop(2, ['59.43.1.1', '203.208.1.1', null]),
    hop(3, ['142.250.66.78', '142.250.66.78', '142.250.66.78'], true),
  ]
  const ipInfos = new Map<string, IpInfo | null>([
    ['202.97.1.1', info({ country: 'CN' })],
    ['59.43.1.1', info({ country: 'HK' })],
    ['203.208.1.1', info({ country: 'SG' })],
    ['142.250.66.78', info({ country: 'US' })],
  ])

  const model = buildTracerouteMap(hops, ipInfos, '142.250.66.78')

  expect(model.hasCandidate).toBe(true)
  expect(model.hopRegions.get(2)).toEqual(['HK', 'SG'])

  const hk = model.regions.find((r) => r.country === 'HK')!
  const sg = model.regions.find((r) => r.country === 'SG')!
  expect(hk.candidateOnly).toBe(true)
  expect(hk.candidateTtls).toEqual([2])
  expect(sg.candidateOnly).toBe(true)
  expect(sg.candidateTtls).toEqual([2])

  // Must not fabricate unverified edges like HK->SG, CN->HK, or HK->US; confirmed nodes spanning the branch use a dashed gap segment.
  expect(model.segments.map((s) => [s.from, s.to, s.dashed])).toEqual([
    ['CN', 'US', true],
  ])
})

test('reverses return arc curvature when traversing the same region pair back and forth, and marks skipped TTLs as dashed gaps', () => {
  const hops: DiagnosticHop[] = [
    hop(1, ['202.97.1.1']),
    hop(2, ['203.0.113.10']),
    hop(3, ['202.97.2.2']),
    hop(5, ['142.250.66.78'], true),
  ]
  const ipInfos = new Map<string, IpInfo | null>([
    ['202.97.1.1', info({ country: 'CN' })],
    ['203.0.113.10', info({ country: 'JP' })],
    ['202.97.2.2', info({ country: 'CN' })],
    ['142.250.66.78', info({ country: 'US' })],
  ])

  const model = buildTracerouteMap(hops, ipInfos, '142.250.66.78')

  expect(formatHopRanges(model.regions[0].ttls)).toBe('#1, #3')
  expect(model.segments.map((s) => [s.from, s.to, s.dashed, s.curveSign])).toEqual([
    ['CN', 'JP', false, 1],
    ['JP', 'CN', false, -1],
    ['CN', 'US', true, 1],
  ])
})

test('handles missing or failed geolocation lookups without throwing and distinguishes pending from unknown hops', () => {
  const hops: DiagnosticHop[] = [
    hop(1, ['198.51.100.1']),
    hop(2, ['198.51.100.2']),
  ]
  const ipInfos = new Map<string, IpInfo | null>([
    ['198.51.100.1', null],
  ])

  const model = buildTracerouteMap(hops, ipInfos)
  expect(model.regions).toHaveLength(0)
  expect(model.segments).toHaveLength(0)
  expect(model.focusCenter).toBeNull()
  expect(model.pendingLookups).toBe(1)
  expect(model.unknownHops).toBe(2)
})

test('computes center longitude for trans-Pacific paths without splitting across canvas edges', () => {
  const cn = countryCenter('CN')!
  const jp = countryCenter('JP')!
  const us = countryCenter('US')!
  const center = optimalCenter([cn, jp, us])!

  expect(Math.abs(center[0])).toBeGreaterThan(150)
})
