import { expect, test } from 'bun:test'
import { resolveCountryCode } from '../src/lib/countries'
import { buildDnsExitMap, type DnsExitResolver } from '../src/lib/dns-exit-map'
import type { IpInfo } from '../src/lib/ip-info'

const info = (overrides: Partial<IpInfo>): IpInfo => ({
  lan: false,
  country: null,
  asn: null,
  organization: null,
  network: null,
  ...overrides,
})

const resolver = (ip: string, patch: Partial<DnsExitResolver> = {}): DnsExitResolver => ({
  ip,
  operator: null,
  org: null,
  country: null,
  asn: null,
  ecs: null,
  role: 'resolver',
  count: 1,
  ...patch,
})

test('resolves online region codes and aliases and falls back to offline GeoIP when unmatched or missing', () => {
  expect(resolveCountryCode('United States')).toBe('US')
  expect(resolveCountryCode('uk')).toBe('GB')
  expect(resolveCountryCode('香港')).toBe('HK')
  expect(resolveCountryCode('Example')).toBeUndefined()

  const resolvers: DnsExitResolver[] = [
    // Valid online region: prefer the online result even if offline GeoIP reports a different country
    resolver('1.1.1.1', { country: 'Singapore', operator: 'Cloudflare', asn: 13335, count: 6 }),
    // Invalid online region text: fall back to offline GeoIP and fill in missing org and ASN
    resolver('203.119.160.15', { country: 'Example', count: 3 }),
    // Empty online region: fall back to offline GeoIP
    resolver('74.125.19.130', { country: null, org: 'Google LLC', asn: 15169, count: 2 }),
  ]
  const ipInfos = new Map<string, IpInfo | null>([
    ['1.1.1.1', info({ country: 'AU' })],
    ['203.119.160.15', info({ country: 'JP', asn: 2516, organization: 'KDDI' })],
    ['74.125.19.130', info({ country: 'US', asn: 15169, organization: 'Google LLC' })],
  ])

  const model = buildDnsExitMap(resolvers, ipInfos)

  expect(model.locatedResolvers).toBe(3)
  expect(model.unlocatedResolvers).toBe(0)
  expect(model.pendingLookups).toBe(0)
  expect(model.resolverCountries).toEqual(['SG', 'JP', 'US'])
  expect(model.regions.map((region) => region.country)).toEqual(['SG', 'JP', 'US'])
  expect(model.regions[1].resolvers[0]).toMatchObject({
    ip: '203.119.160.15',
    org: 'KDDI',
    asn: 2516,
  })
})

test('aggregates multiple exits in the same region by role and query count, distinguishing primary resolvers from observer-only regions', () => {
  const resolvers: DnsExitResolver[] = [
    resolver('185.228.168.9', { country: 'NL', role: 'observer', count: 5 }),
    resolver('74.125.19.130', { country: 'United States', role: 'observer', count: 2 }),
    resolver('8.8.8.8', { country: 'US', role: 'resolver', count: 4 }),
    resolver('9.9.9.9', { country: 'CH', role: 'unknown', count: 3 }),
  ]

  const model = buildDnsExitMap(resolvers, new Map(), false)

  expect(model.hasResolver).toBe(true)
  expect(model.hasObserver).toBe(true)
  expect(model.hasUnknown).toBe(true)
  expect(model.regions.map((region) => [region.country, region.hasResolver, region.observerOnly, region.totalCount])).toEqual([
    ['US', true, false, 6],
    ['CH', false, false, 3],
    ['NL', false, true, 5],
  ])
  expect(model.regions[0].resolvers.map((item) => item.ip)).toEqual(['8.8.8.8', '74.125.19.130'])
})

test('does not block and counts accurately when offline lookup is unsupported, pending, or returns a LAN address', () => {
  const resolvers: DnsExitResolver[] = [
    resolver('192.168.1.1', { country: null }),
    resolver('198.51.100.10', { country: 'Unknown' }),
    resolver('198.51.100.20', { country: null }),
  ]
  const ipInfos = new Map<string, IpInfo | null>([
    ['192.168.1.1', info({ lan: true })],
    ['198.51.100.10', null],
  ])

  const supported = buildDnsExitMap(resolvers, ipInfos, true)
  expect(supported.locatedResolvers).toBe(0)
  expect(supported.pendingLookups).toBe(1)
  expect(supported.unlocatedResolvers).toBe(2)
  expect(supported.focusCenter).toBeNull()

  const unsupported = buildDnsExitMap(resolvers, new Map(), false)
  expect(unsupported.pendingLookups).toBe(0)
  expect(unsupported.unlocatedResolvers).toBe(3)
})
