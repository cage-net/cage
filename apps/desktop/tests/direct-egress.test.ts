import { expect, test } from 'bun:test'
import { pickEgressCountry } from '../src/lib/direct-egress'
import type { EgressReport, EgressStack } from '../src/lib/network-diagnostics'

const stack = (overrides: Partial<EgressStack>): EgressStack => ({
  family: 'ipv4',
  status: 'ok',
  publicIp: '202.97.33.10',
  localIp: '192.168.1.105',
  interface: 'en0',
  service: 'Wi-Fi',
  country: 'CN',
  region: 'Shanghai',
  city: 'Shanghai',
  asn: 4134,
  organization: 'Chinanet',
  network: '202.97.0.0/16',
  serverLocation: 'Hong Kong · HKG',
  provider: 'speed.cloudflare.com',
  latencyMs: 32,
  error: null,
  ...overrides,
})

test('pickEgressCountry prefers a valid IPv4 egress country and falls back to IPv6', () => {
  const base: EgressReport = {
    mode: 'local',
    local: null,
    ipv4: stack({ country: 'cn' }),
    ipv6: stack({ family: 'ipv6', country: 'JP' }),
    lookup: null,
    networkIdentity: 'net-a',
  }
  expect(pickEgressCountry(base)).toBe('CN')
  expect(pickEgressCountry({ ...base, ipv4: stack({ status: 'failed', country: 'US' }) })).toBe('JP')
  expect(pickEgressCountry({ ...base, ipv4: stack({ country: 'ZZ' }), ipv6: stack({ family: 'ipv6', country: 'SG' }) })).toBe('SG')
  expect(pickEgressCountry({ ...base, mode: 'lookup' })).toBeUndefined()
  expect(pickEgressCountry(null)).toBeUndefined()
})
