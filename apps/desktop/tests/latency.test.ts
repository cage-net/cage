import { expect, test } from 'bun:test'
import { fillProxyCountries, latencyProxies } from '../src/lib/latency'
import type { ProxyNode } from '../src/types'

const node = (name: string, country?: string): ProxyNode => ({ name, country, type: 'socks5', tags: [], server: 'localhost', port: 1080 })

test('fills country only for proxies without one and preserves existing countries and other fields', () => {
  const proxies = [node('A'), node('B', 'HK'), node('C')]
  const result = fillProxyCountries(proxies, [
    { name: 'A', latencyMs: 20, country: 'jp', error: null },
    { name: 'B', latencyMs: 20, country: 'US', error: null },
    { name: 'C', latencyMs: 20, country: 'XX', error: null },
  ])!
  expect(result[0]).toEqual({ ...proxies[0], country: 'JP' })
  expect(result[1]).toBe(proxies[1])
  expect(result[2]).toBe(proxies[2])
  expect(proxies[0].country).toBeUndefined()
  expect(latencyProxies(result)).toEqual(latencyProxies(proxies))
  expect(latencyProxies([{ ...result[0], port: 1081 }])).not.toEqual(latencyProxies([proxies[0]]))
})

test('skips config writes when country is invalid, probe failed, name mismatches, or all countries are already set', () => {
  for (const country of [undefined, null, 'XX', 'T1', 'XYZ']) {
    expect(fillProxyCountries([node('A')], [{ name: 'A', latencyMs: 20, error: null, country }])).toBeNull()
  }
  expect(fillProxyCountries([node('A')], [{ name: 'A', latencyMs: null, error: 'check failed', country: 'JP' }])).toBeNull()
  expect(fillProxyCountries([node('A')], [{ name: 'B', latencyMs: 20, error: null, country: 'JP' }])).toBeNull()
  expect(fillProxyCountries([node('A', 'HK')], [{ name: 'A', latencyMs: 20, error: null, country: 'JP' }])).toBeNull()
})
