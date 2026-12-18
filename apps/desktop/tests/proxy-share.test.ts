import { expect, test } from 'bun:test'
import type { ProxyNode } from '../src/types'
import {
  collectOutboundNames,
  isQrTooLong,
  MAX_QR_BYTES,
  prepareImportedProxies,
  resolveUniqueProxyName,
} from '../src/lib/proxy-share'

const sample = (name: string): ProxyNode => ({
  name,
  tags: [],
  type: 'socks5',
  server: '127.0.0.1',
  port: 1080,
})

test('resolveUniqueProxyName avoids existing nodes, case-insensitive duplicates, reserved policies, and tag prefixes', () => {
  const taken = new Set(['hk-01'])
  expect(resolveUniqueProxyName('HK-01', taken)).toBe('HK-01 2')
  expect(resolveUniqueProxyName('HK-01', taken)).toBe('HK-01 3')
  expect(resolveUniqueProxyName('DIRECT', taken)).toBe('DIRECT 2')
  expect(resolveUniqueProxyName('tag:vip', taken)).toBe('Node tag:vip')
  expect(resolveUniqueProxyName('tag:vip', taken)).toBe('Node tag:vip 2')
  const longBase = '节'.repeat(64)
  const uniqueLong = resolveUniqueProxyName(longBase, new Set([longBase.toLowerCase()]))
  expect(Array.from(uniqueLong).length).toBeLessThanOrEqual(64)
  expect(uniqueLong.endsWith(' 2')).toBe(true)
})

test('prepareImportedProxies assigns fresh IDs, collects invalid lines, and deduplicates across all outbound names', () => {
  const existing = collectOutboundNames({
    proxies: [sample('Relay')],
    endpoints: [{ id: 'e1', name: 'WARP', type: 'warp', acceptTerms: true }],
    proxyGroups: [{ name: 'Auto', type: 'select', source: 'manual', members: ['Relay'] }],
  })
  const result = prepareImportedProxies(
    [
      { line: 1, raw: 'socks5://...', proxy: sample('relay') },
      { line: 2, raw: 'bad', error: 'Link is missing a protocol prefix' },
      { line: 3, raw: 'socks5://...', proxy: sample('warp') },
      { line: 4, raw: 'socks5://...', proxy: sample('Auto') },
    ],
    existing,
  )
  expect(result.renamedCount).toBe(3)
  expect(result.proxies.map((item) => item.name)).toEqual(['relay 2', 'warp 2', 'Auto 2'])
  expect(result.proxies.every((item) => typeof item.id === 'string' && item.id.length > 0)).toBe(true)
  expect(result.errors.map(({ line }) => line)).toEqual([2])
})

test('isQrTooLong checks the QR code limit by UTF-8 byte length', () => {
  expect(isQrTooLong('vless://a')).toBe(false)
  expect(isQrTooLong('a'.repeat(MAX_QR_BYTES))).toBe(false)
  expect(isQrTooLong('a'.repeat(MAX_QR_BYTES + 1))).toBe(true)
  expect(isQrTooLong('中'.repeat(700))).toBe(true)
})
