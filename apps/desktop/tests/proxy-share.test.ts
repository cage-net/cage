import { expect, test } from 'bun:test'
import type { ProxyNode } from '../src/types'
import { proxyToForm } from '../src/lib/config-document'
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

test('URI imports supply an empty tag list when v1 omits it and preserve existing tags', () => {
  const raw = 'socks5://127.0.0.1:1080'
  const node = { name: 'Demo', type: 'socks5', server: '127.0.0.1', port: 1080 }
  const { proxies } = prepareImportedProxies([
    { line: 1, raw, proxy: proxyToForm(node) },
    { line: 2, raw, proxy: proxyToForm({ ...node, tags: ['EU'] }) },
  ], [])
  expect(proxies.map(proxy => proxy.tags)).toEqual([[], ['EU']])
})

test('URI preview assigns distinct UUIDs on HTTP pages without randomUUID', () => {
  const original = Object.getOwnPropertyDescriptor(crypto, 'randomUUID')
  Object.defineProperty(crypto, 'randomUUID', { configurable: true, value: undefined })
  try {
    const items = [1, 2].map(line => ({ line, raw: 'socks5://...', proxy: sample('Demo') }))
    const { proxies } = prepareImportedProxies(items, [])
    expect(proxies.map(p => p.name)).toEqual(['Demo', 'Demo 2'])
    expect(proxies[0].id).not.toBe(proxies[1].id)
    for (const proxy of proxies) {
      expect(proxy.id).toMatch(/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/)
    }
  } finally {
    if (original) Object.defineProperty(crypto, 'randomUUID', original)
    else Reflect.deleteProperty(crypto, 'randomUUID')
  }
})

test('isQrTooLong checks the QR code limit by UTF-8 byte length', () => {
  expect(isQrTooLong('vless://a')).toBe(false)
  expect(isQrTooLong('a'.repeat(MAX_QR_BYTES))).toBe(false)
  expect(isQrTooLong('a'.repeat(MAX_QR_BYTES + 1))).toBe(true)
  expect(isQrTooLong('中'.repeat(700))).toBe(true)
})
