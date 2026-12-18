import { expect, test } from 'bun:test'
import { currentRecord, loadMeasurements, outboundFingerprint, saveMeasurements } from '../src/lib/measurements'
import type { ProxyNode } from '../src/types'

const node = (name: string, extra: Partial<ProxyNode> = {}) =>
  ({ name, type: 'socks5', tags: [], server: 'localhost', port: 1080, ...extra }) as ProxyNode

function memory() {
  const items = new Map<string, string>()
  return { getItem: (key: string) => items.get(key) ?? null, setItem: (key: string, value: string) => { items.set(key, value) } }
}

test('fingerprint ignores country and changes when proxy or dialer parameters change', () => {
  const nodes = [node('A', { dialer: 'b' }), node('B')]
  const base = outboundFingerprint(nodes, 'A')
  expect(outboundFingerprint([node('A', { dialer: 'b', country: 'JP' }), node('B', { country: 'HK' })], 'A')).toBe(base)
  expect(outboundFingerprint([node('A', { dialer: 'b' }), node('B', { port: 1081 })], 'A')).not.toBe(base)
  expect(outboundFingerprint([node('A', { dialer: 'b', port: 1081 }), node('B')], 'A')).not.toBe(base)
  expect(outboundFingerprint([node('A', { dialer: 'B' }), node('B', { dialer: 'a' })], 'A')).toBeString()
})

test('uses only records with matching fingerprints and prunes deleted outbounds on save', () => {
  const storage = memory()
  const nodes = [node('A'), node('B')]
  const result = { name: 'A', latencyMs: 20, error: null }
  const saved = saveMeasurements(() => ({ latency: {
    A: { fingerprint: outboundFingerprint(nodes, 'A'), testedAt: 1, result },
    C: { fingerprint: '[]', testedAt: 1, result: { ...result, name: 'C' } },
  }, speed: {} }), ['A', 'B'], storage)
  expect(Object.keys(saved.latency)).toEqual(['A'])
  expect(loadMeasurements(storage)).toEqual(saved)
  expect(currentRecord(saved.latency, nodes, 'A')?.result).toEqual(result)
  expect(currentRecord(saved.latency, [node('A', { port: 1081 })], 'A')).toBeUndefined()
})

test('ignores corrupted storage contents', () => {
  const storage = memory()
  storage.setItem('proxy-measurements', '{')
  expect(loadMeasurements(storage)).toEqual({ latency: {}, speed: {} })
  storage.setItem('proxy-measurements', JSON.stringify({ latency: { A: { testedAt: 'x' }, B: null } }))
  expect(loadMeasurements(storage)).toEqual({ latency: {}, speed: {} })
})
