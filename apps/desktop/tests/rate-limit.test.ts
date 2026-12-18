import { expect, test } from 'bun:test'
import { draftFrom, draftToProxy, emptyDraft } from '../src/lib/proxies'
import { parseSettings, toEngineConfig } from '../src/lib/settings'
import type { ProxyNode } from '../src/types'

const node: ProxyNode = { name: 'Node', type: 'socks5', server: 'test.invalid', port: 1080, tags: [] }

test('edits proxy rate limits in Mbps in forms and persists them as bytes per second', () => {
  const draft = draftFrom({ ...node, rateLimit: { upload: 1250000, download: 312500 } })
  expect(draft.uploadLimit).toBe('10')
  expect(draft.downloadLimit).toBe('2.5')
  expect(draftToProxy(draft)).toEqual({ ...node, rateLimit: { upload: 1250000, download: 312500 } })
  expect((draftToProxy({ ...draft, uploadLimit: '' }) as ProxyNode).rateLimit).toEqual({ download: 312500 })
  expect((draftToProxy({ ...draft, uploadLimit: '', downloadLimit: '' }) as ProxyNode).rateLimit).toBeUndefined()
})

test('preserves arbitrary integer byte rates across unit conversion and treats 0 as unlimited', () => {
  for (const upload of [1, 37, 123456789, Number.MAX_SAFE_INTEGER]) {
    const draft = draftFrom({ ...node, rateLimit: { upload, download: 0 } })
    const saved = draftToProxy(draft) as ProxyNode
    expect(saved.rateLimit?.upload).toBe(upload)
    expect(saved.rateLimit?.download).toBeUndefined()
  }
  expect(emptyDraft().uploadLimit).toBe('')
})

test('rejects invalid rate limit values', () => {
  for (const value of ['0', '-1', 'NaN', 'Infinity', 'abc', '0.00000001', '1e100']) {
    for (const key of ['uploadLimit', 'downloadLimit']) {
      expect(typeof draftToProxy({ ...draftFrom(node), [key]: value })).toBe('string')
    }
  }
})

test('preserves rate limit settings through config parsing and engine serialization', () => {
  const limited = { ...node, rateLimit: { download: 500000 } }
  expect(toEngineConfig(parseSettings({ proxies: [limited] })).proxies).toEqual([limited])
})

test('preserves unit-suffixed rate limit strings verbatim in draft round-trips', () => {
  const limited = { ...node, rateLimit: { upload: '800 kbps', download: '0mbps' } }
  expect(draftToProxy(draftFrom(limited))).toEqual(limited)
})
