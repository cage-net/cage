import { expect, test } from 'bun:test'
import type { VlessProxy } from '../src/types'
import { draftFrom, draftToProxy, emptyDraft } from '../src/lib/proxies'

test('Vision survives editing and cloning a VLESS proxy', () => {
  const draft = { ...emptyDraft('vless'), name: 'Vision', server: 'localhost', flow: 'xtls-rprx-vision' as const }
  const proxy = draftToProxy(draft) as VlessProxy
  expect(proxy.flow).toBe('xtls-rprx-vision')
  expect(draftToProxy(draftFrom(proxy))).toEqual(proxy)
  expect((draftToProxy({ ...draftFrom(proxy), name: 'Clone' }) as VlessProxy).flow).toBe(proxy.flow)
  expect((draftToProxy({ ...draft, flow: '' }) as VlessProxy).flow).toBeUndefined()
})

test('Vision requires TCP and TLS', () => {
  const draft = { ...emptyDraft('vless'), name: 'Vision', server: 'localhost', flow: 'xtls-rprx-vision' as const }
  expect(typeof draftToProxy({ ...draft, tls: false })).toBe('string')
  expect(typeof draftToProxy({ ...draft, network: 'ws' })).toBe('string')
  expect(typeof draftToProxy({ ...draft, network: 'grpc' })).toBe('string')
})

test('Trojan editing keeps its TLS settings without Vision flow', () => {
  const proxy = draftToProxy({ ...emptyDraft('trojan'), name: 'Trojan', server: 'localhost', password: 'test-password' })
  if (typeof proxy === 'string') throw new Error(proxy)
  const draft = draftFrom(proxy)
  expect(draft.tls).toBe(true)
  expect(draft.flow).toBe('')
  expect(draftToProxy(draft)).toEqual(proxy)
})


test('VLESS prewarm settings survive editing and cloning', () => {
  const prewarm = { capacity: 2, maxIdleMs: 1500, activeMs: 3000, connectTimeoutMs: 1000 }
  const proxy = draftToProxy({ ...emptyDraft('vless'), name: 'VLESS', server: 'localhost', prewarm }) as VlessProxy
  expect(draftToProxy(draftFrom(proxy))).toEqual(proxy)
  expect((draftToProxy({ ...draftFrom(proxy), name: 'Clone' }) as VlessProxy).prewarm).toEqual(prewarm)
  expect(typeof draftToProxy({ ...draftFrom(proxy), tls: false })).toBe('string')
  expect(typeof draftToProxy({ ...draftFrom(proxy), network: 'ws' })).toBe('string')
  expect(typeof draftToProxy({ ...draftFrom(proxy), network: 'grpc' })).toBe('string')
})
