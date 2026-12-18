import { expect, test } from 'bun:test'
import { draftFrom, draftToProxy, emptyDraft } from '../src/lib/proxies'
import type { ProxyNode, ProxyType } from '../src/types'

for (const type of ['socks5', 'tuic', 'vless'] as ProxyType[]) {
  test(`${type} editing and cloning preserve upstream dialer and clear reference when switched to direct`, () => {
    const proxy = draftToProxy({ ...emptyDraft(type), name: 'Exit', server: 'localhost', dialer: 'Entry' }) as ProxyNode
    const draft = draftFrom(proxy)
    expect(draft.dialer).toBe('Entry')
    expect((draftToProxy({ ...draft, name: 'Copy' }) as ProxyNode).dialer).toBe('Entry')
    expect(JSON.parse(JSON.stringify(draftToProxy({ ...draft, dialer: 'DIRECT' })))).not.toHaveProperty('dialer')
    const { dialer: _dialer, ...legacy } = proxy
    expect(draftFrom(legacy).dialer).toBe('DIRECT')
  })
}

test('gRPC editing preserves service name and clears transport-specific params when switching transport', () => {
  const proxy = draftToProxy({ ...emptyDraft('vless'), name: 'Exit', server: 'localhost', network: 'grpc', grpcServiceName: 'proxy', wsPath: '/old', wsHost: 'old.example' }) as ProxyNode
  expect(proxy.type).toBe('vless')
  expect(draftFrom(proxy).grpcServiceName).toBe('proxy')
  expect(draftToProxy(draftFrom(proxy))).toEqual(proxy)
  expect(JSON.parse(JSON.stringify(proxy))).toMatchObject({ network: 'grpc', grpcServiceName: 'proxy', wsPath: '/' })
  expect(JSON.parse(JSON.stringify(proxy))).not.toHaveProperty('wsHost')
  const tcp = draftToProxy({ ...draftFrom(proxy), network: 'tcp' })
  expect(JSON.parse(JSON.stringify(tcp))).not.toHaveProperty('grpcServiceName')
})
