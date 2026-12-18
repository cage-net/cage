import { expect, test } from 'bun:test'
import type { ProxyNode } from '../src/types'
import { draftFrom, draftToProxy, emptyDraft, rateBytes } from '../src/lib/proxies'

test('Cage Cable direct and CDN configs round-trip through draft editing', () => {
  const uuid = '00000000-0000-0000-0000-000000000007'
  const psk = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
  const direct = draftToProxy({
    ...emptyDraft('cage-cable'),
    name: 'cable-direct',
    server: 'edge.example.com',
    uuid,
    psk,
    clientFingerprint: 'chrome',
    quicVersion: 'v2',
  }) as ProxyNode
  expect(direct).toMatchObject({
    type: 'cage-cable',
    congestionController: 'taut',
    access: 'direct',
    carrier: 'auto',
    uuid,
    psk,
    fingerprint: 'chrome',
    quicVersion: 'v2',
  })
  expect(direct).not.toHaveProperty('h3Datagram', false)
  expect(draftToProxy(draftFrom(direct))).toEqual(direct)

  const cdn = draftToProxy({
    ...emptyDraft('cage-cable'),
    name: 'cable-cdn',
    server: 'cdn.example.com',
    uuid,
    psk,
    cableAccess: 'cdn',
    cableCarrier: 'ws',
    serviceId: 'origin.example.com',
    cablePath: '/api.v1.SyncService/Stream',
    authHeader: 'authorization',
    h3Datagram: false,
  }) as ProxyNode
  expect(cdn).toMatchObject({
    type: 'cage-cable',
    access: 'cdn',
    carrier: 'ws',
    serviceId: 'origin.example.com',
    path: '/api.v1.SyncService/Stream',
    authHeader: 'authorization',
    h3Datagram: false,
  })
  expect(draftToProxy(draftFrom(cdn))).toEqual(cdn)
})

test('Cable defaults to Taut and preserves omitted imports and explicit CUBIC', () => {
  expect(emptyDraft('tuic').congestionController).toBe('')
  const base = { ...emptyDraft('cage-cable'), name: 'cable', server: 'example.com', uuid: 'u', psk: 'p' }
  const saved = draftToProxy(base) as ProxyNode
  expect(saved).toMatchObject({ type: 'cage-cable', congestionController: 'taut' })
  expect(draftFrom({ ...saved, congestionController: undefined } as unknown as ProxyNode).congestionController).toBe('taut')
  const explicit = draftToProxy({ ...base, congestionController: 'cubic' }) as ProxyNode
  expect(draftToProxy(draftFrom(explicit))).toMatchObject({ congestionController: 'cubic' })
})

const minimal = {
  name: 'TUIC Node', type: 'tuic' as const, server: 'example.com', port: 443,
  uuid: 'f81c4f7a-3b5d-4e9a-8c21-0abcdef01234', password: 'secret',
  alpn: ['h3'], skipCertVerify: false, congestionController: 'cubic' as const,
}

test('nominal bandwidth accepts byte counts and suffixed units and edits as Mbps in the form', () => {
  for (const [rate, bytes] of [['10mbps', 1_250_000], ['1.5 Gbps', 187_500_000], ['800KBPS', 100_000], [1000, 1000]] as const) expect(rateBytes(rate)).toBe(bytes)
  for (const rate of ['10', '10mb/s', 'mbps', '1.2.3mbps', -1]) expect(rateBytes(rate)).toBeNaN()

  const node = { ...minimal, tags: [], bandwidth: '100mbps' } as ProxyNode
  const draft = draftFrom(node)
  expect([draft.uploadBandwidth, draft.downloadBandwidth]).toEqual(['100', '100'])
  expect((draftToProxy(draft) as ProxyNode).bandwidth).toBe('100mbps')
  const split = draftFrom({ ...node, bandwidth: { upload: '10mbps', download: 125_000_000 } })
  expect((draftToProxy(split) as ProxyNode).bandwidth).toEqual({ upload: '10mbps', download: '1000mbps' })
  expect(typeof draftToProxy({ ...draft, downloadBandwidth: 'fast' })).toBe('string')
})
