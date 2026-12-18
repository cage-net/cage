import { expect, test } from 'bun:test'
import type { ProxyNode } from '../src/types'
import { draftFrom, draftToProxy, emptyDraft, proxyBadges } from '../src/lib/proxies'
import { parseSettings } from '../src/lib/settings'

const uuid = '00000000-0000-0000-0000-000000000007'
const psk = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'

test('Cage Wire minimal and full configs round-trip through draft editing', () => {
  const minimal = draftToProxy({
    ...emptyDraft('cage-wire'),
    name: 'wire-minimal',
    server: 'wire.example.com',
    uuid,
    psk,
    clientFingerprint: 'chrome',
  }) as ProxyNode
  expect(minimal).toMatchObject({
    type: 'cage-wire',
    server: 'wire.example.com',
    port: 443,
    uuid,
    psk,
    fingerprint: 'chrome',
  })
  expect(minimal).not.toHaveProperty('tls')
  expect(minimal).not.toHaveProperty('tcp')
  expect(minimal).not.toHaveProperty('reuse')
  expect(minimal).not.toHaveProperty('prewarm')
  expect(minimal).not.toHaveProperty('ktls')
  expect(proxyBadges(minimal)).toEqual(['Cage Wire', 'Chunked'])
  expect(draftToProxy(draftFrom(minimal))).toEqual(minimal)

  const customized = draftToProxy({
    ...emptyDraft('cage-wire'),
    name: 'wire-custom',
    server: 'wire.example.com',
    uuid,
    psk,
    serviceId: 'edge.example.com',
    wirePath: '/sync',
    authHeader: 'x-wire-auth',
    sni: 'sni.example.com',
    alpn: 'http/1.1',
    wireSessionResumption: false,
    skipCertVerify: true,
    wireRawEscalation: false,
    wireInitialPadding: 'always',
    wireFlowTrailer: false,
    wireReuseEnabled: false,
    wirePrewarmEnabled: false,
    wireKtlsMode: 'on',
    wireKtlsPipeSizeKiB: '128',
  }) as ProxyNode
  expect(customized).toMatchObject({
    type: 'cage-wire',
    serviceId: 'edge.example.com',
    path: '/sync',
    authHeader: 'x-wire-auth',
    tls: {
      sni: 'sni.example.com',
      sessionResumption: false,
      skipCertVerify: true,
    },
    tcp: {
      rawEscalationBytes: null,
      initialPadding: 'always',
      flowTrailer: false,
    },
    reuse: { enabled: false },
    prewarm: { enabled: false },
    ktls: { enabled:true, pipeSizeKiB: 128 },
  })
  expect(proxyBadges(customized)).toEqual(['Cage Wire', 'Chunked', 'kTLS'])
  expect(draftToProxy(draftFrom(customized))).toEqual(customized)
})

test('Cage Wire ALPN omission, Raw mode, handshake path, and parameter validation', () => {
  const base = { ...emptyDraft('cage-wire'), name: 'wire', server: 'wire.example.com', uuid, psk }

  const omitAlpn = draftToProxy({ ...base, alpn: '' }) as ProxyNode
  expect(omitAlpn).toMatchObject({ type: 'cage-wire', tls: { alpn: [] } })
  expect(draftFrom(omitAlpn).alpn).toBe('')
  expect(draftToProxy(draftFrom(omitAlpn))).toEqual(omitAlpn)

  const raw = draftToProxy({
    ...base,
    wirePath: '/stream',
    authHeader: 'x-auth',
    wireTcpMode: 'raw',
  }) as ProxyNode
  expect(raw).toMatchObject({
    type: 'cage-wire',
    tcp: { mode: 'raw' },
  })
  expect(raw).toHaveProperty('path', '/stream')
  expect(raw).toHaveProperty('authHeader', 'x-auth')
  expect(proxyBadges(raw)).toEqual(['Cage Wire', 'Raw'])
  expect(draftToProxy(draftFrom(raw))).toEqual(raw)

  expect(typeof draftToProxy({ ...base, alpn: 'h2' })).toBe('string')
  expect(typeof draftToProxy({ ...base, wirePath: 'no-slash' })).toBe('string')
  expect(typeof draftToProxy({ ...base, authHeader: 'bad:header' })).toBe('string')
  expect(typeof draftToProxy({ ...base, wireRawEscalationBytes: '0' })).toBe('string')
  expect(typeof draftToProxy({ ...base, wireKtlsMode: 'on', wireKtlsPipeSizeKiB: '2' })).toBe('string')
  expect(typeof draftToProxy({ ...base, wireKtlsMode: 'on', wireKtlsPipeSizeKiB: '513' })).toBe('string')
})

test('Cage Wire preserves nested tls.fingerprint loaded from settings', () => {
  const raw: ProxyNode = {
    type: 'cage-wire',
    name: 'imported-wire',
    tags: [],
    server: 'wire.example.com',
    port: 443,
    uuid,
    psk,
    tls: { fingerprint: 'chrome', sni: 'wire.example.com' },
    prewarm: { enabled: true, minIdle: 3, maxIdle: 6 },
    openTimeoutSecs: 15,
    recycleConfirmTimeoutSecs: 8,
  }
  const parsed = parseSettings({ proxies: [raw] })
  expect(parsed.proxies).toHaveLength(1)
  const draft = draftFrom(parsed.proxies[0])
  expect(draft.clientFingerprint).toBe('chrome')
  const saved = draftToProxy(draft) as ProxyNode
  expect(saved).toMatchObject({
    type: 'cage-wire',
    fingerprint: 'chrome',
    tls: { sni: 'wire.example.com' },
    prewarm: { enabled: true, minIdle: 3, maxIdle: 6 },
    openTimeoutSecs: 15,
    recycleConfirmTimeoutSecs: 8,
  })
  if (saved.type !== 'cage-wire') throw new Error('unexpected proxy type')
  expect(saved.tls).not.toHaveProperty('fingerprint')
})
