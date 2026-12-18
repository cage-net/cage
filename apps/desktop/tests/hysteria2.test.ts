import { expect, test } from 'bun:test'
import { draftFrom, draftToProxy, emptyDraft } from '../src/lib/proxies'
import type { Hysteria2Proxy } from '../src/types'

test('Hysteria2 round-trips authentication, TLS, and obfuscation password through draft editing', () => {
  const node: Hysteria2Proxy = {
    type: 'hysteria2', name: 'Hong Kong', tags: ['Backup'], server: 'hy.example', port: 443,
    password: 'user:secret', sni: 'tls.example', skipCertVerify: true, obfsPassword: ' key with spaces ', dialer: 'Exit',
  }
  expect(draftToProxy(draftFrom(node))).toEqual(node)
  const draft = { ...emptyDraft('hysteria2'), name: 'Node', server: 'hy.example', password: 'secret' }
  const saved = draftToProxy(draft) as Hysteria2Proxy
  expect(saved.port).toBe(443)
  expect(saved.obfsPassword).toBeUndefined()
  expect(typeof draftToProxy({ ...draft, password: '' })).toBe('string')
  expect(typeof draftToProxy({ ...draft, obfsPassword: 'abc' })).toBe('string')
})

test('Hysteria2 port hopping preserves port ranges and hop interval while omitting interval for a single port', () => {
  const node: Hysteria2Proxy = {
    type: 'hysteria2', name: 'Hopping', tags: [], server: 'hy.example', port: '443,20000-50000', hopInterval: 15,
    password: 'secret', skipCertVerify: false,
  }
  expect(draftToProxy(draftFrom(node))).toEqual(node)
  const draft = { ...emptyDraft('hysteria2'), name: 'Node', server: 'hy.example', password: 'secret' }
  expect((draftToProxy({ ...draft, port: '20000 - 50000，443' }) as Hysteria2Proxy).port).toBe('20000-50000,443')
  expect((draftToProxy({ ...draft, port: '443', hopInterval: '15' }) as Hysteria2Proxy).hopInterval).toBeUndefined()
  expect(typeof draftToProxy({ ...draft, port: '20000-50000', hopInterval: '4' })).toBe('string')
  expect(typeof draftToProxy({ ...draft, port: 'abc' })).toBe('string')
})
