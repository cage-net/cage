import { expect, test } from 'bun:test'
import { draftFrom, draftToProxy, emptyDraft } from '../src/lib/proxies'
import { parseSettings, toEngineConfig } from '../src/lib/settings'
import type { WarpL4Proxy } from '../src/types'

test('imports WARP L4 as a proxy, preserves rules, groups, and dialer, and fills default endpoint', () => {
  const settings = parseSettings({
    proxies: [{ name: 'WARP', type: 'warp-l4', account:{type:'auto',acceptTerms:true}, dialer: 'Entry' }],
    groups: [{name:'Select',type:'select',source:{type:'all'},selected:'WARP'}],
    rules: ['NETWORK,TCP,Select'],
  })
  expect(settings.proxies[0]).toMatchObject({ type: 'warp-l4', server: '162.159.198.1', port: 443, dialer: 'Entry' })
  const restored = parseSettings(JSON.parse(JSON.stringify(toEngineConfig(settings))))
  expect(restored.proxies).toEqual(settings.proxies)
  expect(restored.proxyGroups).toEqual(settings.proxyGroups)
  expect(restored.rules).toEqual(settings.rules)
})

test('auto registration requires accepting terms, and editing/cloning preserves credentials and rate limits', () => {
  const draft = { ...emptyDraft('warp-l4'), name: 'WARP' }
  expect(typeof draftToProxy(draft)).toBe('string')
  const node = draftToProxy({ ...draft, warpAcceptTerms: true, warpStorage: 'memory', warpLicense: 'abc-123', uploadLimit: '10' }) as WarpL4Proxy
  expect(node.storage).toBe('memory')
  expect(node.acceptTerms).toBe(true)
  expect(draftToProxy(draftFrom(node))).toEqual(node)
  expect(draftToProxy({ ...draftFrom(node), name: 'Clone' })).toEqual({ ...node, name: 'Clone' })
  expect(typeof draftToProxy({ ...draftFrom(node), warpLicense: 'bad key' })).toBe('string')
})

test('manual credentials omit tunnel address and strip auto-registration fields when switching modes', () => {
  const draft = { ...emptyDraft('warp-l4'), name: 'Manual', warpMode: 'manual' as const, warpAcceptTerms: true, warpLicense: 'abc' }
  expect(typeof draftToProxy(draft)).toBe('string')
  const node = draftToProxy({ ...draft, warpPrivateKey: 'private', warpPeerPublicKey: 'public' }) as WarpL4Proxy
  expect(node.privateKey).toBe('private')
  expect(node.acceptTerms).toBeUndefined()
  expect(node.storage).toBeUndefined()
  expect(node.license).toBeUndefined()
  expect(draftToProxy(draftFrom(node))).toEqual(node)
  const auto = draftToProxy({ ...draftFrom(node), warpMode: 'auto', warpAcceptTerms: true }) as WarpL4Proxy
  expect(auto.privateKey).toBeUndefined()
  expect(auto.peerPublicKey).toBeUndefined()
})

test('L4 account file import does not require tunnel IP addresses while endpoint import still does', async () => {
  const { parseWarpAccount } = await import('../src/lib/endpoints')
  const text = JSON.stringify({ endpoint_v4: '162.159.198.1', private_key: 'private', endpoint_pub_key: 'public' })
  expect(parseWarpAccount(text, false)).toMatchObject({ server: '162.159.198.1', privateKey: 'private', peerPublicKey: 'public' })
  expect(typeof parseWarpAccount(text)).toBe('string')
})
