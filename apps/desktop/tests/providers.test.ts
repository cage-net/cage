import { expect, test } from 'bun:test'
import { parseSettings, toEngineConfig } from '../src/lib/settings'
import { groupMembers } from '../src/lib/proxy-groups'
import { nodeName, remoteResources } from '../src/lib/providers'
import type { Provider, ProviderSnapshot, ProxyGroup } from '../src/types'

const providers: Provider[] = [{ id: 'a', name: 'Provider A', url: 'https://a.example/sub', updateIntervalHours: 6 }]
const snapshots: ProviderSnapshot[] = [{
  id: 'a', url: providers[0].url, lastUpdatedAt: 1,
  nodeIds: { 'a/jp': 'provider_identity' },
  resources: {
    proxies: [{ id: 'jp', name: 'Japan', type: 'socks5', server: 'remote.example', port: 1080, tags: [] }],
    ruleSets: [{ id: 'web', name: 'Web', rules: ['DOMAIN,example.com'] }],
  },
}]

test('flag normalization affects display only while preserving remote reference, raw name, and country', () => {
  const proxy = Object.freeze({ name: 'a/sg', displayName: '🇸🇬 [Asia] Singapore 02 | Vless', country: 'JP' })
  expect(nodeName(proxy)).toBe('[Asia] Singapore 02 | Vless')
  expect(proxy).toEqual({ name: 'a/sg', displayName: '🇸🇬 [Asia] Singapore 02 | Vless', country: 'JP' })
  expect(nodeName({ name: '🇸🇬 Local Node' })).toBe('Local Node')
  expect(nodeName({ name: '🇸🇬', country: 'JP' })).toBe('Japan')
})

test('remote resources are referenced by provider while preserving display names and stats identities separately', () => {
  const remote = remoteResources(providers, snapshots)
  expect(remote.proxies[0].name).toBe('a/jp')
  expect(remote.proxies[0].displayName).toBe('Japan')
  expect(remote.proxies[0].id).toBe('provider_identity')
  expect(remote.ruleSets[0].name).toBe('a/web')
  expect(snapshots[0].resources.proxies[0].id).toBe('jp')
})

test('config read/write preserves providers, resource IDs, and remote selection without writing cached snapshot data', () => {
  const config = parseSettings({
    provider:{sources:providers},
    proxies: [{ id: 'jp', name: 'Japan', type: 'socks5', server: 'local.example', port: 1080 }],
    ruleSets: [{ id: 'internal', name: 'Internal Services', rules: ['DOMAIN,internal.example'] }],
    groups: [{ name: 'Outbound', type: 'select', source: {type:'manual',members:['jp','a/jp']}, selected: 'a/jp' }],
    rules: ['RULE-SET,a/web,Outbound'],
  })
  const exported = toEngineConfig(config)
  expect(exported.provider?.sources).toEqual(providers)
  expect(exported.groups?.[0].selected).toBe('a/jp')
  expect(exported.ruleSets[0].id).toBe('internal')
  expect(JSON.stringify(exported)).not.toContain('remote.example')
  expect(JSON.stringify(exported)).not.toContain('lastUpdatedAt')
})

test('standalone rule set formats are preserved in provider config and referenced by fixed resource ID', () => {
  for (const format of ['clash-domain', 'clash-ipcidr', 'clash-classical', 'sing-box-json', 'sing-box-srs'] as const) {
    const provider = { ...providers[0], format }
    const config = parseSettings({ provider:{sources:[provider]}, rules: ['RULE-SET,a/default,DIRECT'] })
    expect(toEngineConfig(config).provider?.sources).toEqual([provider])
    const remote = remoteResources([provider], [{ ...snapshots[0], resources: { proxies: [], ruleSets: [{ id: 'default', name: 'Direct Domains', rules: ['DOMAIN,example.com'] }] } }])
    expect(remote.ruleSets[0].name).toBe('a/default')
    expect(remote.ruleSets[0].displayName).toBe('Direct Domains')
  }
})

test('provider updates preserve global default, per-source override, and omitted inheritance without inheriting outbound for explicit direct', () => {
  const providerUpdate = { mode: 'direct-first', outbound: 'Update Outbound' } as const
  const config = parseSettings({ provider:{update:providerUpdate,sources: [
    providers[0],
    { ...providers[0], id: 'b', update: { mode: 'direct' } },
    { ...providers[0], id: 'c', update: { mode: 'outbound', outbound: 'a/jp' } },
  ] } })
  const exported = toEngineConfig(config)
  expect(exported.provider?.update).toEqual(providerUpdate)
  expect(exported.provider?.sources?.[0].update).toBeUndefined()
  expect(exported.provider?.sources?.[1].update).toEqual({ mode: 'direct' })
  expect(exported.provider?.sources?.[2].update).toEqual({ mode: 'outbound', outbound: 'a/jp' })
  expect(toEngineConfig(parseSettings({})).provider?.update).toBeUndefined()
})

test('group filters match by provider and display name, and local ID references do not match same-named remote nodes', () => {
  const local = parseSettings({ proxies: [{ id: 'jp', name: 'Japan', type: 'socks5', server: 'local.example', port: 1080 }] }).proxies
  const nodes = [...local, ...remoteResources(providers, snapshots).proxies]
  const group: ProxyGroup = { name: 'Outbound', type: 'select', source: 'filter', filter: { providers: ['a'], name: 'Japan' } }
  expect(groupMembers(group, nodes).map((p) => p.name)).toEqual(['a/jp'])
  expect(groupMembers({ ...group, source: 'manual', members: ['jp'] }, nodes)).toEqual(local)
})
