import { expect, test } from 'bun:test'
import type { ProxyConfig, ProxyGroup, ProxyNode } from '../src/types'
import { groupMembers, normalizeGroups, policyNames, proxyGroupsError, renameGroupMember, selectedMember } from '../src/lib/proxy-groups'
import { trayGroups } from '../src/lib/tray-bridge'
import { parseSettings, toEngineConfig } from '../src/lib/settings'

const proxies: ProxyNode[] = [
  { name: 'hk', type: 'socks5', server: 'localhost', port: 1080, tags: ['Work'], country: 'HK' },
  { name: 'jp', type: 'socks5', server: 'localhost', port: 1081, tags: ['Work', 'Backup'], country: 'JP' },
  { name: 'us', type: 'socks5', server: 'localhost', port: 1082, tags: ['Backup'], country: 'US' },
  { name: 'unknown', type: 'socks5', server: 'localhost', port: 1083, tags: [] },
]
const group: ProxyGroup = { name: 'Work', type: 'select', source: 'filter', filter: { countries: ['HK', 'JP'], tags: ['backup'] } }

test('intersects countries and tags, unions values within each field, and leaves empty filters unconstrained', () => {
  expect(groupMembers(group, proxies).map((proxy) => proxy.name)).toEqual(['jp'])
  expect(groupMembers({ ...group, filter: { tags: ['Work', 'backup'] } }, proxies).map((proxy) => proxy.name)).toEqual(['hk', 'jp', 'us'])
  expect(groupMembers({ ...group, filter: {} }, proxies)).toEqual(proxies)
  expect(groupMembers({ name: 'all', type: 'select', source: 'all' }, proxies)).toEqual(proxies)
  expect(groupMembers({ name: 'manual', type: 'select', source: 'manual', members: ['US', 'hk'] }, proxies).map((proxy) => proxy.name)).toEqual(['us', 'hk'])
})

test('keeps current selection when members are added, persists fallback when removed, and avoids reclaiming on re-add', () => {
  const initial = { ...group, selected: 'jp' }
  const added = [...proxies, { ...proxies[1], name: 'jp2' }]
  expect(selectedMember(initial, added)?.name).toBe('jp')
  const config = normalizeGroups({ proxies: added.filter((proxy) => proxy.name !== 'jp'), rules: [], proxyGroups: [initial] })
  expect(config.proxyGroups[0].selected).toBe('jp2')
  expect(selectedMember(config.proxyGroups[0], added)?.name).toBe('jp2')
  expect(selectedMember(initial, [])).toBeUndefined()
})

test('renaming a node updates manual members and selection, and config serialization preserves groups and rules', () => {
  const manual: ProxyGroup = { name: 'Manual', type: 'select', source: 'manual', members: ['hk', 'jp'], selected: 'hk' }
  expect(renameGroupMember([manual], 'HK', 'Hong Kong')[0]).toEqual({ ...manual, members: ['Hong Kong', 'jp'], selected: 'Hong Kong' })
  const config: ProxyConfig = { proxies, rules: ['MATCH,Work'], proxyGroups: [group] }
  const restored = parseSettings(JSON.parse(JSON.stringify(toEngineConfig(config))))
  expect(restored.proxyGroups).toEqual([{ ...group, selected: 'jp' }])
  expect(restored.rules).toEqual(config.rules)
  expect(policyNames(restored)).toEqual(['hk', 'jp', 'us', 'unknown', 'Work'])
})

test('preserves ID-selected member and original ordering after renaming a node', () => {
  const renamed = { ...proxies[1], name: 'Renamed Node', id: 'node-id' }
  const manual: ProxyGroup = { name: 'Manual', type: 'select', source: 'manual', members: [proxies[0].name, 'local/node-id'], selected: 'local/node-id' }
  const config = normalizeGroups({ proxies: [proxies[0], renamed], rules: [], proxyGroups: [manual] })
  expect(selectedMember(config.proxyGroups[0], config.proxies)?.name).toBe('Renamed Node')
  expect(config.proxyGroups[0].selected).toBe('local/node-id')
})

test('rejects invalid member sources and field types in group validation', () => {
  expect(proxyGroupsError([group])).toBeNull()
  for (const value of [null, {}, [null], [{ ...group, type: 'unknown' }], [{ ...group, filter: { countries: 'JP' } }], [{ name: 'g', source: 'manual', members: [1] }]]) {
    expect(proxyGroupsError(value)).not.toBeNull()
  }
})

test('auto groups do not persist manual selection, and manual groups strip check settings', () => {
  const check = { intervalSeconds: 60 }
  const { proxyGroups } = normalizeGroups({
    proxies, inbounds: [], rules: [],
    proxyGroups: [
      { name: 'Auto', type: 'latency', source: 'all', selected: 'jp', check },
      { name: 'Manual', type: 'select', source: 'all', selected: 'jp', check },
    ],
  } as ProxyConfig)
  expect(proxyGroups?.[0]).toEqual({ name: 'Auto', type: 'latency', source: 'all', selected: undefined, check })
  expect(proxyGroups?.[1]).toEqual({ name: 'Manual', type: 'select', source: 'all', selected: 'jp' })
  expect(proxyGroupsError([{ name: 'Auto', type: 'fallback', source: 'all', check }])).toBeNull()
})


test('load-balance groups preserve strategy and checks while rejecting invalid strategies', () => {
  for (const strategy of ['consistent-hash', 'round-robin', 'least-load'] as const) {
    const balance: ProxyGroup = { name: 'Balance', type: 'load-balance', source: 'all', strategy, selected: 'jp', check: { intervalSeconds: 60 } }
    expect(proxyGroupsError([balance])).toBeNull()
    const restored = parseSettings(JSON.parse(JSON.stringify(toEngineConfig({ proxies, rules: ['MATCH,Balance'], proxyGroups: [balance] }))))
    expect(restored.proxyGroups?.[0]).toEqual({ ...balance, selected: undefined })
  }
  expect(normalizeGroups({ proxies, rules: [], proxyGroups: [{ name: 'Balance', type: 'load-balance', source: 'all' }] }).proxyGroups[0].strategy).toBe('consistent-hash')
  expect(proxyGroupsError([{ name: 'Balance', type: 'load-balance', source: 'all', strategy: 'random' }])).not.toBeNull()
  expect(proxyGroupsError([{ name: 'Manual', type: 'select', source: 'all', strategy: 'round-robin' }])).not.toBeNull()
})


test('tray groups preserve group icons and report load-balance groups as automatic balancing', () => {
  const proxyGroups: ProxyGroup[] = [{ name: 'Balance', icon: 'network', type: 'load-balance', source: 'all' }]
  expect(trayGroups({ proxies, rules: [], proxyGroups })[0]).toEqual({
    name: 'Balance',
    icon: 'network',
    type: 'load-balance',
    automatic: true,
    balancing: true,
    selected: null,
    members: proxies.map((proxy) => proxy.name),
    countries: { hk: 'HK', jp: 'JP', us: 'US' },
  })
})
