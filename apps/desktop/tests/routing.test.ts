import { expect, test } from 'bun:test'
import { changeRouting, dnsOverride, modeDns, renameRoutingReferences, routingError, routingReferences, routingView } from '../src/lib/routing'
import { parseSettings, toEngineConfig } from '../src/lib/settings'
import { trayGroups } from '../src/lib/tray-bridge'
import type { ProxyConfig } from '../src/types'

const config = (): ProxyConfig => ({
  proxies: [{ name: 'node', type: 'socks5', server: '127.0.0.1', port: 1080, tags: [] }],
  endpoints: [{ name: 'wired', type: 'interface', interface: 'en0' }],
  proxyGroups: [{ name: 'group', source: 'all', selected: 'node' }], rules: ['MATCH,group'],
  dns: { upstream: [{ name: 'default', type: 'system' }], hijack: ['udp:53'], timeoutMs: 1234,
    routing: { rules: [{ match: { 'domain.name': ['example.com'] }, upstream: ['default'] }], fallback: ['default'] } },
})

test('defaults to rule mode when undeclared and preserves outbounds, DNS, and shared rules when switching modes', () => {
  const current = config()
  expect(routingView(current).mode).toBe('rule')
  current.routing = { global: { outbound: 'group', dns: { timeoutMs: 4567 } } }
  current.routing = changeRouting(current, { mode: 'global' })
  expect(current.routing.global?.outbound).toBe('group')
  expect(current.routing.global?.dns?.timeoutMs).toBe(4567)
  current.routing = changeRouting(current, { mode: 'direct', outbound: 'wired' })
  expect(current.routing.direct?.outbound).toBe('wired')
  current.routing = changeRouting(current, { mode: 'rule' })
  expect(current.routing.global?.outbound).toBe('group')
  expect(current.rules).toEqual(['MATCH,group'])
  const document=toEngineConfig(current)
  expect(toEngineConfig(parseSettings(document)).routing).toEqual(document.routing)
})

test('mode DNS inherits field by field with null inheritance and array replacement without mutating base config', () => {
  const current = config()
  current.routing = { direct: { dns: { timeoutMs: null, maxInflight: 12, routing: { rules: [] } } } }
  const original = structuredClone(current)
  const dns = modeDns(current, 'direct')!
  expect(dns.timeoutMs).toBe(1234)
  expect(dns.maxInflight).toBe(12)
  expect(dns.hijack).toEqual(['udp:53'])
  expect(dns.routing).toEqual({ rules: [], fallback: ['default'] })
  expect(modeDns(current, 'rule')).toEqual(current.dns)
  expect(dnsOverride(dns)).not.toHaveProperty('hijack')
  expect(current).toEqual(original)
  expect(routingError({ direct: { dns: { listen: [] } } })).not.toBeNull()
})

test('renaming updates shared DNS, mode DNS, and mode outbounds and counts references in inactive modes', () => {
  const current = config()
  current.dns!.upstream = [{ name: 'remote', type: 'udp', server: '127.0.0.1', outbound: 'GROUP' }]
  current.routing = { mode: 'direct', global: { outbound: 'group', dns: { upstream: [{ name: 'remote', type: 'tcp', server: '127.0.0.1', outbound: 'group' }] } } }
  expect(routingReferences(current, 'group')).toBe(3)
  const next = { ...current, ...renameRoutingReferences(current, 'group', 'new') }
  expect(routingReferences(next, 'group')).toBe(0)
  expect(routingReferences(next, 'new')).toBe(3)
  expect(current.routing.global?.outbound).toBe('group')
})

test('tray summary reuses the same outbound lists and distinguishes manual from automatic groups', () => {
  const current = config()
  expect(routingView(current).directOptions).toEqual(['DIRECT', 'wired'])
  expect(routingView(current).globalOptions).toEqual(['node', 'wired', 'group'])
  expect(trayGroups(current)[0].automatic).toBe(false)
  current.proxyGroups![0].type = 'latency'
  expect(trayGroups(current)[0].automatic).toBe(true)
  expect(trayGroups(current)[0].selected).toBeNull()
})

test('empty mode override still inherits disabled DNS when shared DNS is absent, while a mode can supply its own upstream', () => {
  const current = config()
  current.dns = undefined
  current.routing = { direct: { dns: { upstream: null, timeoutMs: null } } }
  expect(modeDns(current, 'direct')).toBeUndefined()
  current.routing.direct!.dns = { upstream: [{ name: 'system', type: 'system' }] }
  expect(modeDns(current, 'direct')?.upstream).toEqual([{ name: 'system', type: 'system' }])
})
