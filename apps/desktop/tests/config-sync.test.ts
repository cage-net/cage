import { expect, test } from 'bun:test'
import { preserveRuleDraft, readBackendConfig } from '../src/lib/config-sync'
import { parseSettings, toEngineConfig } from '../src/lib/settings'
import { cleanSettings } from '../src/lib/config-form'
import { rulePatch } from '../src/lib/connection-config'
import type { ProxyStatus } from '../src/types'

const status = { enabled: true, instanceId: 'runtime', revision: 72 } as ProxyStatus
const config = {
  proxies: [], inbounds: [], rules: ['MATCH,DIRECT'],
  dns: { upstreams: [{ name: 'system', type: 'system' }], hijack: ['udp:53', 'tcp:53'] },
}

test('blockStun defaults to false and is preserved across read, save, and export', () => {
  expect(toEngineConfig(parseSettings(config)).privacy.blockStun).toBe(false)
  for (const blockStun of [true, false]) {
    const settings = parseSettings({ ...config, privacy: { blockStun } })
    expect(settings.privacy?.blockStun).toBe(blockStun)
    expect(toEngineConfig({ ...settings, ...cleanSettings(settings) }).privacy.blockStun).toBe(blockStun)
  }
})

test('reading, editing common rules, and exporting preserve all platform configs and capture drivers', () => {
  const platforms = {
    linux: { capture:{ebpf:{local:true,inbound:'linux',destinations:[]}}, inbounds: [{ name: 'linux', type: 'transparent', listen: '0.0.0.0:12345',bypassMark:255 }] },
    windows: { capture:{netfilter:{}}, inbounds: [] },
    macos: { inbounds: [] },
  }
  const settings = parseSettings({ ...config, platforms,capture:{ebpf:{enabled:false,local:false,inbound:'linux',destinations:[]}} })
  const next = toEngineConfig({ ...settings, ...rulePatch(settings, 'DOMAIN,example.com,DIRECT', false) })
  expect(next.platforms).toEqual(platforms)
  expect(next.capture?.ebpf).toEqual({enabled:false,local:false,inbound:'linux',destinations:[]})
})

test('reading backend config while running preserves DNS hijack scope across quick rules and unrelated settings', async () => {
  const loaded = await readBackendConfig({ ownsConfig: false, status: async () => status, savedConfig: async () => config })
  const settings = parseSettings(loaded.config)
  const quick = toEngineConfig({ ...settings, ...rulePatch(settings, 'DOMAIN,update.googleapis.com,DIRECT', false) })
  expect(quick.dns?.hijack).toEqual(config.dns.hijack)
  expect(quick.rules[0]).toBe('DOMAIN,update.googleapis.com,DIRECT')
  const changed = toEngineConfig({ ...settings, ...cleanSettings({ ...settings, bypassDscp: 8 }) })
  expect(changed.egress?.dscp).toBe(8)
  expect(changed.dns?.hijack).toEqual(config.dns.hijack)
})

test('desktop retains local draft and skips backend config read when proxy is disabled', async () => {
  const loaded = await readBackendConfig({ ownsConfig: false, status: async () => ({ ...status, enabled: false }), savedConfig: async () => { throw new Error('should not be called') } })
  expect(loaded.config).toBeNull()
})

test('WebUI still reads backend saved config when proxy is disabled', async () => {
  const loaded = await readBackendConfig({ ownsConfig: true, status: async () => ({ ...status, enabled: false }), savedConfig: async () => config })
  expect(loaded.config).toEqual(config)
})

test('reads added proxy groups after revision changes and only fetches runtime status when revision is unchanged', async () => {
  for (const enabled of [true, false]) {
    const previous = { ...status, enabled }
    let current = previous
    let configReads = 0
    const backend = {
      ownsConfig: false,
      status: async () => current,
      savedConfig: async () => {
        configReads += 1
        return { ...config, groups: [{ name: 'Video', type: 'select', source:{type:'all'} }] }
      },
    }
    expect((await readBackendConfig(backend, previous)).config).toBeNull()
    expect(configReads).toBe(0)

    current = { ...previous, revision: 73 }
    const loaded = await readBackendConfig(backend, previous)
    expect(parseSettings(loaded.config).proxyGroups?.map((group) => group.name)).toEqual(['Video'])
    expect(loaded.status.revision).toBe(73)
    expect(configReads).toBe(1)
  }
})

test('syncing proxy groups preserves local rule drafts and updates unmodified rule fields', () => {
  const applied = parseSettings(config)
  const current = { ...applied, rules: ['DOMAIN,example.com,DIRECT', ...applied.rules] }
  const incoming = parseSettings({
    ...config,
    groups: [{ name: 'Video', type: 'select', source:{type:'all'} }],
    ruleSets: [{ name: 'Video Domains', rules: ['DOMAIN,video.example.com'] }],
  })
  const merged = preserveRuleDraft(current, applied, incoming)
  expect(merged.rules).toBe(current.rules)
  expect(merged.ruleSets).toEqual(incoming.ruleSets)
  expect(merged.proxyGroups).toEqual(incoming.proxyGroups)
})

test('rejects stale config on read failure or concurrent changes during read', async () => {
  await expect(readBackendConfig({ ownsConfig: false, status: async () => status, savedConfig: async () => null })).rejects.toThrow()
  const failure = new Error('connection failed')
  await expect(readBackendConfig({ ownsConfig: false, status: async () => status, savedConfig: async () => { throw failure } })).rejects.toBe(failure)
  for (const next of [{ ...status, revision: 73 }, { ...status, instanceId: 'new' }, { ...status, enabled: false }]) {
    let reads = 0
    await expect(readBackendConfig({ ownsConfig: false, status: async () => reads++ ? next : status, savedConfig: async () => config })).rejects.toThrow()
  }
})

test('bypassPorts is preserved across read, clean, and export and defaults to an empty array when omitted', () => {
  const settings = parseSettings({ ...config, capture:{bypass:{ports:[22,443,65535]}} })
  expect(toEngineConfig({ ...settings, ...cleanSettings(settings) }).capture?.bypass?.ports).toEqual([22, 443, 65535])
  expect(toEngineConfig(parseSettings(config)).capture?.bypass?.ports).toEqual([])
})

test('read and export preserve top-level named scripts and rule sets', () => {
  const script = { name: 'Work Hours', id: 'work', code: 'function match(flow) { return true }', geoip: true, geosite: ['GOOGLE'] }
  const ruleSets = [{ name: 'Domains', rules: ['DOMAIN,a.com'] }]
  const settings = parseSettings({ ...config, scripts: [script], ruleSets })
  expect(toEngineConfig(settings).scripts).toEqual([script])
  expect(toEngineConfig(settings).ruleSets).toEqual(ruleSets)
})
