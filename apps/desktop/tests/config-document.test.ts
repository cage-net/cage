import { expect, test } from 'bun:test'
import { readFileSync } from 'node:fs'
import { documentToForm, formToDocument } from '../src/lib/config-document'
import { parseSettings, toEngineConfig } from '../src/lib/settings'
import { parseRow, ruleEntries, setRuleEnabled } from '../src/lib/rules'
import { draftFrom, draftToProxy } from '../src/lib/proxies'

const examples = [
  '../../../crates/config/config-model/tests/fixtures/client-example.json',
  '../../../crates/config/config-model/tests/fixtures/server-example.json',
].map((rel) => JSON.parse(readFileSync(new URL(rel, import.meta.url), 'utf8')))

test('frozen example documents survive the form boundary and retain protocol data', () => {
  for (const input of examples) {
    const saved=JSON.parse(JSON.stringify(formToDocument(documentToForm(input))))
    const output=JSON.parse(JSON.stringify(toEngineConfig(parseSettings(saved))))
    expect(output.proxies?.map((proxy:any)=>proxy.type)).toEqual((input.proxies??[]).map((proxy:any)=>proxy.type))
    expect(output.ingress??[]).toEqual(input.ingress??[])
    expect(output.certs??{}).toEqual(input.certs??{})
    expect(output.rules??[]).toEqual(input.rules??[])
    expect(output.groups?.map((group:any)=>group.source)??[]).toEqual((input.groups??[]).map((group:any)=>group.source))
  }
})
test('structured rule switches preserve metadata and condition object',()=>{
  const input={id:'rule-id',name:'route',when:{type:'dst.port',value:443},action:{type:'route',target:'DIRECT'}}
  const line=JSON.stringify(input)
  const disabled=setRuleEnabled(line,false)
  expect(JSON.parse(disabled)).toEqual({...input,enabled:false})
  expect(parseRow(disabled)?.enabled).toBe(false)
  expect(ruleEntries([line,disabled]).map(rule=>rule.enabled)).toEqual([true,false])
  expect(JSON.parse(setRuleEnabled(disabled,true))).toEqual(input)
  const document=toEngineConfig(parseSettings({rules:[input,{...input,enabled:false}]}))
  expect(document.rules).toEqual([input,{...input,enabled:false}])
})

test('legacy fields and incompatible protocol fields are rejected before form conversion', () => {
  const proxy = { name: 'test', type: 'socks5', server: '127.0.0.1', port: 1080 }
  for (const document of [
    { proxyGroups: [] },
    { proxies: [{ ...proxy, tls: true }] },
    { proxies: [{ ...proxy, sni: 'example.com' }] },
    { proxies: [{ ...proxy, congestion: 'cubic' }] },
    { platforms: { linux: { backend: 'linux' } } },
  ]) expect(() => parseSettings(document)).toThrow()
})

test('editing a proxy distinguishes inherited family from an explicit dual-stack override', () => {
  for (const family of [undefined, 'dual', 'ipv4', 'ipv6'] as const) {
    const document = { egress: { targetFamily: 'ipv4' }, proxies: [
      { name: 'node', type: 'socks5', server: '127.0.0.1', port: 1080, ...(family ? { targetFamily: family } : {}) },
    ] }
    const settings = parseSettings(document)
    const draft = draftFrom(settings.proxies[0])
    expect(draft.targetFamily).toBe(family ?? 'inherit')
    const proxy = draftToProxy(draft)
    if (typeof proxy === 'string') throw new Error(proxy)
    expect(toEngineConfig({ ...settings, proxies: [proxy] }).proxies?.[0].targetFamily).toBe(family)
  }
})

test('platform inheritance and explicit empty DNS mode overrides survive the form boundary', () => {
  const document = {
    capture: { apps: { mode: 'all' } },
    platforms: { linux: { capture: { apps: { include: ['curl'] } } } },
    dns: {
      upstreams: [{ type: 'system', name: 'base' }],
      routing: {
        mode: 'dns-rules',
        rules: [{ match: { type: 'domain.name', value: 'example.test' }, upstreams: 'base' }],
        fallback: 'base',
      },
    },
    routing: {
      mode: 'direct',
      direct: { dns: { routing: { mode: 'dns-rules', rules: [], fallback: 'base' } } },
    },
  }
  const saved = toEngineConfig(parseSettings(document))
  expect(saved.capture?.apps?.mode).toBe('all')
  expect(saved.platforms).toEqual(document.platforms)
  expect(saved.routing?.direct?.dns?.routing).toEqual({
    mode: 'dns-rules',
    rules: [],
    fallback: ['base'],
  })
  expect(() => parseSettings(saved)).not.toThrow()
})

test('the form preserves a group selection that is only available on an overridden platform', () => {
  const proxy = (name: string) => ({ type: 'socks5', name, server: '127.0.0.1', port: 1080 })
  const document = {
    proxies: [proxy('base')],
    groups: [{ name: 'choice', type: 'select', source: { type: 'all' }, selected: 'preferred' }],
    platforms: { linux: { proxies: [proxy('base'), proxy('preferred')] } },
  }
  const saved = toEngineConfig(parseSettings(document))
  expect(saved.groups?.[0]).toEqual(document.groups[0])
})

test('mixed inbound optimisticConnect survives form conversion', () => {
  const document = {
    inbounds: [
      { name: 'fast', type: 'mixed', listen: '127.0.0.1:1080', optimisticConnect: true },
      { name: 'sync', type: 'mixed', listen: '127.0.0.1:1081' },
    ],
  }
  const saved = toEngineConfig(parseSettings(document))
  expect(saved.inbounds).toEqual(document.inbounds)
})
