import { expect, test } from 'bun:test'
import type { Connection, ConnectionSnapshot } from '../src/types'
import {
  buildLiveTopology,
  recentTopologyBlocks,
  sampleTopology,
  topologyConnectionKey,
  topologyFocus,
  TOPOLOGY_PALETTE,
} from '../src/lib/topology'

const connection = (id: string, patch: Partial<Connection> = {}): Connection => ({
  id,
  instanceId: 'one',
  runtimeName: 'Local',
  backend: 'macosFlow',
  capabilities: { canClose: true, traffic: true, lifecycle: true },
  transport: 'TCP',
  startTime: 1000,
  duration: 2,
  appName: 'Chrome',
  appIdentifier: 'chrome',
  appPath: '',
  targetHost: '1.1.1.1',
  targetPort: 443,
  route: 'Proxy',
  outboundName: 'Hong Kong',
  matchedRule: 'MATCH',
  status: 'active',
  statusText: 'Active',
  uploadBytes: 100,
  downloadBytes: 900,
  ...patch,
})
const snapshot = (active: Connection[], closed: Connection[] = []): ConnectionSnapshot => ({
  active,
  closed,
  stats: {
    totalProxiedRequests: 0,
    activeProxiedConnections: 0,
    totalDirectRequests: 0,
    totalBlockedRequests: 0,
    totalUploadBytes: 0,
    totalDownloadBytes: 0,
    uploadSpeed: 0,
    downloadSpeed: 0,
  },
})

test('aggregates by selected classification dimension while preserving original connection targets and traffic', () => {
  const a = connection('a', { domain: 'www.bilibili.com', tags: { 'target:service': 'bilibili' } })
  const b = connection('b', { domain: 'assets.bilivideo.com', tags: { 'target:service': 'bilibili' } })
  const graph = buildLiveTopology(snapshot([a, b]), new Map([
    [topologyConnectionKey(a), { upload: 2, download: 3 }],
    [topologyConnectionKey(b), { upload: 4, download: 5 }],
  ]), { showEndpoints: true, dimension: 'target:service' })
  const targets = graph.nodes.filter((node) => node.column === 'target')
  expect(targets.map((node) => node.title)).toEqual(['bilibili'])
  expect(targets[0].connections).toBe(2)
  expect(graph.rate).toEqual({ upload: 6, download: 8 })
  expect(topologyFocus(graph, targets[0].id).paths.map((path) => path.connection.domain)).toEqual([
    'www.bilibili.com', 'assets.bilivideo.com',
  ])
})

test('highlights only the selected app path across a shared inbound without bleeding into other apps', () => {
  const a = connection('a', { domain: 'github.com' })
  const b = connection('b', {
    appName: 'WeChat',
    appIdentifier: 'wechat',
    route: 'Direct',
    outboundName: undefined,
    matchedRule: 'GEOIP,CN',
    domain: 'qq.com',
  })
  const graph = buildLiveTopology(snapshot([a, b]), new Map(), { showEndpoints: true })
  expect(graph.nodes.filter((n) => n.column === 'inbound')).toHaveLength(1)
  const chrome = graph.nodes.find((n) => n.column === 'client' && n.title === 'Chrome')!
  const focused = topologyFocus(graph, chrome.id)
  expect(focused.paths.map((p) => p.connection.id)).toEqual(['a'])
  expect(graph.nodes.filter((n) => focused.nodes.has(n.id)).map((n) => n.title)).not.toContain('DIRECT')
  expect(focused.edges.size).toBe(4)
})

test('one app can traverse multiple inbounds, and inbounds/outbounds are not merged across instances', () => {
  const graph = buildLiveTopology(
    snapshot([
      connection('a'),
      connection('b', { inbound: { name: 'mixed', proto: 'http', port: 7890 } }),
      connection('a', { instanceId: 'two' }),
    ]),
    new Map(),
    { showEndpoints: true },
  )
  expect(graph.paths).toHaveLength(3)
  expect(graph.nodes.filter((n) => n.column === 'client')).toHaveLength(1)
  expect(graph.nodes.filter((n) => n.column === 'inbound')).toHaveLength(3)
  expect(graph.nodes.filter((n) => n.column === 'outbound')).toHaveLength(2)
})

test('keeps unknown outbound or rule when missing, separates PASS from DIRECT, and never infers groups or dialer chains', () => {
  const graph = buildLiveTopology(
    snapshot([
      connection('a', { outboundName: undefined, matchedRule: undefined, tags: { browser: true } }),
      connection('b', { route: 'Pass', outboundName: undefined }),
      connection('c', { route: 'Direct', outboundName: undefined }),
    ]),
    new Map(),
  )
  expect(
    graph.nodes
      .filter((n) => n.column === 'outbound')
      .map((n) => n.title)
      .sort(),
  ).toEqual(['DIRECT', 'PASS', 'Unknown Outbound'].sort())
  expect(graph.nodes.some((n) => n.title === 'No matching rule recorded')).toBe(true)
  expect(graph.nodes.some((n) => n.title.includes('browser'))).toBe(false)
  expect(graph.paths.every((p) => p.nodes.length === 3 && p.edges.length === 2)).toBe(true)
})

test('computes rates from consecutive snapshot deltas and omits them on first sample, gaps, rollbacks, and restarts', () => {
  const a = connection('a')
  const first = sampleTopology([a], 1000, null)
  expect(first.rates.size).toBe(0)
  const next = connection('a', { uploadBytes: 300, downloadBytes: 1900 })
  const second = sampleTopology([next], 2000, first)
  expect(second.rates.get(topologyConnectionKey(a))).toEqual({ upload: 200, download: 1000 })
  expect(sampleTopology([next], 6000, second).rates.size).toBe(0)
  expect(sampleTopology([a], 3000, second).rates.size).toBe(0)
  expect(sampleTopology([connection('a', { instanceId: 'restart' })], 2000, first).rates.size).toBe(0)
  expect(sampleTopology([connection('a', { startTime: 2000 })], 2000, first).rates.size).toBe(0)
})

test('does not fabricate zero rates when traffic telemetry is unsupported and does not double-count totals', () => {
  const a = connection('a'),
    b = connection('b', { capabilities: { canClose: false, traffic: false, lifecycle: false } })
  const first = sampleTopology([a, b], 1000, null)
  const next = [
    { ...a, uploadBytes: 200, downloadBytes: 1900 },
    { ...b, uploadBytes: 200, downloadBytes: 1900 },
  ]
  const sample = sampleTopology(next, 2000, first)
  const graph = buildLiveTopology(snapshot(next), sample.rates)
  expect(graph.paths).toHaveLength(2)
  expect(graph.rate).toEqual({ upload: 100, download: 1000 })
  expect(graph.unmeasured).toBe(1)
  expect(graph.nodes.every((n) => n.connections === 2)).toBe(true)
})

test('excludes blocked, observed-only, and closed connections from the live graph and deduplicates recent blocks without counting throughput', () => {
  const blocked = connection('blocked', { route: 'Blocked', status: 'closed', endTime: 70_000 })
  const old = connection('old', { route: 'Blocked', status: 'closed', endTime: 1000 })
  const data = snapshot(
    [connection('a'), blocked, connection('observed', { status: 'observed' })],
    [blocked, old, connection('closed', { status: 'closed' })],
  )
  const graph = buildLiveTopology(data, new Map())
  expect(graph.paths.map((p) => p.connection.id)).toEqual(['a'])
  expect(recentTopologyBlocks(data, 90_000)).toBe(1)
  expect(recentTopologyBlocks(data, 140_000)).toBe(0)
})

test('node collapsing preserves connection counts, traffic, and exact highlighting, with filtering applied before aggregation', () => {
  const active = Array.from({ length: 20 }, (_, i) =>
    connection(String(i), {
      appName: `App ${i}`,
      appIdentifier: `app${i}`,
      targetHost: `10.0.0.${i}`,
      matchedRule: `DOMAIN,example${i}.com`,
    }),
  )
  const rates = new Map(active.map((c) => [topologyConnectionKey(c), { upload: 10, download: 100 }]))
  const graph = buildLiveTopology(snapshot(active), rates, { showEndpoints: true, limit: 3 })
  expect(graph.paths).toHaveLength(20)
  expect(graph.rate).toEqual({ upload: 200, download: 2000 })
  expect(graph.nodes.filter((n) => n.column === 'client')).toHaveLength(3)
  expect(graph.nodes.filter((n) => n.column === 'client').reduce((sum, n) => sum + n.connections, 0)).toBe(20)
  const client = graph.nodes.find((n) => n.column === 'client' && !n.overflow)!
  expect(topologyFocus(graph, client.id).paths).toHaveLength(1)
  expect(
    buildLiveTopology(snapshot(active), rates, { query: 'example19.com' }).paths.map((p) => p.connection.id),
  ).toEqual(['19'])
  expect(buildLiveTopology(snapshot(active), rates, { query: 'missing' }).nodes).toHaveLength(0)
})

test('deduplicates repeated snapshot entries and never borrows counters from a previous instance', () => {
  const a = connection('a')
  expect(buildLiveTopology(snapshot([a, a]), new Map()).paths).toHaveLength(1)
  const first = sampleTopology([a], 1000, null)
  expect(sampleTopology([{ ...a, instanceId: 'other', uploadBytes: 9999 }], 2000, first).rates.size).toBe(0)
})

test('avoids color collisions for small rule sets and keeps cards and edges consistent with their rule color', () => {
  const graph = buildLiveTopology(
    snapshot([
      connection('1', { matchedRule: 'match,PROXY' }),
      connection('2', { matchedRule: 'rule.set,google,PROXY' }),
      connection('3', { matchedRule: 'rule.set,openai,PROXY' }),
    ]),
    new Map(),
  )
  const rules = graph.nodes.filter((n) => n.column === 'rule')
  expect(new Set(rules.map((n) => n.colors[0])).size).toBe(3)
  for (const path of graph.paths) {
    expect(graph.nodes.find((n) => n.id === path.nodes[1])?.colors).toEqual([path.color])
    expect(graph.edges.filter((e) => path.edges.includes(e.id)).every((e) => e.colors.includes(path.color))).toBe(true)
  }
  expect(graph.nodes.find((n) => n.column === 'outbound')?.colors).toHaveLength(3)
})

test('merges by rule ID while preserving each connection rule text and actual outbound', () => {
  const original = connection('a', {
    ruleId: 'same-condition',
    matchedRule: 'DOMAIN,example.com,old-outbound',
    outboundName: 'old-outbound',
  })
  const updated = connection('b', {
    ruleId: original.ruleId,
    matchedRule: 'domain.name,example.com,new-outbound',
    outboundName: 'new-outbound',
  })
  const distinct = connection('c', { ruleId: 'another-rule', matchedRule: original.matchedRule })
  const legacy = connection('d', { matchedRule: original.matchedRule })
  const graph = buildLiveTopology(snapshot([original, updated, distinct, legacy]), new Map())
  const rules = graph.nodes.filter((node) => node.column === 'rule')
  expect(rules).toHaveLength(3)

  const merged = rules.find((node) => node.connections === 2)!
  const focused = topologyFocus(graph, merged.id)
  expect(focused.paths.map(({ connection }) => [connection.matchedRule, connection.outboundName])).toEqual([
    [original.matchedRule, 'old-outbound'],
    [updated.matchedRule, 'new-outbound'],
  ])

  const refreshed = buildLiveTopology(snapshot([updated]), new Map(), {
    colors: new Map([[merged.id, merged.colors[0]]]),
  })
  const rule = refreshed.nodes.find((node) => node.column === 'rule')!
  expect(rule.id).toBe(merged.id)
  expect(rule.colors).toEqual(merged.colors)
})

test('reuses colors only when the palette is exhausted, frees duplicates when nodes shrink, and preserves remaining visible rule colors', () => {
  const connections = Array.from({ length: TOPOLOGY_PALETTE.length + 1 }, (_, i) =>
    connection(String(i), { matchedRule: `rule-${i}` }),
  )
  const full = buildLiveTopology(snapshot(connections), new Map(), { limit: 100 })
  const rules = full.nodes.filter((n) => n.column === 'rule')
  expect(new Set(rules.map((n) => n.colors[0])).size).toBe(TOPOLOGY_PALETTE.length)
  const assignments = new Map(rules.map((n) => [n.id, n.colors[0]]))
  const duplicated = rules.filter((n) => n.colors[0] === rules[0].colors[0])
  expect(duplicated).toHaveLength(2)
  const remaining = connections.filter((c) => duplicated.some((n) => n.title === c.matchedRule))
  const reduced = buildLiveTopology(snapshot(remaining), new Map(), { colors: assignments })
  expect(new Set(reduced.nodes.filter((n) => n.column === 'rule').map((n) => n.colors[0])).size).toBe(2)
  const next = buildLiveTopology(snapshot([...remaining, connection('new', { matchedRule: '000-new' })]), new Map(), {
    colors: new Map(reduced.nodes.filter((n) => n.column === 'rule').map((n) => [n.id, n.colors[0]])),
  })
  for (const rule of reduced.nodes.filter((n) => n.column === 'rule')) {
    expect(next.nodes.find((n) => n.id === rule.id)?.colors).toEqual(rule.colors)
  }
  expect(new Set(next.nodes.filter((n) => n.column === 'rule').map((n) => n.colors[0])).size).toBe(3)
  expect(assignments.size).toBe(rules.length)
})

test('uses recorded tag rules, policy groups, and multi-hop dialer chains without connecting dialer hops to targets', () => {
  const c = connection('trace', {
    domain: 'example.com',
    routeTrace: {
      tagRules: [{ rule: 'MATCH,TAG:browser', key: 'browser', value: true }],
      policy: { name: 'Auto Group', kind: 'fallback', selected: 'landing' },
      outbounds: [
        { name: 'landing', protocol: 'socks5' },
        { name: 'entry', protocol: 'http' },
      ],
      complete: true,
    },
  })
  const graph = buildLiveTopology(snapshot([c]), new Map(), { showEndpoints: true })
  const named = (name: string) => graph.nodes.find((n) => n.title === name)!.id
  expect(graph.nodes.some((n) => n.tagSetter)).toBe(true)
  expect(graph.nodes.find((n) => n.column === 'policy')?.title).toBe('Auto Group')
  expect(graph.edges.some((e) => e.kind === 'dialer' && e.from === named('landing') && e.to === named('entry'))).toBe(
    true,
  )
  expect(graph.edges.some((e) => e.from === named('landing') && e.to === named('example.com'))).toBe(true)
  expect(graph.edges.some((e) => e.from === named('entry') && e.to === named('example.com'))).toBe(false)
  expect(topologyFocus(graph, named('entry')).paths).toHaveLength(1)
})

test('collapsing multi-hop and tag nodes counts each connection and rate once per bucket without self-loops', () => {
  const c = connection('trace', {
    routeTrace: {
      tagRules: [
        { rule: 'MATCH,TAG:a', key: 'a', value: true },
        { rule: 'MATCH,TAG:b', key: 'b', value: false },
      ],
      policy: { name: 'Round Robin', kind: 'load-balance', selected: 'a' },
      outbounds: [
        { name: 'a', protocol: 'socks5' },
        { name: 'b', protocol: 'http' },
        { name: 'c', protocol: 'socks5' },
      ],
      complete: true,
    },
  })
  const graph = buildLiveTopology(snapshot([c]), new Map([[topologyConnectionKey(c), { upload: 10, download: 100 }]]), {
    showEndpoints: true,
    limit: 1,
  })
  expect(graph.nodes.every((n) => n.connections === 1)).toBe(true)
  expect(graph.nodes.every((n) => n.rate?.upload === 10 && n.rate?.download === 100)).toBe(true)
  expect(graph.edges.every((e) => e.from !== e.to && e.connections === 1)).toBe(true)
  expect(graph.rate).toEqual({ upload: 10, download: 100 })
})

test('existing connections in the same group keep their actual selections instead of using the current selection', () => {
  const trace = (name: string): NonNullable<Connection['routeTrace']> => ({
    tagRules: [],
    policy: { name: 'Selector', kind: 'select', selected: name },
    outbounds: [{ name, protocol: 'socks5' }],
    complete: true,
  })
  const graph = buildLiveTopology(
    snapshot([connection('old', { routeTrace: trace('Old Node') }), connection('new', { routeTrace: trace('New Node') })]),
    new Map(),
  )
  expect(graph.nodes.filter((n) => n.column === 'policy')).toHaveLength(1)
  expect(
    graph.nodes
      .filter((n) => n.column === 'outbound')
      .map((n) => n.title)
      .sort(),
  ).toEqual(['New Node', 'Old Node'].sort())
  expect(graph.nodes.find((n) => n.column === 'policy')?.connections).toBe(2)
})
