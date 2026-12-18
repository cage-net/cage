import { connectionRouteKind } from '@/lib/connection-route'
import { i18n } from '@/lib/i18n'
import { type Connection, type ConnectionBackend, type ConnectionSnapshot } from '@/types'

export type TopologyColumn = 'client' | 'inbound' | 'rule' | 'policy' | 'outbound' | 'target'
const TOPOLOGY_COLUMN_DEFS: { id: TopologyColumn; width: number }[] = [
  { id: 'client', width: 195 },
  { id: 'inbound', width: 210 },
  { id: 'rule', width: 260 },
  { id: 'policy', width: 205 },
  { id: 'outbound', width: 210 },
  { id: 'target', width: 195 },
]

export function getTopologyColumns(): { id: TopologyColumn; title: string; width: number }[] {
  return TOPOLOGY_COLUMN_DEFS.map((col) => ({ ...col, title: i18n.t(`rules:topology.columns.${col.id}`) }))
}

export function getConnectionBackendName(backend: ConnectionBackend): string {
  return i18n.t(`rules:topology.backends.${backend}`)
}
export type TopologyRate = { upload: number; download: number }
export type TopologyNode = {
  id: string
  column: TopologyColumn
  title: string
  detail: string
  connections: number
  rate: TopologyRate | null
  overflow?: number
  tagSetter?: boolean
  colors: string[]
  app?: { path: string; identifier: string; name: string }
}
export type TopologyPath = {
  key: string
  connection: Connection
  nodes: string[]
  edges: string[]
  rate: TopologyRate | null
  color: string
  links: { from: string; to: string; kind: 'normal' | 'tag' | 'dialer' }[]
}
export type TopologyEdge = {
  id: string
  from: string
  to: string
  connections: number
  rate: TopologyRate | null
  kind: 'normal' | 'tag' | 'dialer'
  colors: string[]
}
export type TopologyGraph = {
  nodes: TopologyNode[]
  edges: TopologyEdge[]
  paths: TopologyPath[]
  rate: TopologyRate | null
  unmeasured: number
}
export type TopologySample = { time: number; counters: Map<string, TopologyRate>; rates: Map<string, TopologyRate> }

// Connection IDs may be reused across runtime instances and restarts.
export const topologyConnectionKey = (c: Connection) => JSON.stringify([c.instanceId, c.id, c.startTime])
export const topologyEdgeKey = (from: string, to: string) => JSON.stringify([from, to])
const nodeId = (column: TopologyColumn, value: unknown) => `${column}:${JSON.stringify(value)}`

export const TOPOLOGY_PALETTE = [
  'var(--chart-1)',
  'var(--chart-3)',
  'var(--upload)',
  'var(--chart-5)',
  'var(--chart-2)',
  'var(--chart-4)',
  'oklch(0.7 0.13 210)',
  'oklch(0.7 0.15 325)',
]

/** Preserves existing assignments for visible nodes; avoids reusing colors until the palette is exhausted and frees colors from disappeared nodes. */
function assignColors(nodes: TopologyNode[], assignments: Map<string, string>) {
  const rules = nodes
    .filter((n) => n.column === 'rule')
    .sort((a, b) => Number(!!a.overflow) - Number(!!b.overflow) || a.id.localeCompare(b.id))
  const active = new Set(rules.map((n) => n.id))
  for (const id of assignments.keys()) if (!active.has(id)) assignments.delete(id)
  const used = new Set<string>()
  for (const rule of rules) {
    const color = assignments.get(rule.id)
    if (color && TOPOLOGY_PALETTE.includes(color) && !used.has(color)) used.add(color)
    else assignments.delete(rule.id)
  }
  for (const [index, rule] of rules.entries()) {
    if (assignments.has(rule.id)) continue
    const color = TOPOLOGY_PALETTE.find((c) => !used.has(c)) ?? TOPOLOGY_PALETTE[index % TOPOLOGY_PALETTE.length]
    assignments.set(rule.id, color)
    used.add(color)
  }
}

/** Suppresses rate calculation on initial samples, resumed observations, counter resets, or connections without traffic telemetry. */
export function sampleTopology(
  connections: Connection[],
  time: number,
  previous: TopologySample | null,
): TopologySample {
  const counters = new Map<string, TopologyRate>()
  const rates = new Map<string, TopologyRate>()
  const seconds = previous ? (time - previous.time) / 1000 : 0
  for (const c of connections) {
    if (c.status !== 'active' || connectionRouteKind(c) === 'blocked' || !c.capabilities.traffic) continue
    const key = topologyConnectionKey(c)
    const current = { upload: c.uploadBytes, download: c.downloadBytes }
    if (
      !Number.isFinite(current.upload) ||
      !Number.isFinite(current.download) ||
      current.upload < 0 ||
      current.download < 0
    )
      continue
    counters.set(key, current)
    const before = previous?.counters.get(key)
    if (
      before &&
      seconds > 0 &&
      seconds <= 3 &&
      current.upload >= before.upload &&
      current.download >= before.download
    ) {
      rates.set(key, {
        upload: (current.upload - before.upload) / seconds,
        download: (current.download - before.download) / seconds,
      })
    }
  }
  return { time, counters, rates }
}

const addRate = (a: TopologyRate | null, b: TopologyRate | null): TopologyRate | null =>
  b ? { upload: (a?.upload ?? 0) + b.upload, download: (a?.download ?? 0) + b.download } : a

function describe(c: Connection, column: TopologyColumn, dimension?: string): Pick<TopologyNode, 'id' | 'title' | 'detail' | 'app'> {
  if (dimension && column === (dimension.startsWith('client:') ? 'client' : 'target')) {
    const value = c.tags?.[dimension]
    if (value !== undefined) {
      return { id: nodeId(column, ['classification', dimension, value]), title: value === true ? dimension : String(value), detail: dimension }
    }
  }
  switch (column) {
    case 'client': {
      const app = c.application?.owner_bundle_id || c.appIdentifier || c.appPath || c.appName
      return {
        id: nodeId(column, app ? ['app', app] : ['source', c.instanceId, c.source?.host ?? 'unknown']),
        title: c.appName || app || c.source?.host || i18n.t('rules:topology.unknownClient'),
        detail: app || (c.source ? i18n.t('rules:topology.sourceHost', { host: c.source.host }) : i18n.t('rules:topology.noClientInfo')),
        app: app
          ? {
              path: c.application?.owner_bundle_id ? '' : c.appPath,
              identifier: c.application?.owner_bundle_id || c.appIdentifier,
              name: c.appName,
            }
          : undefined,
      }
    }
    case 'inbound':
      return {
        id: nodeId(column, [c.instanceId, c.inbound ? [c.inbound.name, c.inbound.proto, c.inbound.port] : c.backend]),
        title: c.inbound?.name || getConnectionBackendName(c.backend) || i18n.t('rules:topology.unknownInbound'),
        detail: c.inbound ? `${c.inbound.proto.toUpperCase()} · ${c.inbound.port}` : c.runtimeName || i18n.t('rules:topology.noInboundName'),
      }
    case 'rule':
      return {
        id: nodeId(column, c.ruleId ? [c.instanceId, 'id', c.ruleId] : [c.instanceId, c.matchedRule ?? null]),
        title: c.matchedRule || (c.ruleId === 'default' ? i18n.t('rules:topology.defaultDirect') : i18n.t('rules:topology.noRuleRecorded')),
        detail: c.matchedRule || c.ruleId === 'default' ? i18n.t('rules:topology.finalMatchedRule') : i18n.t('rules:topology.unknownRule'),
      }
    case 'outbound': {
      // Keep PASS distinct from DIRECT; a missing outbound name must not be treated as direct. Existing connections do not read current group selection or dialer.
      const title = c.outboundName || (connectionRouteKind(c) === 'direct' ? 'DIRECT' : connectionRouteKind(c) === 'pass' ? 'PASS' : i18n.t('rules:topology.unknownOutbound'))
      return {
        id: nodeId(column, [c.instanceId, connectionRouteKind(c), c.outboundName ?? null]),
        title,
        detail: c.route || i18n.t('rules:topology.noRoute'),
      }
    }
    case 'target':
      return {
        id: nodeId(column, [c.domain || c.targetHost, c.targetPort, c.transport]),
        title: c.domain || c.targetHost || i18n.t('rules:topology.unknownTarget'),
        detail: `${c.targetHost}:${c.targetPort} · ${c.transport}`,
      }
    case 'policy':
      throw new Error('Policy node must originate from routeTrace')
  }
}

/** Uses observed connection facts only; never infers proxy groups, tag sources, interfaces, or upstream chains from current config. */
export function buildLiveTopology(
  snapshot: ConnectionSnapshot,
  rates: Map<string, TopologyRate>,
  options: {
    showEndpoints?: boolean
    dimension?: string
    query?: string
    limit?: number
    colors?: Map<string, string>
  } = {},
): TopologyGraph {
  const columns = getTopologyColumns().filter((c) => options.showEndpoints || (c.id !== 'client' && c.id !== 'target'))
  const query = options.query?.trim().toLocaleLowerCase() ?? ''
  const nodes = new Map<string, TopologyNode>()
  const active = new Map(
    snapshot.active
      .filter((c) => c.status === 'active' && connectionRouteKind(c) !== 'blocked' && connectionRouteKind(c) !== 'pending')
      .filter(
        (c) =>
          !query ||
          [
            c.appName,
            c.appIdentifier,
            c.appPath,
            c.source?.host,
            c.inbound?.name,
            c.domain,
            c.targetHost,
            c.outboundName,
            c.matchedRule,
            c.route,
            ...Object.entries(c.tags ?? {}).map(([k, v]) => `${k}=${v}`),
          ].some((value) => value?.toLocaleLowerCase().includes(query)),
      )
      .map((c) => [topologyConnectionKey(c), c]),
  )
  const paths: TopologyPath[] = []
  for (const [key, c] of active) {
    const rate = c.capabilities.traffic ? (rates.get(key) ?? null) : null
    const addNode = (
      column: TopologyColumn,
      description: Pick<TopologyNode, 'id' | 'title' | 'detail' | 'app' | 'tagSetter'>,
    ) => {
      const node = nodes.get(description.id) ?? {
        ...description,
        column,
        connections: 0,
        rate: null,
        colors: [] as string[],
      }
      if (column === 'rule' && c.ruleId && !description.tagSetter && node.title !== description.title) {
        node.detail = i18n.t('rules:topology.sameConditionDetail')
      }
      node.connections++
      node.rate = addRate(node.rate, rate)
      nodes.set(node.id, node)
      return node.id
    }
    const trace = c.routeTrace
    const hopId = (hop: { name: string; protocol: string }) =>
      nodeId('outbound', [c.instanceId, hop.name, hop.protocol])
    const ids = columns.flatMap(({ id: column }): string[] => {
      if (column === 'policy') {
        const policy = trace?.policy
        return policy
          ? [
              addNode(column, {
                id: nodeId(column, [c.instanceId, policy.name, policy.kind]),
                title: policy.name,
                detail:
                  policy.kind === 'select' || policy.kind === 'latency' || policy.kind === 'fallback' || policy.kind === 'load-balance'
                    ? i18n.t(`rules:topology.groupKinds.${policy.kind}`)
                    : policy.kind,
              }),
            ]
          : []
      }
      if (column === 'rule') {
        const tags = (trace?.tagRules ?? []).map((tag, index) =>
          addNode(column, {
            id: nodeId(column, [c.instanceId, 'tag', tag.rule, index, tag.key, tag.value]),
            title: tag.rule,
            detail: i18n.t('rules:topology.setTag', { key: tag.key, value: String(tag.value) }),
            tagSetter: true,
          }),
        )
        return [...tags, addNode(column, describe(c, column, options.dimension))]
      }
      if (column === 'outbound' && trace?.outbounds.length) {
        const hop = trace.outbounds[0]
        return [addNode(column, { id: hopId(hop), title: hop.name, detail: hop.protocol })]
      }
      return [addNode(column, describe(c, column, options.dimension))]
    })
    const links: TopologyPath['links'] = ids.slice(1).map((to, i) => ({
      from: ids[i],
      to,
      kind: nodes.get(ids[i])?.column === 'rule' && nodes.get(to)?.column === 'rule' ? 'tag' : 'normal',
    }))
    for (let i = 1; i < (trace?.outbounds.length ?? 0); i++) {
      const hop = trace!.outbounds[i]
      const id = addNode('outbound', { id: hopId(hop), title: hop.name, detail: hop.protocol })
      ids.push(id)
      links.push({ from: hopId(trace!.outbounds[i - 1]), to: id, kind: 'dialer' })
    }
    paths.push({ key, connection: c, nodes: ids, links, edges: [], rate, color: '' })
  }

  // Bounded display: collapse overflow nodes into summary buckets while keeping per-connection paths for highlighting and inspection.
  const remap = new Map<string, string>()
  const limit = Math.max(1, options.limit ?? 12)
  for (const { id: column } of columns) {
    const list = [...nodes.values()]
      .filter((n) => n.column === column)
      .sort((a, b) => b.connections - a.connections || a.id.localeCompare(b.id))
    if (list.length <= limit) continue
    // Collapse tag setters and final matched rules separately so a summary bucket never spans before and after routing decisions and creates a false cycle.
    const buckets = new Map<string, TopologyNode>()
    for (const node of list.slice(limit - 1)) {
      const id = nodeId(column, node.tagSetter ? 'overflow-tag' : 'overflow')
      const overflow = buckets.get(id) ?? {
        id,
        column,
        title: '',
        detail: i18n.t('rules:topology.clickToInspect'),
        connections: 0,
        rate: null,
        overflow: 0,
        colors: [],
        tagSetter: node.tagSetter,
      }
      overflow.overflow!++
      remap.set(node.id, id)
      nodes.delete(node.id)
      buckets.set(id, overflow)
    }
    for (const overflow of buckets.values()) {
      overflow.title = i18n.t(overflow.tagSetter ? 'rules:topology.otherTag' : 'rules:topology.otherItems', { count: overflow.overflow ?? 0 })
      nodes.set(overflow.id, overflow)
    }
  }
  const edges = new Map<string, TopologyEdge>()
  const assignments = new Map(options.colors)
  assignColors([...nodes.values()], assignments)
  for (const node of nodes.values()) {
    node.connections = 0
    node.rate = null
    node.colors = []
  }
  let rate: TopologyRate | null = null
  for (const path of paths) {
    rate = addRate(rate, path.rate)
    const remapped = path.nodes.map((id) => remap.get(id) ?? id)
    const ruleId = remapped.findLast((id) => nodes.get(id)?.column === 'rule')!
    path.nodes = [...new Set(remapped)]
    path.color = assignments.get(ruleId)!
    for (const id of path.nodes) {
      const node = nodes.get(id)!
      node.connections++
      node.rate = addRate(node.rate, path.rate)
      const color = node.column === 'rule' ? assignments.get(id)! : path.color
      if (!node.colors.includes(color)) node.colors.push(color)
    }
    const seenEdges = new Set<string>()
    path.links = path.links
      .map((link) => ({ ...link, from: remap.get(link.from) ?? link.from, to: remap.get(link.to) ?? link.to }))
      .filter((link) => link.from !== link.to)
    for (const { from, to, kind } of path.links) {
      const id = topologyEdgeKey(from, to)
      if (seenEdges.has(id)) continue
      seenEdges.add(id)
      path.edges.push(id)
      const color = nodes.get(to)?.column === 'rule' ? assignments.get(to)! : path.color
      const edge = edges.get(id) ?? {
        id,
        from,
        to,
        connections: 0,
        rate: null,
        kind,
        colors: [],
      }
      if (!edge.colors.includes(color)) edge.colors.push(color)
      edge.connections++
      edge.rate = addRate(edge.rate, path.rate)
      edges.set(id, edge)
    }
  }
  return {
    nodes: [...nodes.values()].sort(
      (a, b) =>
        Number(!!b.tagSetter) - Number(!!a.tagSetter) ||
        Number(!!a.overflow) - Number(!!b.overflow) ||
        a.id.localeCompare(b.id),
    ),
    edges: [...edges.values()],
    paths,
    rate,
    unmeasured: paths.filter((p) => !p.rate).length,
  }
}

/** Highlights based on real connection paths without bleeding across shared inbounds or summary nodes into unrelated apps. */
export function topologyFocus(graph: TopologyGraph, nodeId: string) {
  const paths = graph.paths.filter((p) => p.nodes.includes(nodeId))
  return { paths, nodes: new Set(paths.flatMap((p) => p.nodes)), edges: new Set(paths.flatMap((p) => p.edges)) }
}

export function recentTopologyBlocks(snapshot: ConnectionSnapshot, now: number): number {
  return new Set(
    [...snapshot.active, ...snapshot.closed]
      .filter(
        (c) => connectionRouteKind(c) === 'blocked' && (c.endTime ?? c.startTime) >= now - 60_000 && (c.endTime ?? c.startTime) <= now,
      )
      .map(topologyConnectionKey),
  ).size
}
