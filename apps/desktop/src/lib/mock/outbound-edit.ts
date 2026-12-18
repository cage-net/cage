// Standalone browser preview mutates a local draft; desktop and WebUI both use the core config-edit command.
import type { EndpointNode, ProviderUpdate, ProxyGroup, ProxyNode } from '@/types'
import type { OutboundEdit, OutboundEditResult } from '../outbound-edit'
import { countReferences, renameReferences } from '../proxies'
import { renameGroupMember } from '../proxy-groups'
import { renameRoutingReferences, routingReferences } from '../routing'

export function previewOutboundEdit({ config, resource, original, replacement }: OutboundEdit): OutboundEditResult {
  const next = structuredClone(config)
  const names = new Map<string, string | undefined>()
  if (resource === 'proxy') {
    const id = config.proxies.find((node) => node.name === original)?.id
    if (id) names.set(id.toLowerCase(), undefined)
    names.set(`local/${id ?? original}`.toLowerCase(), !id && replacement ? `local/${replacement.name}` : undefined)
  }
  names.set(original.toLowerCase(), replacement?.name)
  const matches = (name?: string | null) => !!name && names.has(name.toLowerCase())
  const nextName = (name: string) => names.get(name.toLowerCase()) ?? name
  const references = {
    rules: 0, routing: 0,
    groups: (config.proxyGroups ?? []).filter((g) => g.source === 'manual' && g.members.some(matches)).map((g) => g.name),
    dialers: [...config.proxies, ...config.endpoints ?? []].filter((n) => matches(n.dialer)).length,
    providers: 0,
  }
  for (const from of names.keys()) {
    references.rules += countReferences(config.rules, from)
    references.routing += routingReferences(config, from)
  }
  const update = (policy?: ProviderUpdate) => {
    if (policy && policy.mode !== 'direct' && matches(policy.outbound)) {
      references.providers++
      if (replacement) policy.outbound = nextName(policy.outbound)
    }
  }
  update(next.providerUpdate)
  next.providers?.forEach((provider) => update(provider.providerUpdate))
  if (!replacement) return { references }
  const replace = <T extends { name: string }>(items: T[], value: T) => items.map((item) => item.name === original ? value : item)
  if (resource === 'proxy') next.proxies = replace(next.proxies, replacement as ProxyNode)
  if (resource === 'endpoint') next.endpoints = replace(next.endpoints ?? [], replacement as EndpointNode)
  if (resource === 'group') next.proxyGroups = replace(next.proxyGroups ?? [], replacement as ProxyGroup)
  for (const node of [...next.proxies, ...next.endpoints ?? []]) {
    if (node.dialer) node.dialer = nextName(node.dialer)
  }
  for (const [from, to] of names) {
    if (!to) continue
    if (next.proxyGroups) next.proxyGroups = renameGroupMember(next.proxyGroups, from, to)
    next.rules = renameReferences(next.rules, from, to)
    Object.assign(next, renameRoutingReferences(next, from, to))
  }
  return { references, config: next }
}
