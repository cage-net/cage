import type { ProxyConfig, ProxyGroup, ProxyNode } from '@/types'
import { outboundNames } from './endpoints'
import i18n from './i18n'

const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase()
const GROUP_TYPES: unknown[] = ['select', 'fallback', 'latency', 'load-balance']

/** Whether the group automatically selects nodes via backend checks. */
export const isAutoGroup = (group: ProxyGroup) => group.type === 'fallback' || group.type === 'latency' || group.type === 'load-balance'

/** Validates group structure in the JSON editor before handing it to the backend so invalid configs never enter UI state. */
export function proxyGroupsError(value: unknown): string | null {
  if (value === undefined) return null
  if (!Array.isArray(value)) return i18n.t('proxies:groups.validation.mustBeArray')
  const strings = (items: unknown) => Array.isArray(items) && items.every((item) => typeof item === 'string')
  for (const item of value) {
    if (typeof item !== 'object' || item === null || Array.isArray(item)
      || typeof item.name !== 'string' || (item.type !== undefined && !GROUP_TYPES.includes(item.type))
      || (item.icon !== undefined && typeof item.icon !== 'string')
      || (item.strategy !== undefined && (item.type !== 'load-balance' || !['consistent-hash', 'round-robin', 'least-load'].includes(item.strategy)))
      || (item.selected !== undefined && typeof item.selected !== 'string')
      || (item.check !== undefined && (typeof item.check !== 'object' || item.check === null || Array.isArray(item.check)))) return i18n.t('proxies:groups.validation.invalidFormat')
    if (item.source === 'all') continue
    if (item.source === 'manual' && strings(item.members)) continue
    if (item.source === 'filter' && typeof item.filter === 'object' && item.filter !== null && !Array.isArray(item.filter)
      && (item.filter.countries === undefined || strings(item.filter.countries))
      && (item.filter.tags === undefined || strings(item.filter.tags))
      && (item.filter.providers === undefined || strings(item.filter.providers))
      && (item.filter.name === undefined || typeof item.filter.name === 'string')) continue
    return i18n.t('proxies:groups.validation.invalidSource', { name: item.name })
  }
  return null
}

function localReference(proxy: ProxyNode, name: string): boolean {
  return !proxy.providerId && (same(`local/${proxy.id ?? proxy.name}`, name) || (!!proxy.id && same(proxy.id, name)))
}

/** Member ordering matches Rust; different filter fields intersect, values within a field union. */
export function groupMembers(group: ProxyGroup, proxies: ProxyNode[]): ProxyNode[] {
  if (group.source === 'all') return proxies
  if (group.source === 'manual') return group.members.flatMap((name) => {
    const proxy = proxies.find((proxy) => same(proxy.name, name) || localReference(proxy, name))
    return proxy ? [proxy] : []
  })
  const { countries = [], tags = [], providers = [], name } = group.filter
  let pattern: RegExp | undefined
  try { if (name) pattern = new RegExp(name) } catch { return [] }
  return proxies.filter((proxy) =>
    (!providers.length || providers.includes(proxy.providerId ?? 'local'))
    && (!pattern || pattern.test(proxy.displayName ?? proxy.name))
    && (!countries.length || countries.some((country) => same(country, proxy.country ?? '')))
    && (!tags.length || tags.some((tag) => proxy.tags.some((candidate) => same(tag, candidate)))))
}

export function selectedMember(group: ProxyGroup, proxies: ProxyNode[]): ProxyNode | undefined {
  const members = groupMembers(group, proxies)
  return members.find((proxy) => same(proxy.name, group.selected ?? '') || localReference(proxy, group.selected ?? '')) ?? members[0]
}

/** Persists the effective selection so former members do not reclaim the group if re-added; automatic groups do not persist a selection. */
export function normalizeGroups<T extends ProxyConfig>(config: T): T {
  // Platform proxy/provider lists may contain the selected node even when
  // it is absent from the base list. Do not rewrite the saved selection.
  const platformCandidates = Object.values(config.platforms ?? {}).some((layer) =>
    layer !== null && typeof layer === 'object' && ('proxies' in layer || 'provider' in layer))
  if (!config.proxyGroups || config.providers?.length || platformCandidates) return config
  return { ...config, proxyGroups: config.proxyGroups.map((group) => {
    const type = group.type ?? 'select'
    if (type === 'load-balance') return { ...group, type, selected: undefined, strategy: group.strategy ?? 'consistent-hash' }
    if (type !== 'select') {
      const { strategy: _strategy, ...rest } = group
      return { ...rest, type, selected: undefined }
    }
    const { check: _check, strategy: _strategy, ...rest } = group
    const member = selectedMember(group, config.proxies)
    const selected = member && group.selected && localReference(member, group.selected) ? group.selected : member?.name
    return { ...rest, type, selected }
  }) }
}

export const policyNames = (config: ProxyConfig) => [
  ...outboundNames(config), ...(config.proxyGroups ?? []).map((group) => group.name),
]

export function renameGroupMember(groups: ProxyGroup[], before: string, after: string): ProxyGroup[] {
  return groups.map((group) => ({
    ...group,
    ...(same(group.selected ?? '', before) ? { selected: after } : {}),
    ...(group.source === 'manual' ? {
      members: group.members.map((name) => same(name, before) ? after : name),
    } : {}),
  }))
}
