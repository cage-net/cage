import type { DnsConfig, ModeDnsConfig, ProxyConfig, RoutingConfig, RoutingMode } from '@/types'
import { i18n } from './i18n'

export const ROUTING_MODE_VALUES: readonly RoutingMode[] = ['global', 'rule', 'direct'] as const

export function getRoutingModes(): Array<{ value: RoutingMode; label: string; description: string }> {
  return ROUTING_MODE_VALUES.map((value) => ({
    value,
    label: i18n.t(`common:routingMode.${value}.label`),
    description: i18n.t(`common:routingMode.${value}.description`),
  }))
}

/** Matches Core merge semantics: null/omitted inherits, objects merge per field, arrays replace wholesale. */
function merge(base: unknown, patch: unknown): unknown {
  if (patch === null || patch === undefined) return base
  if (typeof patch !== 'object' || Array.isArray(patch)) return patch
  const result = { ...(typeof base === 'object' && base !== null && !Array.isArray(base) ? base : {}) } as Record<string, unknown>
  for (const [key, value] of Object.entries(patch)) {
    if (value !== null && value !== undefined) result[key] = merge(result[key], value)
  }
  return result
}

export function modeDns(config: Pick<ProxyConfig, 'dns' | 'routing'>, mode: RoutingMode): DnsConfig | undefined {
  const dns = merge(config.dns, config.routing?.[mode]?.dns) as DnsConfig | undefined
  if (!dns || (!config.dns && Object.keys(dns).length === 0)) return undefined
  return { ...dns, upstream: dns.upstream ?? [] }
}

/** Extracts the per-mode persistable resolver settings from an effective DNS config. */
export function dnsOverride(dns?: DnsConfig): ModeDnsConfig {
  return dns ? { upstream: dns.upstream, routing: dns.routing, timeoutMs: dns.timeoutMs, maxInflight: dns.maxInflight }
    : { upstream: [{ name: i18n.t('common:routingValidation.defaultSystemDnsName'), type: 'system' }] }
}

export function routingError(value: unknown): string | null {
  if (value === undefined || value === null) return null
  if (typeof value !== 'object' || Array.isArray(value)) return i18n.t('common:routingValidation.routingMustBeObject')
  const routing = value as Record<string, unknown>
  if (Object.keys(routing).some((key) => !['mode', 'global', 'rule', 'direct'].includes(key))) {
    return i18n.t('common:routingValidation.routingUnsupportedFields')
  }
  if (routing.mode !== undefined && !ROUTING_MODE_VALUES.includes(routing.mode as RoutingMode)) {
    return i18n.t('common:routingValidation.modeInvalid')
  }
  for (const mode of ROUTING_MODE_VALUES) {
    const entry = routing[mode]
    if (entry === undefined) continue
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      return i18n.t('common:routingValidation.modeMustBeObject')
    }
    const settings = entry as Record<string, unknown>
    if (Object.keys(settings).some((key) => !(mode === 'rule' ? ['dns'] : ['dns', 'outbound']).includes(key))) {
      return i18n.t('common:routingValidation.modeUnsupportedFields')
    }
    if (settings.outbound !== undefined && settings.outbound !== null && typeof settings.outbound !== 'string') {
      return i18n.t('common:routingValidation.modeOutboundMustBeName')
    }
    const dns = settings.dns
    if (dns !== undefined && dns !== null) {
      if (typeof dns !== 'object' || Array.isArray(dns)) {
        return i18n.t('common:routingValidation.modeDnsMustBeObject')
      }
      if (Object.keys(dns).some((key) => !['upstream', 'routing', 'timeoutMs', 'maxInflight'].includes(key))) {
        return i18n.t('common:routingValidation.modeDnsUnsupportedFields')
      }
    }
  }
  return null
}

const same = (value: string | undefined | null, name: string) => value?.toLowerCase() === name.toLowerCase()

/** Counts references across mode outbounds and all DNS upstreams, including inactive modes. */
export function routingReferences(config: ProxyConfig, name: string): number {
  let count = config.dns?.upstream?.filter((item) => same(item.outbound, name)).length ?? 0
  for (const mode of ROUTING_MODE_VALUES) {
    const settings = config.routing?.[mode]
    if (settings && 'outbound' in settings && same(settings.outbound, name)) count++
    count += settings?.dns?.upstream?.filter((item) => same(item.outbound, name)).length ?? 0
  }
  return count
}

export function renameRoutingReferences(config: ProxyConfig, before: string, after: string): Pick<ProxyConfig, 'dns' | 'routing'> {
  const renameDns = <T extends ModeDnsConfig | DnsConfig>(dns: T): T => ({
    ...dns, ...(dns.upstream ? { upstream: dns.upstream.map((item) => same(item.outbound, before) ? { ...item, outbound: after } : item) } : {}),
  })
  const routing: RoutingConfig | undefined = config.routing && { ...config.routing }
  if (routing) for (const mode of ROUTING_MODE_VALUES) {
    const settings = routing[mode]
    if (settings) routing[mode] = {
      ...settings,
      ...('outbound' in settings && same(settings.outbound, before) ? { outbound: after } : {}),
      ...(settings.dns ? { dns: renameDns(settings.dns) } : {}),
    }
  }
  return { dns: config.dns && renameDns(config.dns), routing }
}

export type RoutingView = {
  mode: RoutingMode
  globalOutbound: string
  directOutbound: string
  globalOptions: string[]
  directOptions: string[]
  countries?: Record<string, string>
}
export type RoutingChange = { mode?: RoutingMode; outbound?: string }

export function routingView(config: ProxyConfig): RoutingView {
  const countries = Object.fromEntries(config.proxies.flatMap((proxy) => proxy.country ? [[proxy.name, proxy.country]] : []))
  return {
    mode: config.routing?.mode ?? 'rule',
    globalOutbound: config.routing?.global?.outbound ?? '',
    directOutbound: config.routing?.direct?.outbound ?? 'DIRECT',
    globalOptions: [...config.proxies.map((proxy) => proxy.name), ...(config.endpoints ?? []).map((endpoint) => endpoint.name), ...(config.proxyGroups ?? []).map((group) => group.name)],
    directOptions: ['DIRECT', ...(config.endpoints ?? []).filter((endpoint) => endpoint.type === 'interface').map((endpoint) => endpoint.name)],
    ...(Object.keys(countries).length ? { countries } : {}),
  }
}

export function changeRouting(config: ProxyConfig, change: RoutingChange): RoutingConfig {
  const current = routingView(config)
  const mode = change.mode ?? current.mode
  const routing: RoutingConfig = { ...config.routing, mode }
  if (mode !== 'rule') {
    const outbound = change.outbound ?? (mode === 'global' ? current.globalOutbound || current.globalOptions[0] : current.directOutbound)
    routing[mode] = { ...routing[mode], ...(outbound ? { outbound } : {}) }
  }
  return routing
}
