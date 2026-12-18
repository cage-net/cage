import type { ProxyLatencyResult } from './backend'
import { countryFromCode } from './countries'
import type { ProxyNode } from '@/types'

/** Country/region does not affect connectivity; exclude it so auto-filling preserves latency results. */
export function latencyProxies(proxies: ProxyNode[]) {
  return proxies.map(({ country: _country, ...proxy }) => proxy)
}

/** Fills in only valid detected egress regions while preserving manual settings and other proxy fields. */
export function fillProxyCountries(proxies: ProxyNode[], results: ProxyLatencyResult[]): ProxyNode[] | null {
  const countries = new Map(results
    .filter((result) => result.latencyMs != null && !result.error)
    .map((result) => [result.name, countryFromCode(result.country ?? undefined)?.code]))
  let changed = false
  const next = proxies.map((proxy) => {
    const country = countries.get(proxy.name)
    if (proxy.country?.trim() || !country) return proxy
    changed = true
    return { ...proxy, country }
  })
  return changed ? next : null
}
