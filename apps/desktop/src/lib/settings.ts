import type { EndpointNode, NamedScript, ProxyNode, RuleSet, Settings } from '@/types'
import { ruleLines } from '@/types'
import { normalizeApplicationFilter } from './config-form'
import { normalizeGroups } from './proxy-groups'
import { TYPE_LABELS } from './proxies'
import { assertConfigDocument, documentToForm, formToDocument } from './config-document'

const PROXY_TYPES = Object.keys(TYPE_LABELS)
const ENDPOINT_TYPES = ['interface', 'warp', 'wireguard']

export function initialSettings(useSaved = true): Settings {
  try {
    const raw = localStorage.getItem('proxy-settings')
    if (useSaved && raw) return parseSettings(JSON.parse(raw))
  } catch {
    /* No saved settings. */
  }
  return { routing: { mode: 'direct' }, bypassDscp: 0, privacy: { blockStun: false }, inbounds: [], proxies: [], rules: [], ruleSets: [] }
}

/** Normalizes config loaded from local storage or read from the backend. */
function parseScript(script: NamedScript): NamedScript {
  const geosite = Array.isArray(script.geosite) ? script.geosite.filter((code) => typeof code === 'string') : []
  return {
    id: script.id,
    name: script.name,
    code: script.code,
    ...(script.geoip === true ? { geoip: true } : {}),
    ...(geosite.length > 0 ? { geosite } : {}),
  }
}

const engineRuleSet = (set: RuleSet): RuleSet => ({
  id: set.id, name: set.name, ...(set.icon === undefined ? {} : { icon: set.icon }), rules: ruleLines(set.rules),
})

export function parseSettings(value: unknown): Settings {
  assertConfigDocument(value)
  const saved = documentToForm(value) as Partial<Settings>
  const rules = Array.isArray(saved.rules)
    ? saved.rules.filter((line): line is string => typeof line === 'string')
    : []

  const ruleSets = Array.isArray(saved.ruleSets)
    ? saved.ruleSets
        .filter((set) => typeof set?.name === 'string' && Array.isArray(set.rules))
        .map(({ id, name, icon, rules }) => ({ id, name, ...(typeof icon === 'string' ? { icon } : {}), rules }))
    : []
  const scripts = Array.isArray(saved.scripts)
    ? saved.scripts.filter((script) => typeof script?.name === 'string' && typeof script.code === 'string').map(parseScript)
    : []

  const inbounds = Array.isArray(saved.inbounds) ? saved.inbounds : []
  const dns = saved.dns && { ...saved.dns, upstream: saved.dns.upstream ?? [] }
  const tweak = saved.tweak
  const privacy = { blockStun: saved.privacy?.blockStun === true }
  const bypassDscp = saved.bypassDscp ?? 0
  const bypassCidr = Array.isArray(saved.bypassCidr) ? saved.bypassCidr : []
  const bypassPorts = saved.bypassPorts ?? []
  const controller = saved.controller
  const applicationFilter = normalizeApplicationFilter(saved.applicationFilter)
  const proxyGroups = saved.proxyGroups

  const proxies = (Array.isArray(saved.proxies) ? (saved.proxies as ProxyNode[]) : []).filter(
    (proxy): proxy is ProxyNode =>
      typeof proxy?.name === 'string' && PROXY_TYPES.includes(proxy?.type)
  ).map((proxy) => ({ ...(proxy.type === 'warp-l4' ? { server: '162.159.198.1', port: 443 } : {}), ...proxy, tags: Array.isArray(proxy.tags) ? proxy.tags : [] }))
  const endpoints = (Array.isArray(saved.endpoints) ? (saved.endpoints as EndpointNode[]) : []).filter(
    (endpoint) => typeof endpoint?.name === 'string' && ENDPOINT_TYPES.includes(endpoint?.type)
  )
  return normalizeGroups({ ...saved, providers: saved.providers, providerUpdate: saved.providerUpdate, routing: saved.routing, dns, bypassDscp, privacy, bypassCidr, bypassPorts, applicationFilter, inbounds, proxies, endpoints, proxyGroups, rules, ruleSets, classifier: saved.classifier, scripts, controller, tweak,
    backend: saved.backend, capture: saved.capture, sourceMacInterfaces: saved.sourceMacInterfaces, platforms: saved.platforms, connectionRateHistory: saved.connectionRateHistory === true })
}

export const toEngineConfig = (settings: Settings) => formToDocument({
  ...settings,
  providers: settings.providers,
  providerUpdate: settings.providerUpdate,
  routing: settings.routing,
  backend: settings.backend,
  capture: settings.capture,
  sourceMacInterfaces: settings.sourceMacInterfaces,
  platforms: settings.platforms,
  connectionRateHistory: settings.connectionRateHistory ?? false,
  bypassDscp: settings.bypassDscp ?? 0,
  privacy: { blockStun: settings.privacy?.blockStun ?? false },
  dns: settings.dns,
  bypassCidr: settings.bypassCidr ?? [],
  bypassPorts: settings.bypassPorts ?? [],
  applicationFilter: settings.applicationFilter,
  inbounds: settings.inbounds ?? [],
  proxies: settings.proxies,
  proxyGroups: normalizeGroups(settings).proxyGroups,
  endpoints: settings.endpoints ?? [],
  rules: [...settings.rules],
  classifier: settings.classifier,
  ruleSets: (settings.ruleSets ?? []).map(engineRuleSet),
  scripts: settings.scripts?.length ? settings.scripts.map(parseScript) : undefined,
  controller: settings.controller,
  tweak: settings.tweak,
})
