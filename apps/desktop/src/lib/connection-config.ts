import type { ClassifierCondition, Connection, ConnectionBackend, ProxyStatus, Settings } from '@/types'
import { i18n } from './i18n'
import { ruleEntries, ruleSetFields, storedRuleLines } from './rules'
import { ruleLines } from '@/types'
import { applicationFilterError, cleanSettings, settingsError } from './config-form'

export type ConnectionCondition = { kind: 'process' | 'domain' | 'ip' | 'signing' | 'bundle' | 'owner' | 'path'; value: string }

export type QuickOperation = { kind: 'rule' } | { kind: 'ruleSet'; name: string } | { kind: 'bypass' } | { kind: 'applicationFilter'; mode: 'include' | 'exclude' }

export function processName(connection: Connection): string | undefined {
  const executable = connection.application?.executable
  if (!executable) return undefined
  return executable.split(/[/\\]/).pop() || undefined
}

// On macOS, prefer the owner bundle ID as the display identifier, falling back to the signing ID; other backends only use explicitly provided identity fields.
export function applicationIdentifierCondition(connection: Connection): ConnectionCondition | undefined {
  const value = connection.appIdentifier
  if (!value || value === 'unknown') return undefined
  if (value === connection.application?.owner_bundle_id) return { kind: 'owner', value }
  if (value === connection.application?.bundle_id) return { kind: 'bundle', value }
  if (value === connection.application?.signing_id || connection.backend === 'macosFlow') return { kind: 'signing', value }
  return undefined
}

export function hostCidr(host: string): string | undefined {
  const cidr = `${host}/${host.includes(':') ? 128 : 32}`
  return settingsError(cleanSettings({ bypassCidr: [cidr] })) === null ? cidr : undefined
}

export function supportsBypass(kind: ConnectionCondition['kind'], backend: ProxyStatus['backend'], connectionBackend: ConnectionBackend): boolean {
  if (kind === 'process') return ['netfilter', 'macos'].includes(backend ?? '') && ['windowsNetfilter', 'macosFlow'].includes(connectionBackend)
  return kind === 'ip' && ['netfilter', 'macos', 'linux'].includes(backend ?? '') && !['mixed', 'tun', 'macosPacket', 'unknown'].includes(connectionBackend)
}

export function quickRule(condition: ConnectionCondition, value: string, policy: string, suffix: boolean): string {
  if (/[,\r\n]/.test(policy)) throw new Error(i18n.t('connections:quickConfig.errors.invalidValue'))
  return `${quickCondition(condition, value, suffix)},${policy}`
}

export function quickCondition(condition: ConnectionCondition, value: string, suffix: boolean): string {
  const cleaned = value.trim()
  if (!cleaned || /[,\r\n]/.test(cleaned)) throw new Error(i18n.t('connections:quickConfig.errors.invalidValue'))
  if (condition.kind === 'ip') {
    const error = settingsError(cleanSettings({ bypassCidr: [cleaned] }))
    if (error) throw new Error(error)
  }
  if (condition.kind === 'path') {
    const escaped = cleaned.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')
    // App bundle paths match processes inside the bundle; executable paths match only themselves.
    return `PROCESS-PATH-REGEX,^${escaped}${cleaned.endsWith('.app') ? '(?:/|$)' : '$'}`
  }
  const kind = condition.kind === 'process' ? 'PROCESS-NAME'
    : condition.kind === 'domain' ? suffix ? 'DOMAIN-SUFFIX' : 'DOMAIN'
      : condition.kind === 'ip' ? cleaned.includes(':') ? 'IP-CIDR6' : 'IP-CIDR'
        : condition.kind === 'bundle' ? 'BUNDLE-ID'
          : condition.kind === 'owner' ? 'OWNER-BUNDLE-ID' : 'SIGNING-ID'
  return `${kind},${cleaned}`
}

// Matches Core's NetFilter process-name rule prefix constraint; other rule types must not be inserted into this prefix.
export function nativeProcessPrefix(rules: string[]): number {
  let index = 0
  for (const rule of rules) {
    const match = /^(?:PROCESS-NAME|APP\.NAME),([^,]+),[^,]+$/i.exec(rule)
    if (!match || !match[1] || /[/\\*?]/.test(match[1]) || match[1].includes('\0') || match[1].length + 1 >= 260) break
    index++
  }
  return index
}

export function rulePatch(settings: Settings, rule: string, netfilter: boolean): Partial<Settings> {
  const rules = storedRuleLines(settings.rules)
  const entries = ruleEntries(rules)
  const existingRules = entries.map((entry) => entry.text)
  const condition = rule.slice(0, rule.lastIndexOf(','))
  if (existingRules.includes(rule)) throw new Error(i18n.t('connections:quickConfig.errors.ruleExists'))
  if (existingRules.some((existing) => existing.slice(0, existing.lastIndexOf(',')) === condition)) throw new Error(i18n.t('connections:quickConfig.errors.conditionExists'))
  const active = entries.filter((entry) => entry.enabled)
  const prefix = nativeProcessPrefix(active.map((entry) => entry.text))
  const position = netfilter && !rule.startsWith('PROCESS-NAME,') ? (active[prefix]?.line ?? rules.length) : 0
  return { rules: [...rules.slice(0, position), rule, ...rules.slice(position)] }
}

export function ruleSetPatch(settings: Settings, name: string, line: string): Partial<Settings> {
  const ruleSets = settings.ruleSets ?? []
  const index = ruleSets.findIndex((set) => set.name === name)
  if (index < 0) throw new Error(i18n.t('connections:quickConfig.errors.ruleSetNotFound'))
  if (ruleLines(ruleSets[index].rules).includes(line)) throw new Error(i18n.t('connections:quickConfig.errors.conditionInRuleSet'))
  return { ruleSets: ruleSets.map((set, position) => position === index ? { ...set, rules: [...set.rules, line] } : set) }
}

// Rule set names are case-insensitive; indirect references via other rule sets also count.
export function ruleSetReferenced(settings: Settings, name: string, visited: string[] = []): boolean {
  const key = name.toLowerCase()
  if (visited.includes(key)) return false
  const id = (settings.ruleSets ?? []).find((set) => set.name.toLowerCase() === key)?.id?.toLowerCase()
  const isReference = (value: string) => {
    const reference = value.toLowerCase()
    return reference === key || reference === id
  }
  const references = (text: string) => ruleSetFields(text).some(({ value }) => isReference(value))
  const classifierReferences = (condition: ClassifierCondition): boolean => {
    if (typeof condition === 'string') return references(condition)
    if ('conditions' in condition) return condition.conditions.some(classifierReferences)
    if ('condition' in condition) return classifierReferences(condition.condition)
    if (condition.type !== 'rule.set' || !('value' in condition)) return false
    const values = Array.isArray(condition.value) ? condition.value : [condition.value]
    return values.some((value) => typeof value === 'string' && isReference(value))
  }
  if (ruleEntries(settings.rules).some((rule) => references(rule.text))) return true
  if (settings.classifier?.some((rule) => rule.enabled!==false && classifierReferences(rule.when))) return true
  return (settings.ruleSets ?? []).some((set) => set.name.toLowerCase() !== key
    && ruleLines(set.rules).some(references)
    && ruleSetReferenced(settings, set.name, [...visited, key]))
}

/** Parses a query of "dimension=value" terms; multiple terms are matched as an intersection. */
export function classificationFilters(query: string): [string, string | boolean][] | null {
  const text = query.trim()
  const terms = [...text.matchAll(/([a-z][a-z0-9_:-]*)=("(?:[^"\\]|\\.)*"|[^"\s]+)(?:\s+|$)/gi)]
  if (!terms.length || terms.map(([term]) => term).join('') !== text) return null
  try {
    return terms.map(([, key, value]) => [
      key.toLowerCase(),
      value.startsWith('"') || value === 'true' || value === 'false' ? JSON.parse(value) : value,
    ])
  } catch {
    return null
  }
}

export function bypassPatch(settings: Settings, condition: ConnectionCondition, value: string, windows: boolean): Partial<Settings> {
  if (condition.kind === 'ip') {
    const cidr = value.trim()
    const error = settingsError(cleanSettings({ bypassCidr: [cidr] }))
    if (error) throw new Error(error)
    if (settings.bypassCidr?.includes(cidr)) throw new Error(i18n.t('connections:quickConfig.errors.bypassCidrExists'))
    return { bypassCidr: [...(settings.bypassCidr ?? []), cidr] }
  }
  if (condition.kind !== 'process') throw new Error(i18n.t('connections:quickConfig.errors.bypassUnsupported'))
  const name = value.trim()
  const filter = settings.applicationFilter ?? { mode: 'all' as const, include: [], exclude: [] }
  const equals = (candidate: string) => windows ? candidate.toLowerCase() === name.toLowerCase() : candidate === name
  const listed = (filter.mode === 'include' ? filter.include : filter.exclude).some(equals)
  if ((filter.mode === 'include' && !listed) || (filter.mode === 'exclude' && listed)) throw new Error(i18n.t('connections:quickConfig.errors.processAlreadyBypassed'))
  const applicationFilter = filter.mode === 'include'
    ? { ...filter, include: filter.include.filter((candidate) => !equals(candidate)) }
    : { ...filter, mode: 'exclude' as const, exclude: listed ? filter.exclude : [...filter.exclude, name] }
  const error = applicationFilterError(applicationFilter)
  if (error) throw new Error(error)
  return { applicationFilter }
}

export function applicationFilterPatch(settings: Settings, name: string, mode: 'include' | 'exclude', windows: boolean): Partial<Settings> {
  const filter = settings.applicationFilter ?? { mode: 'all' as const, include: [], exclude: [] }
  const value = name.trim()
  const equals = (candidate: string) => windows ? candidate.toLowerCase() === value.toLowerCase() : candidate === value
  const opposite = mode === 'include' ? 'exclude' : 'include'
  const applicationFilter = {
    ...filter,
    mode,
    [mode]: filter[mode].some(equals) ? filter[mode] : [...filter[mode], value],
    [opposite]: filter[opposite].filter((candidate) => !equals(candidate)),
  }
  const error = applicationFilterError(applicationFilter)
  if (error) throw new Error(error)
  if (filter.mode === mode && filter[mode].some(equals) && !filter[opposite].some(equals)) throw new Error(i18n.t('connections:quickConfig.errors.processAlreadyListed'))
  return { applicationFilter }
}
