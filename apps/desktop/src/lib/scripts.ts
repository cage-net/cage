import type { NamedScript, RuleSet, Settings } from '@/types'
import { i18n } from './i18n'
import { resourceName, resourceRef } from './providers'
import { referenceFields, ruleEntries } from './rules'

export const SCRIPT_TEMPLATE = `/** @type {CageMatch} */
function match(flow) {
  return flow.domain?.endsWith('.example.com') === true
}
`

/** Injects a JSDoc type annotation so legacy scripts get `flow` autocompletion in the editor. */
export function scriptEditorCode(code: string): string {
  if (/@(?:param|type)\b/.test(code)) return code
  return code.replace(/(^[ \t]*)(function\s+match\s*\()/m, '$1/** @type {CageMatch} */\n$1$2')
}

/** Local rules can be referenced by name, ID, or the `local/` prefix. */
export function resourceAliases(resource: RuleSet | NamedScript): string[] {
  if (resource.providerId) return [resource.name]
  return [resource.name, ...(resource.id ? [resource.id] : []), resourceRef('local', resource)]
}

export type ScriptReference = {
  text: string
  number: number
  enabled: boolean
  set?: RuleSet
  via?: RuleSet
}

/** Builds a reverse reference index from actual condition sites, including disabled routing rules that may be re-enabled. */
export function scriptReferences(settings: Settings, remoteSets: RuleSet[] = [], remoteScripts: NamedScript[] = []) {
  const sets = [...(settings.ruleSets ?? []), ...remoteSets]
  const scripts = [...(settings.scripts ?? []), ...remoteScripts]
  const references = <T extends RuleSet | NamedScript>(resources: T[]) => {
    const aliases = new Map<string, T>()
    const scoped = new Map<string, T>()
    for (const resource of resources) {
      for (const alias of resourceAliases(resource)) aliases.set(alias.toLowerCase(), resource)
      if (resource.providerId) {
        for (const alias of [resourceName(resource), resource.id]) {
          if (alias) scoped.set(`${resource.providerId}/${alias.toLowerCase()}`, resource)
        }
      }
    }
    return (name: string, source?: string) => source
      ? scoped.get(`${source}/${name.toLowerCase()}`)
      : aliases.get(name.toLowerCase())
  }
  const resolve = { ruleSet: references(sets), script: references(scripts) }
  const incoming = new Map<RuleSet | NamedScript, ScriptReference[]>()
  const index = (entry: ScriptReference) => {
    const targets = new Set(referenceFields(entry.text).map(({ kind, value }) => resolve[kind](value, entry.set?.providerId)))
    for (const target of targets) {
      if (!target) continue
      const entries = incoming.get(target) ?? []
      entries.push(entry)
      incoming.set(target, entries)
    }
  }
  ruleEntries(settings.rules).forEach((entry, i) => index({ ...entry, number: i + 1 }))
  for (const set of sets) {
    ruleEntries(set.rules).filter(({ enabled }) => enabled).forEach((entry, i) => index({ ...entry, number: i + 1, set }))
  }

  return (script: NamedScript): ScriptReference[] => {
    const visited = new Set<RuleSet | NamedScript>([script])
    const seen = new Set<ScriptReference>()
    const result: ScriptReference[] = []
    for (const target of visited) {
      for (const entry of incoming.get(target) ?? []) {
        if (seen.has(entry)) continue
        seen.add(entry)
        result.push('rules' in target ? { ...entry, via: target } : entry)
        if (entry.set) visited.add(entry.set)
      }
    }
    return result
  }
}

export function scriptDraftError(draft: NamedScript, scripts: NamedScript[], original?: NamedScript): string | null {
  if (!draft.name) return i18n.t('rules:scripts.errors.nameRequired')
  if (Array.from(draft.name).length > 64 || /[,()\p{Cc}]/u.test(draft.name)) return i18n.t('rules:scripts.errors.nameInvalid')
  const names = new Set(resourceAliases(draft).map((name) => name.toLowerCase()))
  if (scripts.some((script) => script !== original && resourceAliases(script)
    .some((name) => names.has(name.toLowerCase())))) return i18n.t('rules:scripts.errors.nameDuplicate')
  if (!draft.code.trim()) return i18n.t('rules:scripts.errors.codeRequired')
  return null
}

/** Updates local text references on rename while preserving rules that reference the stable ID. */
export function saveScript(settings: Settings, draft: NamedScript, original?: NamedScript): Partial<Settings> {
  const scripts = settings.scripts ?? []
  if (!original) return { scripts: [...scripts, draft] }
  const updated = scripts.map((script) => script === original ? draft : script)
  if (original.name === draft.name) return { scripts: updated }
  const oldName = original.name.toLowerCase()
  const localName = original.id ? null : resourceRef('local', original).toLowerCase()
  const rewrite = (line: string) => referenceFields(line).reduceRight((text, { start, end, value, kind }) => {
    if (kind !== 'script') return text
    const key = value.toLowerCase()
    if (key === original.id?.toLowerCase()) return text
    const next = key === oldName ? draft.name : key === localName ? resourceRef('local', draft) : null
    return next === null ? text : text.slice(0, start) + next + text.slice(end)
  }, line)
  return {
    scripts: updated,
    rules: settings.rules.map(rewrite),
    ruleSets: settings.ruleSets?.map((set) => ({ ...set, rules: set.rules.map(rewrite) })),
  }
}
