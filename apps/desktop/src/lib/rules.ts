import type { RuleDetectionResult, Settings } from '../types'
import { i18n } from './i18n'

export const ruleFields = (settings: Settings) => ({
  bypassCidr: settings.bypassCidr ?? [], rules: settings.rules, ruleSets: settings.ruleSets, classifier: settings.classifier ?? [], scripts: settings.scripts ?? [],
})

export const ruleSnapshot = (settings: Settings) => JSON.stringify(ruleFields(settings))

/** Selectable option for a rule value. */
export type Option = { value: string; label: string }

/** Dynamic option sources: configured rule sets, scripts, and inbounds, plus built-in regions and domain categories. */
export type OptionSource = 'ruleSet' | 'script' | 'inbound' | 'country' | 'site'

/** Rule field group. */
export type RuleFieldGroup = 'target' | 'app' | 'network' | 'other'

const RULE_FIELD_GROUP_KEYS: readonly RuleFieldGroup[] = ['target', 'app', 'network', 'other']

export function getRuleFieldGroups(): { key: RuleFieldGroup; label: string }[] {
  return RULE_FIELD_GROUP_KEYS.map((key) => ({ key, label: i18n.t(`rules:fieldGroups.${key}`) }))
}

/** Rule field definition: `key` is the native syntax, and `aliases` are all recognized forms (including Clash). */
export type RuleField = {
  key: string
  label: string
  group: RuleFieldGroup
  description: string
  aliases: string[]
  placeholder: string
  /** Input kind: valueless (MATCH) or constrained value input. */
  input: 'text' | 'choice' | 'options' | 'interface' | 'script' | 'none'
  /** Choices when `input` is `choice`; the first item is the default. */
  choices?: Option[]
  /** Option source when `input` is `options`. */
  source?: OptionSource
  /** Whether the field can be newly selected from the picker. */
  selectable: boolean
}

type ChoiceDef = { value: string; label?: string; labelKey?: 'wifi' | 'wired' | 'cellular' | 'virtual' | 'transparent' }
type RuleFieldKey =
  | 'domain_name' | 'domain_suffix' | 'domain_keyword' | 'domain_geo'
  | 'dst_ip' | 'dst_ip_geo' | 'dst_port' | 'src_ip' | 'src_mac' | 'src_port'
  | 'network' | 'protocol' | 'network_interface' | 'network_interface-type'
  | 'inbound_name' | 'inbound_proto' | 'inbound_port'
  | 'app_name' | 'app_path-regex' | 'app_ancestor-name' | 'app_ancestor-path-regex'
  | 'app_bundle-id' | 'app_signing-id' | 'app_owner-bundle-id'
  | 'rule_set' | 'script_ref' | 'script_inline' | 'match'
type PlaceholderFieldKey = 'domain_geo' | 'dst_ip_geo' | 'inbound_name' | 'rule_set' | 'script_ref' | 'script_inline'
type RuleFieldDef = Omit<RuleField, 'label' | 'description' | 'placeholder' | 'choices'> & {
  i18nKey: RuleFieldKey
  placeholder?: string
  placeholderKey?: PlaceholderFieldKey
  choices?: ChoiceDef[]
}

const RULE_FIELD_DEFS: RuleFieldDef[] = [
  { key: 'domain.name', i18nKey: 'domain_name', group: 'target', aliases: ['DOMAIN'], placeholder: 'www.example.com', input: 'text', selectable: true },
  { key: 'domain.suffix', i18nKey: 'domain_suffix', group: 'target', aliases: ['DOMAIN-SUFFIX'], placeholder: 'example.com', input: 'text', selectable: true },
  { key: 'domain.keyword', i18nKey: 'domain_keyword', group: 'target', aliases: ['DOMAIN-KEYWORD'], placeholder: 'google', input: 'text', selectable: true },
  { key: 'domain.geo', i18nKey: 'domain_geo', group: 'target', aliases: ['GEOSITE'], placeholderKey: 'domain_geo', input: 'options', source: 'site', selectable: true },
  { key: 'dst.ip', i18nKey: 'dst_ip', group: 'target', aliases: ['IP-CIDR', 'IP-CIDR6'], placeholder: '10.0.0.0/8', input: 'text', selectable: true },
  { key: 'dst.ip.geo', i18nKey: 'dst_ip_geo', group: 'target', aliases: ['GEOIP'], placeholderKey: 'dst_ip_geo', input: 'options', source: 'country', selectable: true },
  { key: 'dst.port', i18nKey: 'dst_port', group: 'target', aliases: ['DST-PORT'], placeholder: '443', input: 'text', selectable: true },
  // Source endpoint fields are not yet provided by the extension; hide when adding new rules.
  { key: 'src.ip', i18nKey: 'src_ip', group: 'target', aliases: ['SRC-IP-CIDR'], placeholder: '192.168.0.0/16', input: 'text', selectable: false },
  { key: 'src.mac', i18nKey: 'src_mac', group: 'target', aliases: ['SRC-MAC'], placeholder: '02:11:22:33:44:55', input: 'text', selectable: true },
  { key: 'src.port', i18nKey: 'src_port', group: 'target', aliases: ['SRC-PORT'], placeholder: '5000', input: 'text', selectable: false },
  { key: 'network', i18nKey: 'network', group: 'network', aliases: [], input: 'choice', selectable: true,
    choices: [{ value: 'TCP', label: 'TCP' }, { value: 'UDP', label: 'UDP' }] },
  { key: 'protocol', i18nKey: 'protocol', group: 'network', aliases: [], input: 'choice', selectable: true,
    choices: [
      { value: 'TLS', label: 'TLS' },
      { value: 'QUIC', label: 'QUIC' },
      { value: 'HTTP', label: 'HTTP' },
      { value: 'SSH', label: 'SSH' },
      { value: 'SOCKS4', label: 'SOCKS4' },
      { value: 'TROJAN', label: 'Trojan' },
      { value: 'ANYTLS', label: 'AnyTLS' },
      { value: 'VLESS', label: 'VLESS' },
      { value: 'TUIC', label: 'TUIC' },
      { value: 'SOCKS5', label: 'SOCKS5' },
      { value: 'HTTP-CONNECT', label: 'HTTP CONNECT' },
    ] },
  { key: 'network.interface', i18nKey: 'network_interface', group: 'network', aliases: ['INTERFACE'], input: 'interface', selectable: true },
  { key: 'network.interface-type', i18nKey: 'network_interface-type', group: 'network', aliases: ['INTERFACE-TYPE'], input: 'choice', selectable: true,
    choices: [
      { value: 'WIFI', labelKey: 'wifi' },
      { value: 'WIRED', labelKey: 'wired' },
      { value: 'CELLULAR', labelKey: 'cellular' },
      { value: 'VIRTUAL', labelKey: 'virtual' },
    ] },
  { key: 'inbound.name', i18nKey: 'inbound_name', group: 'network', aliases: ['INBOUND'], placeholderKey: 'inbound_name', input: 'options', source: 'inbound', selectable: true },
  { key: 'inbound.proto', i18nKey: 'inbound_proto', group: 'network', aliases: ['INBOUND-PROTO'], input: 'choice', selectable: true,
    choices: [
      { value: 'SOCKS5', label: 'SOCKS5' },
      { value: 'HTTP', label: 'HTTP' },
      { value: 'TRANSPARENT', labelKey: 'transparent' },
    ] },
  { key: 'inbound.port', i18nKey: 'inbound_port', group: 'network', aliases: ['INBOUND-PORT'], placeholder: '1080', input: 'text', selectable: true },
  { key: 'app.name', i18nKey: 'app_name', group: 'app', aliases: ['PROCESS-NAME'], placeholder: 'Telegram', input: 'text', selectable: true },
  { key: 'app.path-regex', i18nKey: 'app_path-regex', group: 'app', aliases: ['PROCESS-PATH-REGEX'], placeholder: String.raw`(?i)/Google Chrome Beta\.app/`, input: 'text', selectable: true },
  { key: 'app.ancestor-name', i18nKey: 'app_ancestor-name', group: 'app', aliases: ['ANCESTOR-PROCESS-NAME'], placeholder: 'Xcode', input: 'text', selectable: true },
  { key: 'app.ancestor-path-regex', i18nKey: 'app_ancestor-path-regex', group: 'app', aliases: ['ANCESTOR-PROCESS-PATH-REGEX'], placeholder: '^/opt/homebrew/Library/Homebrew/', input: 'text', selectable: true },
  { key: 'app.bundle-id', i18nKey: 'app_bundle-id', group: 'app', aliases: ['BUNDLE-ID'], placeholder: 'org.telegram.desktop', input: 'text', selectable: true },
  { key: 'app.signing-id', i18nKey: 'app_signing-id', group: 'app', aliases: ['SIGNING-ID'], placeholder: 'ru.keepcoder.Telegram', input: 'text', selectable: true },
  { key: 'app.owner-bundle-id', i18nKey: 'app_owner-bundle-id', group: 'app', aliases: ['OWNER-BUNDLE-ID'], placeholder: 'com.google.Chrome', input: 'text', selectable: true },
  { key: 'rule.set', i18nKey: 'rule_set', group: 'other', aliases: ['RULE-SET'], placeholderKey: 'rule_set', input: 'options', source: 'ruleSet', selectable: true },
  { key: 'script.ref', i18nKey: 'script_ref', group: 'other', aliases: [], placeholderKey: 'script_ref', input: 'options', source: 'script', selectable: true },
  { key: 'script.inline', i18nKey: 'script_inline', group: 'other', aliases: [], placeholderKey: 'script_inline', input: 'script', selectable: true },
  { key: 'match', i18nKey: 'match', group: 'other', aliases: [], input: 'none', selectable: true },
]

function materializeField(def: RuleFieldDef): RuleField {
  return {
    key: def.key,
    label: i18n.t(`rules:fields.${def.i18nKey}.label`),
    group: def.group,
    description: i18n.t(`rules:fields.${def.i18nKey}.description`),
    aliases: def.aliases,
    placeholder: def.placeholderKey ? i18n.t(`rules:fields.${def.placeholderKey}.placeholder`) : (def.placeholder ?? ''),
    input: def.input,
    choices: def.choices?.map((choice) => ({
      value: choice.value,
      label: choice.labelKey ? i18n.t(`rules:fields.choices.${choice.labelKey}`) : (choice.label ?? choice.value),
    })),
    source: def.source,
    selectable: def.selectable,
  }
}

export function getRuleFields(): RuleField[] {
  return RULE_FIELD_DEFS.map(materializeField)
}

const FIELD_DEF_BY_TOKEN = new Map<string, RuleFieldDef>(
  RULE_FIELD_DEFS.flatMap((field) =>
    [field.key, ...field.aliases].map((token) => [token.toUpperCase(), field] as const)
  )
)

export const fieldOf = (token: string): RuleField | undefined => {
  const def = FIELD_DEF_BY_TOKEN.get(token.trim().toUpperCase())
  return def ? materializeField(def) : undefined
}

export const BUILTIN_POLICIES = ['PASS', 'DIRECT', 'REJECT'] as const

/** Structured form of a single rule line. Covers "type,value,policy" only; everything else (comments, AND/OR/NOT, etc.) is kept raw. */
export type RuleRow = (
  | { kind: 'simple'; token: string; value: string; policy: string; extra: string }
  | { kind: 'comment'; text: string }
  | { kind: 'raw'; text: string }
) & { enabled?: boolean }

export const DISABLED_RULE_PREFIX = '# disabled: '

export type InlineScriptField = { start: number; end: number; value: string }
type ReferenceField = { start: number; end: number; value: string; kind: 'ruleSet' | 'script' }

export const quoteInlineScript = (value: string) => '"' + value.replaceAll('"', '""') + '"'

/** Scans only the match condition, skipping delimiters inside tag strings and path regexes. */
function scanConditionFields(
  text: string,
  start: number,
  onScript: (field: InlineScriptField) => void,
  onReference?: (field: ReferenceField) => void,
) {
  const prefix = /[^\S\r\n]*(# disabled:)?/y
  prefix.lastIndex = start
  const base = prefix.exec(text)![0].length + start
  const fieldToken = /[^\S\r\n]*([\w.-]+)[^\S\r\n]*/y
  const space = /[^\S\r\n]*/y
  const quoted = /"(?:[^"]|"")*"/y
  const atom = /[^,\r\n)]*/y
  const tag = /(?:"(?:[^"\\\r\n]|\\[^\r\n])*"|[^",)\r\n])*/y

  const skipSpace = (offset: number) => {
    space.lastIndex = offset
    space.exec(text)
    return space.lastIndex
  }

  function scan(offset: number, depth: number): number {
    if (depth >= 64) return offset
    fieldToken.lastIndex = offset
    const token = fieldToken.exec(text)?.[1]?.toUpperCase()
    if (!token) return offset
    const end = fieldToken.lastIndex
    if (token === 'MATCH' || text[end] !== ',') return end
    const valueStart = skipSpace(end + 1)
    if (token === 'AND' || token === 'OR' || token === 'NOT') {
      if (text[valueStart] !== '(') return valueStart
      let cursor = skipSpace(valueStart + 1)
      while (text[cursor] === '(') {
        cursor = skipSpace(scan(cursor + 1, depth + 1))
        if (text[cursor] !== ')') break
        cursor = skipSpace(cursor + 1)
        if (text[cursor] === ')') return cursor + 1
        if (text[cursor] !== ',') break
        cursor = skipSpace(cursor + 1)
      }
      return cursor
    }
    if (token === 'SCRIPT.INLINE') {
      quoted.lastIndex = valueStart
      const value = quoted.exec(text)?.[0]
      if (value) {
        const end = quoted.lastIndex
        const next = text[skipSpace(end)]
        if (next === ',' || next === ')' || next === '\r' || next === '\n' || next === undefined) {
          onScript({ start: valueStart, end, value: value.slice(1, -1).replaceAll('""', '"') })
          return end
        }
      }
      return valueStart
    }
    if (['app.path-regex', 'app.ancestor-path-regex'].includes(fieldOf(token)?.key ?? '')) {
      return pathRegexEnd(text, valueStart)
    }
    const pattern = token === 'TAG' ? tag : atom
    pattern.lastIndex = valueStart
    pattern.exec(text)
    if (onReference && (token === 'RULE-SET' || token === 'RULE.SET' || token === 'SCRIPT.REF')) {
      const value = text.slice(valueStart, pattern.lastIndex).trimEnd()
      if (value) onReference({ start: valueStart, end: valueStart + value.length, value, kind: token === 'SCRIPT.REF' ? 'script' : 'ruleSet' })
    }
    return pattern.lastIndex
  }

  return scan(base, 0)
}

function pathRegexEnd(text: string, start: number) {
  let groups = 0, classes = 0, braces = 0
  let index = start
  for (; index < text.length; index++) {
    const ch = text[index]
    if (ch === '\r' || ch === '\n') break
    if (ch === '\\') { index++; continue }
    if (ch === '[') classes++
    else if (ch === ']' && classes > 0) classes--
    else if (classes > 0) continue
    else if (ch === '(') groups++
    else if (ch === ')') {
      if (groups === 0) break
      groups--
    } else if (ch === '{') braces++
    else if (ch === '}' && braces > 0) braces--
    else if (ch === ',' && groups === 0 && braces === 0) break
  }
  return index
}

/** Extracts the target outbound using editor condition boundaries for offline previews while keeping the raw rule text. */
export function ruleTargetField(line: string) {
  const end = scanConditionFields(line, 0, () => {})
  const tail = /^\s*,\s*([^,()]+?)(?=\s*(?:,|$))/.exec(line.slice(end))
  if (!tail) return null
  const start = end + tail[0].length - tail[1].length
  return { start, end: start + tail[1].length, value: tail[1] }
}

export function inlineScriptFields(text: string): InlineScriptField[] {
  const fields: InlineScriptField[] = []
  scanConditionFields(text, 0, (field) => fields.push(field))
  return fields
}

export function referenceFields(text: string): ReferenceField[] {
  const fields: ReferenceField[] = []
  scanConditionFields(text, 0, () => {}, (field) => fields.push(field))
  return fields
}

export const ruleSetFields = (text: string) => referenceFields(text).filter(({ kind }) => kind === 'ruleSet')

/** Preserves comments and blank lines while keeping multiline inline expressions in a single rule entry. */
export function storedRuleLines(rules: string[] | string): string[] {
  if (Array.isArray(rules)) return [...rules]
  const lines: string[] = []
  let start = 0
  while (true) {
    let searchFrom = start
    scanConditionFields(rules, start, ({ end }) => { searchFrom = end })
    const end = rules.indexOf('\n', searchFrom)
    if (end === -1) {
      lines.push(rules.slice(start))
      return lines
    }
    lines.push(rules.slice(start, rules[end - 1] === '\r' ? end - 1 : end))
    start = end + 1
  }
}

function structuredRule(line:string): Record<string, any> | undefined {
  if (!line.trimStart().startsWith('{')) return undefined
  try { const parsed=JSON.parse(line);return parsed && typeof parsed === 'object' && parsed.action?.type === 'route' && parsed.when !== undefined ? parsed : undefined } catch { return undefined }
}

export function ruleEntries(rules: string[] | string) {
  return storedRuleLines(rules).flatMap((line, index) => {
    const trimmed = line.trim()
    const object = structuredRule(trimmed)
    if(object) return [{text:trimmed,enabled:object.enabled!==false,line:index}]
    const enabled = !trimmed.startsWith('# disabled:')
    const text = enabled ? trimmed : trimmed.slice('# disabled:'.length).trimStart()
    return text && !text.startsWith('#') ? [{ text, enabled, line: index }] : []
  })
}

export function setRuleEnabled(line: string, enabled: boolean): string {
  const object=structuredRule(line)
  if(object){if(enabled)delete object.enabled;else object.enabled=false;return JSON.stringify(object)}
  if (enabled) return line.trimStart().startsWith('# disabled:')
    ? line.trimStart().slice('# disabled:'.length).replace(/^ /, '') : line
  return line.trimStart().startsWith('# disabled:') ? line : DISABLED_RULE_PREFIX + line
}

export function parseRow(line: string): RuleRow | null {
  const object=structuredRule(line)
  if(object)return {kind:'raw',text:line.trim(),enabled:object.enabled!==false}
  if (line.trimStart().startsWith('# disabled:')) {
    const row = parseActiveRow(setRuleEnabled(line, true))
    if (row && row.kind !== 'comment') return { ...row, enabled: false }
  }
  return parseActiveRow(line)
}

function parseActiveRow(line: string): RuleRow | null {
  const text = line.trim()
  if (text === '') return null
  if (text.startsWith('#')) return { kind: 'comment', text }
  const firstComma = text.indexOf(',')
  const token = text.slice(0, firstComma).trim()
  if (fieldOf(token)?.input === 'script') {
    const script = inlineScriptFields(text)[0]
    const target = script && /^\s*,\s*([^,()]+)(?:,(.*))?$/s.exec(text.slice(script.end))
    const policy = target?.[1].trim()
    if (script && target && policy) {
      return { kind: 'simple', token, value: script.value, policy, extra: target[2]?.trim() ?? '' }
    }
    return { kind: 'raw', text }
  }
  // Tag conditions may contain delimiters inside strings; keep the full raw line.
  if (/^TAG\s*,/i.test(text)) return { kind: 'raw', text }
  if (['app.path-regex', 'app.ancestor-path-regex'].includes(fieldOf(text.slice(0, firstComma))?.key ?? '')) {
    const lastComma = text.lastIndexOf(',')
    if (lastComma > firstComma) {
      return { kind: 'simple', token: text.slice(0, firstComma).trim(), value: text.slice(firstComma + 1, lastComma).trim(), policy: text.slice(lastComma + 1).trim(), extra: '' }
    }
  }
  if (!text.includes('(') && !text.includes(')')) {
    const parts = text.split(',').map((part) => part.trim())
    const field = fieldOf(parts[0])
    if (field?.input === 'none' && parts.length === 2) {
      return { kind: 'simple', token: parts[0], value: '', policy: parts[1], extra: '' }
    }
    if (field && field.input !== 'none' && parts.length >= 3) {
      return {
        kind: 'simple',
        token: parts[0],
        value: parts[1],
        policy: parts[2],
        extra: parts.slice(3).join(','),
      }
    }
  }
  return { kind: 'raw', text }
}

export function formatRow(row: RuleRow): string {
  const text = formatActiveRow(row)
  return structuredRule(text) ? setRuleEnabled(text,row.enabled!==false) : row.enabled === false ? DISABLED_RULE_PREFIX + text : text
}

function formatActiveRow(row: RuleRow): string {
  if (row.kind !== 'simple') return row.text
  const field = fieldOf(row.token)
  const head = field?.input === 'none'
    ? [row.token]
    : [row.token, field?.input === 'script' ? quoteInlineScript(row.value) : row.value]
  return [...head, row.policy, ...(row.extra ? [row.extra] : [])].join(',')
}

/** Returns true for rule entries (including disabled rules, excluding comments). */
export const isRule = (row: RuleRow) => row.kind !== 'comment'

/** Maps active-rule detection results back to list indices that include disabled rules. */
export function mapRuleDetection(rules: string[] | string, value: RuleDetectionResult) {
  const entries = ruleEntries(rules)
  let activeIndex = 0
  let matchedIndex: number | null = null
  const matches = entries.map((entry, index) => {
    if (!entry.enabled) return false
    if (activeIndex === value.matchedIndex) matchedIndex = index
    return value.matches[activeIndex++]
  })
  return { value: { ...value, matchedIndex, matches }, rules: entries }
}
