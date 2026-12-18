import type { DnsMatch, DnsRoutingRule } from '@/types'
import { i18n } from './i18n'

const DNS_MATCH_FIELD_DEFS = [
  { key: 'domain.name', i18nKey: 'domain_name', placeholder: 'api.example.com' },
  { key: 'domain.suffix', i18nKey: 'domain_suffix', placeholder: 'example.com' },
  { key: 'domain.geo', i18nKey: 'domain_geo', placeholder: 'cn' },
  { key: 'query.type', i18nKey: 'query_type', placeholder: 'AAAA' },
  { key: 'inline_script', i18nKey: 'inline_script', placeholder: "query.type === 'AAAA' && geosite(query.domain, 'cn')" },
] as const

export type DnsMatchKind = (typeof DNS_MATCH_FIELD_DEFS)[number]['key']

export type DnsMatchField = {
  key: DnsMatchKind
  label: string
  description: string
  placeholder: string
}

export function getDnsMatchFields(): DnsMatchField[] {
  return DNS_MATCH_FIELD_DEFS.map((field) => ({
    key: field.key,
    label: i18n.t(`dns:routing.fields.${field.i18nKey}.label`),
    description: i18n.t(`dns:routing.fields.${field.i18nKey}.description`),
    placeholder: field.placeholder,
  }))
}

export const DNS_QUERY_TYPES = ['A', 'AAAA', 'HTTPS', 'SVCB', 'CNAME', 'MX', 'TXT', 'NS', 'SOA', 'PTR', 'SRV', 'CAA', 'NAPTR', 'TLSA', 'DS', 'DNSKEY', 'RRSIG', 'NSEC', 'NSEC3', 'NSEC3PARAM', 'CERT', 'HINFO', 'NULL', 'OPENPGPKEY', 'SSHFP', 'CSYNC', 'ANAME', 'CDS', 'CDNSKEY', 'SMIMEA', 'TSIG', 'DNAME', 'KEY', 'SIG', 'AXFR', 'IXFR', 'ANY'] as const

export function dnsMatchEntry(match: DnsMatch): [DnsMatchKind, string[] | string] {
  return Object.entries(match)[0] as [DnsMatchKind, string[] | string]
}

export function makeDnsMatch(kind: DnsMatchKind, value: string[] | string): DnsMatch {
  return kind === 'inline_script'
    ? { inline_script: typeof value === 'string' ? value : '' }
    : { [kind]: Array.isArray(value) ? value : [] } as DnsMatch
}

const cleanList = (values: string[]) => values.flatMap((value) => value.split(/\r?\n/)).map((value) => value.trim()).filter(Boolean)

export function cleanDnsRule(rule: DnsRoutingRule): DnsRoutingRule {
  // Preserve unknown conditions so validation reports an error instead of silently dropping fields during normalization.
  const match = Object.fromEntries(Object.entries(rule.match ?? {}).map(([key, value]) => [
    key, key !== 'inline_script' && Array.isArray(value) ? cleanList(value) : value,
  ])) as DnsMatch
  return {
    ...rule,
    match,
    ...(rule.geosite === undefined ? {} : { geosite: cleanList(rule.geosite) }),
    upstream: cleanList(rule.upstream),
  }
}

export function dnsMatchError(rule: DnsRoutingRule): string | null {
  if (!rule.match || typeof rule.match !== 'object' || Array.isArray(rule.match) || Object.keys(rule.match).length !== 1)
    return i18n.t('dns:routing.errors.oneCondition')
  const [kind, value] = Object.entries(rule.match)[0]
  if (kind === 'script') return i18n.t('dns:routing.errors.namedScriptUnsupported')
  if (!DNS_MATCH_FIELD_DEFS.some((field) => field.key === kind)) return i18n.t('dns:routing.errors.invalidKind')
  if (kind === 'inline_script') {
    if (typeof value !== 'string' || !value.trim()) return i18n.t('dns:routing.errors.scriptRequired')
  } else {
    if (!Array.isArray(value) || !value.length || value.some((item) => typeof item !== 'string' || !item.trim()))
      return i18n.t('dns:routing.errors.valuesRequired')
    if (kind === 'query.type' && value.some((item: string) => item !== '*' && !DNS_QUERY_TYPES.some((type) => type === item.toUpperCase())))
      return i18n.t('dns:routing.errors.invalidQueryType')
    if (kind !== 'domain.geo' && kind !== 'query.type' && value.some((item: string) => !validDomain(item)))
      return i18n.t('dns:routing.errors.invalidDomain')
  }
  if (rule.geosite !== undefined) {
    if (!Array.isArray(rule.geosite) || rule.geosite.some((item) => typeof item !== 'string' || !item.trim()))
      return i18n.t('dns:routing.errors.invalidGeosite')
    if (kind !== 'inline_script' && rule.geosite.length) return i18n.t('dns:routing.errors.geositeOnlyForInlineScript')
  }
  return null
}

function validDomain(value: string): boolean {
  if (value !== value.trim() || /[\s\p{Cc}*?,/:#@[\]\\]/u.test(value) || value.startsWith('.')) return false
  try {
    const domain = new URL(`http://${value}`).hostname.replace(/\.$/, '')
    return domain.length > 0 && domain.length <= 253 && domain.split('.').every((label) => label.length > 0 && label.length <= 63)
  } catch { return false }
}
