import { expect, test } from 'bun:test'
import { cleanDnsRule, dnsMatchError, DNS_QUERY_TYPES } from '../src/lib/dns-routing'
import type { DnsRoutingRule } from '../src/types'

test('accepts only a single implemented DNS match condition and rejects named scripts', () => {
  for (const match of [{}, { 'domain.name': ['a.test'], 'domain.geo': ['cn'] }, { unknown: [] }, { 'query.type': [] }, { 'query.type': ['BAD'] }, { inline_script: '' }, { 'domain.suffix': ['*.test'] }]) {
    expect(dnsMatchError({ match, upstream: ['dns'] } as DnsRoutingRule)).not.toBeNull()
  }
  expect(dnsMatchError({ match: { script: 'later' }, upstream: ['dns'] } as unknown as DnsRoutingRule)).not.toBeNull()
  for (const type of DNS_QUERY_TYPES) expect(dnsMatchError({ match: { 'query.type': [type] }, upstream: ['dns'] })).toBeNull()
})

test('cleaning DNS rules preserves inline script source, geosite declarations, and upstream order', () => {
  const code = "\nquery.domain === 'example.test' ||\n  query.type === 'AAAA'\n"
  expect(cleanDnsRule({ match: { inline_script: code }, geosite: [' cn ', ''], upstream: [' second ', 'first'] })).toEqual({
    match: { inline_script: code }, geosite: ['cn'], upstream: ['second', 'first'],
  })
  expect(cleanDnsRule({ match: { 'domain.suffix': [' a.test\nb.test ', ''] }, upstream: ['dns'] }).match).toEqual({ 'domain.suffix': ['a.test', 'b.test'] })
  expect(dnsMatchError({ match: { 'domain.geo': ['cn'] }, geosite: ['google'], upstream: ['dns'] })).not.toBeNull()
  const malformed = { match: { 'domain.geo': ['cn'], unknown: ['value'] }, upstream: ['dns'] } as unknown as DnsRoutingRule
  expect(dnsMatchError(cleanDnsRule(malformed))).not.toBeNull()
})
