import { i18n } from './i18n'

export type DnsRecordSource = 'observed' | 'hijacked' | 'listener'
export type DnsRecordQuery = {
  before?: number
  limit?: number
  since?: number
  until?: number
  source?: DnsRecordSource
  application?: string
  failed?: boolean
  search?: string
}
export type DnsRecordRequest =
  | { kind: 'list'; query: DnsRecordQuery }
  | { kind: 'detail'; id: number }
  | { kind: 'settings'; enabled?: boolean }
  | { kind: 'clear' }
export type DnsRecord = {
  id: number
  time: number
  elapsedMs: number | null
  source: DnsRecordSource
  transport: string
  encryptedProtocol?: 'dot' | 'doh' | 'doq'
  instanceId: string | null
  connectionId: string | null
  appName: string
  appIdentifier: string
  appPath: string
  client: string | null
  server: string | null
  route: string | null
  answeredBy: string | null
  resolver: string | null
  name: string
  kind: string
  responseCode: string | null
  outcome: string
  answers: string[]
}
export type DnsResource = { name: string; kind: string; class: string; ttl: number; data: string }
export type DnsMessage = {
  id: number
  response: boolean
  opCode: string
  responseCode: string
  flags: string[]
  questions: Array<{ name: string; kind: string; class: string }>
  answers: DnsResource[]
  authorities: DnsResource[]
  additionals: DnsResource[]
  edns?: { version: number; maxPayload: number; dnssecOk: boolean; options: string[] }
}
export type DnsAttempt = { resolver: string; protocol: string; server?: string; outcome: string; elapsedMs: number }
export type DnsRecordDetail = DnsRecord & {
  request: DnsMessage | null
  response: DnsMessage | null
  requestWire: string
  responseWire: string | null
  attempts: DnsAttempt[]
}
export type DnsRecordPage = {
  enabled: boolean
  storageError: string | null
  dropped: number
  evicted: number
  interrupted: boolean
  persistedAt: number | null
  availableSince: number | null
  items: DnsRecord[]
  next: number | null
  detail: DnsRecordDetail | null
}

export function getDnsRecordSourceLabel(source: DnsRecordSource): string {
  return i18n.t(`dns:records.sources.${source}`)
}

const KNOWN_ANSWERED_BY = new Set([
  'upstream', 'memoryCache', 'restoredCache', 'fakeIp', 'local', 'admission', 'unsupported',
])

export function getDnsAnsweredByLabel(value: string): string {
  return KNOWN_ANSWERED_BY.has(value) ? i18n.t(`dns:records.answeredBy.${value}` as never) : value
}

const KNOWN_OUTCOMES = new Set([
  'answer', 'nxDomain', 'noData', 'serverError', 'refused', 'timeout',
  'transportError', 'invalidResponse', 'cancelled', 'networkUnavailable', 'overloaded', 'noResponse',
])

export function getDnsOutcomeLabel(outcome: string): string {
  return KNOWN_OUTCOMES.has(outcome) ? i18n.t(`dns:records.outcomes.${outcome}` as never) : outcome
}
const failures = new Set(['serverError', 'refused', 'timeout', 'transportError', 'invalidResponse', 'networkUnavailable', 'overloaded', 'noResponse'])
export const dnsRecordFailed = (outcome: string) => failures.has(outcome)

/** Strips the trailing root dot from a DNS query name. */
export const dnsName = (name: string) => (name.length > 1 && name.endsWith('.') ? name.slice(0, -1) : name)

/** Formats a hex wire packet into 16-byte rows with offsets. */
export function formatWire(hex: string): string {
  const bytes = hex.match(/../g) ?? []
  const lines: string[] = []
  for (let offset = 0; offset < bytes.length; offset += 16) {
    lines.push(`${offset.toString(16).padStart(4, '0')}  ${bytes.slice(offset, offset + 16).join(' ')}`)
  }
  return lines.join('\n')
}
