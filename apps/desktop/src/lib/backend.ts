import { dnsRuleToDocument, documentToForm, formToDocument, outboundToDocument, proxyToDocument, proxyToForm } from './config-document'
import type { OutboundEdit, OutboundEditResult } from './outbound-edit'
import type { DiagnosticRequest, DiagnosticSnapshot } from './network-diagnostics'
import type { RuleUsageRequest, RuleUsageSnapshot } from './rule-usage'
import type { EventRequest, EventPage } from './runtime-events'
import type { UsageRequest, UsageSnapshot } from './usage'
import type { LinkCheckRequest, LinkCheckSnapshot } from './link-check'
import type { DnsQualityQuery, DnsQualitySnapshot } from './dns-quality'
import type { DnsRecordPage, DnsRecordRequest } from './dns-records'
import type { QualityQuery, QualitySnapshot } from './quality'
import type { HistoryPage, HistoryRequest } from './history'
import type { IpInfo } from './ip-info'
import type { ProxyShare, UriImportItem } from './proxy-share'
import type { CaptureSettings, CaptureStatus } from './capture-settings'
import { Channel, invoke, isTauri } from '@tauri-apps/api/core'
import type { ConnectionSnapshot, CoreMemoryUsage, DataUsage, DnsRoutingRule, NetworkService, ProxyConfig, ProxyLogEvent, ProxyNode, ProxyStatus, RoutingMode, RuleDetectionInput, RuleDetectionResult, TrafficRateSample } from '@/types'
import type { ConfigDocument } from '@/lib/config-v1.generated'

import { remoteAddress, remoteBackends } from './remote-backends'
import { formatBackendMessage, i18n } from './i18n'

export type DnsDetection = {
  matchedIndex: number | null
  matchedBy: 'domain.name' | 'domain.suffix' | 'domain.geo' | 'query.type' | 'inline_script' | 'fallback' | 'all' | 'trafficRules'
  upstream: string[]
  fakeIp: boolean
}

/** Optimistic concurrency guard for write operations; an instance change indicates the backend restarted. */
export type Expected = { expectedRevision?: number; expectedInstance?: string }

export type ProxyLatencyResult = { name: string; latencyMs: number | null; country?: string | null; error: string | null }

export type BandwidthSample = { bytes: number; durationMs: number; mbps: number }
export type RatePoint = { elapsedMs: number; mbps: number }
export type ProxySpeedTest = {
  id: string
  name: string
  running: boolean
  phase: 'connecting' | 'metadata' | 'latency' | 'download' | 'upload' | 'complete' | 'cancelled' | 'failed'
  connectionMs: number | null
  latencySamples: Array<number | null>
  latencyMs: number | null
  jitterMs: number | null
  downloadSamples: BandwidthSample[]
  uploadSamples: BandwidthSample[]
  downloadStartupMbps: number | null
  uploadStartupMbps: number | null
  downloadSustained: BandwidthSample | null
  uploadSustained: BandwidthSample | null
  downloadSeries: RatePoint[]
  uploadSeries: RatePoint[]
  downloadedBytes: number
  uploadedBytes: number
  elapsedMs: number
  serverLocation: string | null
  network: {
    clientIp: string | null
    asn: number | null
    asOrganization: string | null
    country: string | null
    city: string | null
    region: string | null
    colo: { iata: string | null; city: string | null; region: string | null; cca2: string | null } | null
  } | null
  errors: string[]
  error: string | null
}

/** Transport between the UI and backend: Tauri IPC in the desktop app, or the local HTTP control API in WebUI. */
export interface Backend {
  setManagementPassword?(password: string): Promise<void>
  providers(request: { operation: 'read' } | { operation: 'update'; id: string }): Promise<import('@/types').ProviderSnapshot[]>
  discoverProvider?(target: string, authorization?: string): Promise<import('@/types').ProviderDiscoveryResult>
  applicationUsage(request: UsageRequest): Promise<UsageSnapshot>
  ruleUsage(request: RuleUsageRequest): Promise<RuleUsageSnapshot>
  /** Backend-saved config remains authoritative even while the proxy is disabled. */
  readonly ownsConfig: boolean
  status(): Promise<ProxyStatus>
  memoryUsage(): Promise<CoreMemoryUsage>
  dataUsage?(): Promise<DataUsage>
  savedConfig(): Promise<unknown | null>
  quality(query: QualityQuery): Promise<QualitySnapshot>
  resetQuality(): Promise<void>
  runtimeEvents(request: EventRequest): Promise<EventPage>
  tlsCapture(request: import('./tls-capture').CaptureRequest): Promise<unknown>
  installTlsCertificate?(expectedVersion: number, fingerprint: string): Promise<void>
  networkDiagnostics(request: DiagnosticRequest): Promise<DiagnosticSnapshot | DiagnosticSnapshot[] | null>
  linkCheck(request: LinkCheckRequest): Promise<LinkCheckSnapshot>
  dnsQuality(query: DnsQualityQuery): Promise<DnsQualitySnapshot>
  dnsQuery?(name: string, kind?: string): Promise<{ answer: string | null }>
  resetDnsQuality(): Promise<void>
  dnsRecords(request: DnsRecordRequest): Promise<DnsRecordPage>
  history(request: HistoryRequest): Promise<HistoryPage>
  connections(): Promise<ConnectionSnapshot>
  connectionRates(id: string, instanceId: string): Promise<TrafficRateSample[] | null>
  closeConnection(id: string): Promise<void>
  closeAllConnections(): Promise<void>
  dnsStatus(): Promise<boolean>
  setDnsEnabled(enabled: boolean): Promise<boolean>
  captureSettings?(config: ConfigDocument): Promise<CaptureStatus>
  setCaptureSettings?(settings: CaptureSettings, config: ConfigDocument): Promise<ProxyStatus>
  /** Returns an unsubscribe function. */
  subscribeLogs(onEvent: (event: ProxyLogEvent) => void): Promise<() => void>
  setProxyEnabled(enabled: boolean, config: ConfigDocument | null, expected: Expected): Promise<ProxyStatus>
  applyConfig(config: ConfigDocument, expected: Expected): Promise<ProxyStatus>
  validateConfig(config: ConfigDocument): Promise<void>
  validateDnsRule(rule: DnsRoutingRule): Promise<void>
  editOutbound(request: OutboundEdit): Promise<OutboundEditResult>
  parseProxyUris(text: string): Promise<UriImportItem[]>
  shareProxyUri(proxy: ProxyNode): Promise<ProxyShare>
  /** Streams completed results to `onResult` one by one; if unsupported, returns all results together upon completion. */
  detectProxyLatency(config: ProxyConfig, onResult?: (result: ProxyLatencyResult) => void): Promise<ProxyLatencyResult[]>
  startProxySpeedTest(config: ProxyConfig, name: string): Promise<ProxySpeedTest>
  proxySpeedTestStatus(id: string): Promise<ProxySpeedTest>
  stopProxySpeedTest(id: string): Promise<void>
  detectRules?(config: ProxyConfig, input: RuleDetectionInput): Promise<RuleDetectionResult>
  detectDns?(config: ConfigDocument, mode: RoutingMode | null, domain: string, recordType?: string): Promise<DnsDetection>
  configWarnings(config: ConfigDocument): Promise<string[]>
  appIcon(path: string): Promise<string | null>
  networkServices(): Promise<NetworkService[]>
  geositeCategories(): Promise<string[]>
  ipInfo?(ip: string): Promise<IpInfo>
  setMenuConfig?(config: ConfigDocument): Promise<void>
}

const formImports = (items: UriImportItem[]) => items.map(item => ({ ...item, proxy: item.proxy && proxyToForm(item.proxy) }))
const formSnapshots = (items: import('@/types').ProviderSnapshot[]) => items.map(item => ({ ...item, resources: { ...item.resources, proxies: item.resources.proxies.map(proxyToForm) } }))
const encodeEdit = (request: OutboundEdit) => ({ ...request, config: formToDocument(request.config), replacement: request.replacement && outboundToDocument(request.resource, request.replacement) })
type DocumentEditResult=Omit<OutboundEditResult,"config"> & {config?:ConfigDocument}
const decodeEdit = (reply: DocumentEditResult) => ({ ...reply, config: reply.config && documentToForm(reply.config) })
// Coalesce map lookups from one render into bounded service requests.
type Lookup = { ip: string; resolve: (info: IpInfo) => void; reject: (error: unknown) => void }
let pendingIps: Lookup[] = []
function desktopIpInfo(ip: string) {
  return new Promise<IpInfo>((resolve, reject) => {
    pendingIps.push({ ip, resolve, reject })
    if (pendingIps.length !== 1) return
    queueMicrotask(async () => {
      const pending = pendingIps
      pendingIps = []
      for (let i = 0; i < pending.length; i += 256) {
        const batch = pending.slice(i, i + 256)
        try {
          const results = await invoke<IpInfo[]>('ip_info_batch', { ips: batch.map(item => item.ip) })
          batch.forEach((item, index) => item.resolve(results[index]))
        } catch (error) {
          batch.forEach(item => item.reject(error))
        }
      }
    })
  })
}

const tauri: Backend = {
  setManagementPassword: (password) => invoke('set_management_password', { password }),
  providers: (request) => invoke<import('@/types').ProviderSnapshot[]>('providers', { request }).then(formSnapshots),
  discoverProvider: (target, authorization) => invoke<import('@/types').ProviderDiscoveryResult>('providers', { request: { operation: 'discover', target, authorization: authorization?.trim() || undefined } }),
  applicationUsage: (request) => invoke('application_usage', { request }),
  ruleUsage: (request) => invoke('rule_usage', { request }),
  history: (request) => invoke('connection_history', { request }),
  quality: (query) => invoke('proxy_quality', { query }),
  resetQuality: () => invoke('reset_proxy_quality'),
  runtimeEvents: (request) => invoke('runtime_events', { request }),
  tlsCapture: (request) => invoke('tls_capture', { request }),
  installTlsCertificate: (expectedVersion, fingerprint) => invoke('install_tls_certificate', { expectedVersion, fingerprint }),
  networkDiagnostics: (request) => invoke('network_diagnostics', { request }),
  linkCheck: (request) => invoke('link_check', { request }),
  dnsQuality: (query) => invoke('dns_quality', { query }),
  dnsQuery: (name, kind) => invoke('dns_query', { name, kind }),
  resetDnsQuality: () => invoke('reset_dns_quality'),
  dnsRecords: (request) => invoke('dns_records', { request }),
  ownsConfig: false,
  status: () => invoke<ProxyStatus>('proxy_status'),
  memoryUsage: () => invoke('memory_usage'),
  dataUsage: () => invoke('data_usage'),
  savedConfig: () => invoke<unknown | null>('saved_config'),
  connections: () => invoke<ConnectionSnapshot>('get_connections'),
  connectionRates: (id, instanceId) => invoke('get_connection_rates', { id, instanceId }),
  closeConnection: (id) => invoke('close_connection', { id }),
  closeAllConnections: () => invoke('close_all_connections'),
  dnsStatus: () => invoke<boolean>('dns_status'),
  setDnsEnabled: (enabled) => invoke<boolean>('set_dns_enabled', { enabled }),
  captureSettings: (config) => invoke<CaptureStatus>('capture_settings', { config }),
  setCaptureSettings: (settings, config) => invoke<ProxyStatus>('set_capture_settings', { settings, config }),
  async subscribeLogs(onEvent) {
    const channel = new Channel<ProxyLogEvent>()
    channel.onmessage = onEvent
    const id = await invoke<number>('subscribe_logs', { onEvent: channel })
    return () => void invoke('unsubscribe_logs', { id })
  },
  setProxyEnabled: (enabled, config, expected) =>
    invoke<ProxyStatus>('set_proxy_enabled', { enabled, config, ...expected }),
  applyConfig: (config, expected) => invoke<ProxyStatus>('reload_config', { config, ...expected }),
  validateConfig: (config) => invoke('validate_config', { config }),
  validateDnsRule: (rule) => invoke('validate_dns_rule', { rule:dnsRuleToDocument(rule) }),
  editOutbound: (request) => invoke<DocumentEditResult>('edit_outbound', { request: encodeEdit(request) }).then(decodeEdit),
  parseProxyUris: (text) => invoke<UriImportItem[]>('parse_proxy_uris', { text }).then(formImports),
  shareProxyUri: (proxy) => invoke('share_proxy_uri', { proxy: proxyToDocument(proxy) }),
  detectProxyLatency(config, onResult) {
    const channel = new Channel<ProxyLatencyResult>()
    if (onResult) channel.onmessage = onResult
    return invoke('detect_proxy_latency', { config: formToDocument(config), onResult: channel })
  },
  startProxySpeedTest: (config, name) => invoke('start_proxy_speedtest', { config: formToDocument(config), name }),
  proxySpeedTestStatus: (id) => invoke('proxy_speedtest_status', { id }),
  stopProxySpeedTest: (id) => invoke('stop_proxy_speedtest', { id }),
  detectRules: (config, input) => invoke('detect_rules', { config: formToDocument(config), input }),
  detectDns: (config, mode, domain, recordType) => invoke('detect_dns', { config, mode, domain, recordType }),
  configWarnings: (config) => invoke<string[]>('config_warnings', { config }),
  appIcon: (path) => invoke<string | null>('get_app_icon', { path }),
  networkServices: () => invoke<NetworkService[]>('list_network_services'),
  geositeCategories: () => invoke<string[]>('list_geosite_categories'),
  ipInfo: desktopIpInfo,
  setMenuConfig: (config) => invoke('set_menu_config', { config }),
}

/** When `missing` is provided, a 404 response returns it instead of throwing. */
async function request<T>(
  method: string,
  path: string,
  options: { body?: unknown; revision?: number; missing?: T } = {},
): Promise<T> {
  let status: number
  let payload: unknown
  if (remoteAddress) {
    const reply = await remoteBackends.request(remoteAddress, method, path, options)
    status = reply.status
    payload = reply.body
  } else {
    const headers: Record<string, string> = {}
    if (options.body !== undefined) headers['Content-Type'] = 'application/json'
    if (options.revision !== undefined) headers['If-Match'] = `"${options.revision}"`
    let response: Response
    try {
      response = await fetch(`/api/v1/${path}`, {
        method,
        headers,
        body: options.body === undefined ? undefined : JSON.stringify(options.body),
      })
    } catch {
      throw i18n.t('validation:backend.unreachable')
    }
    status = response.status
    payload = status === 204 ? undefined : await response.json().catch(() => null)
  }
  if (status === 401 && !path.startsWith('auth/')) {
    window.dispatchEvent(new Event(managementSessionChanged))
  }
  if (status === 204) return undefined as T
  if (status === 404 && 'missing' in options) return options.missing as T
  if (status < 200 || status >= 300) {
    const errPayload = payload as {
      error?: string
      errorCode?: string
      errorParams?: Record<string, string>
    } | null
    const fallback = errPayload?.error ?? i18n.t('validation:backend.requestFailed', { status })
    throw formatBackendMessage(errPayload?.errorCode, errPayload?.errorParams, fallback)
  }
  return payload as T
}

export const managementSessionChanged = 'cage-management-session-changed'

export const webManagement = {
  session: () => request<{ configured: boolean; authenticated: boolean; lanHttp?: boolean }>('GET', 'auth/session'),
  async login(password: string) {
    if (remoteAddress) await remoteBackends.connect(remoteAddress, password)
    else await request<void>('POST', 'auth/login', { body: { password } })
  },
  async logout() {
    await request<void>('POST', 'auth/logout')
    window.dispatchEvent(new Event(managementSessionChanged))
  },
}

/** Computes transfer rates from consecutive samples for legacy backends. */
let sample: { instance: string; time: number; upload: number; download: number } | null = null

export const http: Backend = {
  providers: (body) => request<import('@/types').ProviderSnapshot[]>('POST', 'providers', { body }).then(formSnapshots),
  discoverProvider: (target, authorization) => request<import('@/types').ProviderDiscoveryResult>('POST', 'providers', { body: { operation: 'discover', target, authorization: authorization?.trim() || undefined } }),
  applicationUsage: (body) => request('POST', 'application-usage', { body }),
  ruleUsage: (body) => request('POST', 'rule-usage', { body }),
  history: (body) => request('POST', 'history', { body }),
  quality: (query) => request('POST', 'quality', { body: query }),
  resetQuality: () => request('POST', 'quality/reset'),
  runtimeEvents: (body) => request('POST', 'runtime-events', { body }),
  tlsCapture: (body) => request('POST', 'tls-capture', { body }),
  networkDiagnostics: (body) => request('POST', 'network-diagnostics', { body }),
  linkCheck: (body) => request('POST', 'link-checks', { body }),
  dnsQuality: (query) => request('POST', 'dns/quality', { body: query }),
  dnsQuery: (name, kind) => request('POST', 'dns/query', { body: { name, type: kind || undefined } }),
  resetDnsQuality: () => request('POST', 'dns/quality/reset'),
  dnsRecords: (body) => request('POST', 'dns/records', { body }),
  ownsConfig: true,
  status: () => request<ProxyStatus>('GET', 'status'),
  memoryUsage: () => request('GET', 'memory-usage'),
  dataUsage: () => request('GET', 'data-usage'),
  savedConfig: () => request<unknown>('GET', 'config', { missing: null }),
  async connections() {
    const snapshot = await request<ConnectionSnapshot & { instanceId?: string }>('GET', 'connections')
    const now = performance.now()
    const { stats } = snapshot
    const instance = snapshot.instanceId ?? ''
    if (snapshot.rateHistory === undefined && sample && sample.instance === instance && now - sample.time >= 50) {
      const seconds = (now - sample.time) / 1000
      stats.uploadSpeed = Math.max(0, Math.round((stats.totalUploadBytes - sample.upload) / seconds))
      stats.downloadSpeed = Math.max(0, Math.round((stats.totalDownloadBytes - sample.download) / seconds))
    }
    sample = { instance, time: now, upload: stats.totalUploadBytes, download: stats.totalDownloadBytes }
    return snapshot
  },
  connectionRates: (id, instanceId) => request('GET', `connections/${encodeURIComponent(instanceId)}/${encodeURIComponent(id)}/rates`),
  closeConnection: (id) => request('DELETE', `connections/${encodeURIComponent(id)}`),
  closeAllConnections: () => request('DELETE', 'connections'),
  dnsStatus: async () => false,
  setDnsEnabled: async () => {
    throw i18n.t('validation:backend.dnsLogsUnsupported')
  },
  subscribeLogs: async () => () => {},
  async setProxyEnabled(enabled, config, expected) {
    let status = await http.status()
    let revision = observedRevision(status, expected)
    if (enabled && config) {
      status = await request<ProxyStatus>('PUT', 'config', { body: config, revision })
      revision = status.revision
    }
    if (enabled === status.enabled) return status
    return request<ProxyStatus>('PUT', 'proxy', { body: { enabled }, revision })
  },
  async applyConfig(config, expected) {
    const revision = observedRevision(await http.status(), expected)
    return request<ProxyStatus>('PUT', 'config', { body: config, revision })
  },
  validateConfig: (config) => request('POST', 'config/validate', { body: config }),
  validateDnsRule: (rule) => request('POST', 'dns/rules/validate', { body: dnsRuleToDocument(rule) }),
  editOutbound: (body) => request<DocumentEditResult>('POST', 'config/outbound-edit', { body: encodeEdit(body) }).then(decodeEdit),
  parseProxyUris: (text) => request<UriImportItem[]>('POST', 'proxies/uri/parse', { body: { text } }).then(formImports),
  shareProxyUri: (proxy) => request('POST', 'proxies/uri/share', { body: proxyToDocument(proxy) }),
  detectProxyLatency: (config) => request('POST', 'proxies/latency', { body: formToDocument(config) }),
  startProxySpeedTest: (config, name) => request('POST', 'proxies/speedtest', { body: { config: formToDocument(config), name } }),
  proxySpeedTestStatus: (id) => request('GET', `proxies/speedtest/${encodeURIComponent(id)}`),
  stopProxySpeedTest: (id) => request('DELETE', `proxies/speedtest/${encodeURIComponent(id)}`),
  configWarnings: async () => [],
  appIcon: async () => null,
  networkServices: async () => [],
  geositeCategories: async () => [],
}

function observedRevision(status: ProxyStatus, expected: Expected) {
  if (expected.expectedInstance && expected.expectedInstance !== status.instanceId) {
    throw i18n.t('validation:backend.serviceRestarted')
  }
  return expected.expectedInstance ? (expected.expectedRevision ?? status.revision) : status.revision
}

/** The WebUI build is served by the backend; unavailable when opening the desktop build directly in a browser. */
export const backend: Backend | null = import.meta.env.MODE === 'web' || remoteAddress ? http : isTauri() ? tauri : null
