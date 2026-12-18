import { i18n } from './i18n'

export type DiagnosticTool = 'traceroute' | 'ping' | 'pathMtu' | 'dns' | 'tcp' | 'http' | 'stun' | 'nat' | 'dnsLeak' | 'iperf3' | 'egress' | 'ech'
export type EgressLocalInterface = {
  configuredInterface: string | null
  interface: string | null
  service: string | null
  ipv4: string | null
  ipv6: string | null
}
export type EgressStack = {
  family: 'ipv4' | 'ipv6'
  status: 'ok' | 'unavailable' | 'failed'
  publicIp: string | null
  localIp: string | null
  interface: string | null
  service: string | null
  country: string | null
  region: string | null
  city: string | null
  asn: number | null
  organization: string | null
  network: string | null
  serverLocation: string | null
  provider: string | null
  latencyMs: number | null
  error: string | null
}
export type EgressIpLookup = {
  ip: string
  family: 'ipv4' | 'ipv6'
  lan: boolean
  country: string | null
  asn: number | null
  organization: string | null
  network: string | null
}
export type DnsAddress = Omit<EgressIpLookup, 'family'> & {
  fakeIp: boolean
  geoIpNetwork: string | null
  geoIpTags: string[]
}
export type DnsReport = {
  geoIpBuildEpoch: number | null
  siteCategories: string[] | null
  addresses: DnsAddress[]
}
export type EgressReport = {
  mode: 'local' | 'lookup'
  local: EgressLocalInterface | null
  ipv4: EgressStack | null
  ipv6: EgressStack | null
  lookup: EgressIpLookup | null
  networkIdentity: string | null
}
export type NatBehavior = 'endpointIndependent' | 'addressDependent' | 'addressAndPortDependent'
export type StunProbe = {
  step: 'binding' | 'changeIpAndPort' | 'changePort' | 'bindingControl' | 'mappingAlternateIp' | 'mappingAlternatePort' | 'mappingPrimaryAlternatePort' | 'verifyChangeIpAndPort' | 'verifyChangePort'
  destination: string
  source: string | null
  mappedAddress: string | null
  responseOrigin: string | null
  otherAddress: string | null
  elapsedMs: number
  transmissions: number
  outcome: 'success' | 'timeout' | 'ioError' | 'invalidResponse' | 'serverError' | 'unexpectedSource'
  errorCode: number | null
}
export type StunReport = {
  server: string
  localAddress: string | null
  mappedAddress: string | null
  otherAddress: string | null
  mapping: NatBehavior | null
  filtering: NatBehavior | null
  natType: 'noNat' | 'fullCone' | 'restrictedCone' | 'portRestrictedCone' | 'symmetric' | null
  support: 'notTested' | 'supported' | 'unsupported' | 'inconclusive'
  issue: 'invalidOptions' | 'socket' | 'bindingFailed' | 'missingOtherAddress' | 'invalidOtherAddress' | 'changeIgnored' | 'mappingFailed' | 'changeUnverified' | null
  probes: StunProbe[]
}
export const STUN_SERVER_PRESETS = [
  { host: 'stun.miwifi.com', port: 3478, labelKey: 'diagnostics:stunServers.xiaomi' as const },
  { host: 'stunserver2025.stunprotocol.org', port: 3478, label: 'Stuntman' },
  { host: 'stun.epygi.com', port: 3478, label: 'Epygi' },
  { host: 'stun.voipgate.com', port: 3478, label: 'VoIPGate' },
  { host: 'stun.fitauto.ru', port: 3478, label: 'FitAuto' },
] as const

export function getStunServers(): { host: string; port: number; label: string }[] {
  return STUN_SERVER_PRESETS.map((server) => ({
    host: server.host,
    port: server.port,
    label: 'labelKey' in server ? i18n.t(server.labelKey) : server.label,
  }))
}
export type DnsExitReport = {
  provider: string
  scope: 'system' | 'cage'
  testId: string | null
  expectedQueries: number
  observedQueries: number
  queries: { hostname: string; recordType: string; elapsedMs: number; error: string | null }[]
  resolvers: { ip: string; operator: string | null; org: string | null; country: string | null; asn: number | null; ecs: string | null; role: 'resolver' | 'observer' | 'unknown'; count: number }[]
  truncated: boolean
  issue: 'serviceUnavailable' | 'rateLimited' | 'invalidResponse' | 'noObservations' | 'partialResults' | null
}
export type Iperf3Transfer = {
  bytes: number
  bitsPerSecond: number
  peerBytes: number | null
  peerBitsPerSecond: number | null
  intervals: { startSecs: number; endSecs: number; bytes: number; bitsPerSecond: number }[]
}
export type DiagnosticFamily = 'auto' | 'ipv4' | 'ipv6'
export type DiagnosticParams = {
  tool: DiagnosticTool
  iperf3?: { direction: 'upload' | 'download' | 'bidirectional'; durationSecs: number; streams: number }
  dnsScope?: 'system' | 'cage'
  target: string
  port?: number
  maxHops?: number
  maxMtu?: number
  family: DiagnosticFamily
  proxyId?: string
  timeoutMs: number
  attempts: number
  method: 'GET' | 'HEAD'
}
export type DiagnosticSample = {
  sequence: number
  elapsedMs: number
  connectMs: number | null
  tlsMs: number | null
  responseHeadMs: number | null
  statusCode: number | null
  tlsVersion: string | null
  bodyBytes: number
  bodyTruncated: boolean
  systemError?: number | null
  errorKind: string | null
  error: string | null
}
export type DiagnosticHop = { ttl: number; reached: boolean; probes: { ip: string | null; rttMs: number | null; upperBound: boolean; note: string | null }[] }
export type PathMtuProbeOutcome = 'succeeded' | 'packetTooBig' | 'localTooBig' | 'timeout' | 'deadline' | 'icmpReply'
export type PathMtuLimit = 'reachedMax' | 'routerTooBig' | 'localInterface' | 'blackhole'
export type PathMtuOutcome =
  | 'found'
  | 'belowMinimum'
  | 'noResponse'
  | 'deadline'
  | 'probeLimit'
  | 'unreachable'
  | 'timeExceeded'
  | 'parameterProblem'
  | 'networkError'
  | 'executionFailed'
export type PathMtuProbe = {
  sequence: number
  mtu: number
  payloadBytes: number
  attempts: number
  address: string | null
  rttMs: number | null
  outcome: PathMtuProbeOutcome
  reportedMtu: number | null
  error: string | null
}
export type PathMtuReport = {
  minMtu: number
  maxMtu: number
  headerBytes: number
  currentMtu: number | null
  mtu: number | null
  payloadBytes: number | null
  reportedMtu: number | null
  limitingRouter: string | null
  limit: PathMtuLimit | null
  outcome: PathMtuOutcome | null
  probes: PathMtuProbe[]
}
type EchOutcome = { status: 'success' } | { status: 'failed'; stage: 'discovery' | 'connect' | 'handshake'; message: string }
type EchReport = {
  target: string
  interface: string | null
  endpoint: string | null
  baseline: EchOutcome | null
  ech: EchOutcome
  transparentProxyVerified: boolean
}
export type DiagnosticSnapshot = {
  id: string
  instanceId: string
  revision: number
  backend: string
  params: DiagnosticParams
  pathName: string
  state: 'running' | 'completed' | 'cancelled' | 'interrupted' | 'failed'
  startedAt: number
  finishedAt: number | null
  error: string | null
  report: {
    iperf3?: { elapsedSecs: number; upload: Iperf3Transfer | null; download: Iperf3Transfer | null } | null
    stun?: StunReport | null
    dns?: DnsReport
    dnsExit?: DnsExitReport | null
    egress?: EgressReport | null
    ech?: EchReport
    ping?: { sent: number; received: number; failed: number; pending: number; lossPercent: number | null; minMs: number | null; avgMs: number | null; maxMs: number | null; stddevMs: number | null; jitterMs: number | null } | null
    pathMtu?: PathMtuReport | null
    hops?: DiagnosticHop[]
    traceMethod?: string | null
    traceOutcome?: string | null
    stage: string
    addresses: string[]
    selectedIp: string | null
    resolveMs: number | null
    samples: DiagnosticSample[]
  }
}
export type DiagnosticRequest =
  | { operation: 'start'; params: DiagnosticParams; expectedRevision: number; expectedInstance: string }
  | { operation: 'read' | 'cancel'; id: string }
  | { operation: 'list' | 'clear' }
export const DIAGNOSTIC_TOOL_VALUES: readonly DiagnosticTool[] = [
  'iperf3', 'traceroute', 'ping', 'pathMtu', 'dns', 'tcp', 'http', 'stun', 'nat', 'dnsLeak', 'egress', 'ech',
] as const

export function getDiagnosticToolLabel(tool: DiagnosticTool): string {
  return i18n.t(`diagnostics:tools.${tool}`)
}

export function getDiagnosticTools(): { value: DiagnosticTool; label: string }[] {
  return DIAGNOSTIC_TOOL_VALUES.map((value) => ({ value, label: getDiagnosticToolLabel(value) }))
}

export function getDiagnosticStateLabel(state: DiagnosticSnapshot['state']): string {
  return i18n.t(`diagnostics:state.${state}`)
}

const KNOWN_STAGES = new Set([
  'probingEch', 'probingEgress', 'probingMtu', 'speedTesting', 'speedExchanging',
  'dnsLeakCreating', 'dnsLeakResolving', 'dnsLeakCollecting', 'dnsAttribution',
  'stunBinding', 'natFiltering', 'natMapping', 'pinging', 'tracing', 'resolving',
  'connecting', 'tls', 'response', 'waiting', 'finished',
] as const)

type KnownStage = typeof KNOWN_STAGES extends Set<infer T> ? T : never

export function getDiagnosticStageLabel(stage: string): string | undefined {
  return KNOWN_STAGES.has(stage as KnownStage) ? i18n.t(`diagnostics:stage.${stage as KnownStage}`) : undefined
}

/** Prevents stale poll responses from overwriting a newer or already finished diagnostic run. */
export function mergeDiagnostic(current: DiagnosticSnapshot | undefined, incoming: DiagnosticSnapshot): DiagnosticSnapshot {
  if (!current) return incoming
  if (incoming.startedAt < current.startedAt) return current
  if (incoming.id === current.id && current.state !== 'running' && incoming.state === 'running') return current
  return incoming
}

/** Exports without URL query parameters, fragments, or userinfo; does not mutate the current snapshot. */
export function diagnosticExport(snapshot: DiagnosticSnapshot): string {
  const params = { ...snapshot.params }
  if (params.tool === 'http') {
    const url = new URL(params.target)
    url.search = ''; url.hash = ''; url.username = ''; url.password = ''
    params.target = url.toString()
  }
  return JSON.stringify({ ...snapshot, params, exportVersion: 1, urlRedacted: params.tool === 'http' }, null, 2)
}
