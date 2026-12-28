import { storedRuleLines } from './lib/rules'
import { i18n } from './lib/i18n'

export type Phase =
  | 'unavailable'
  | 'disconnected'
  | 'connecting'
  | 'connected'
  | 'disconnecting'
  | 'approval_required'
  | 'error'

/** Auto-select proxy group status reported by background health checks. */
export type GroupStatus = {
  name: string
  type: GroupType
  current?: string
  members: { name: string; state: 'unchecked' | 'healthy' | 'unhealthy'; latencyMs?: number | null; bandwidth?: import('./lib/bandwidth').BandwidthSnapshot | null }[]
}

export type ProxyStatus = {
  groups?: GroupStatus[]
  revision?: number
  instanceId?: string
  capabilities?: string[]
  tlsFingerprintProfiles?: string[]
  features?: string[]
  allocator?: string
  backend?: 'windows-vpn' | 'netfilter' | 'linux' | 'listeners' | 'macos' | 'macos-packet'
  backendVersion?: string
  phase: Phase
  enabled: boolean
  canToggle: boolean
  message: string
  messageCode?: string | null
  messageParams?: Record<string, string>
  networkIdentity?: string | null
  directEgress?: import('./lib/network-diagnostics').EgressReport | null
}

export type ProxyLogRouteKind = 'direct' | 'proxy' | 'pass' | 'reject' | 'system' | 'dns'

export type ProxyLogEvent = {
  id: string
  timestamp: number
  appName: string
  appIdentifier: string
  appPath?: string
  targetHost: string
  targetPort: number
  domain?: string
  domainSource?: 'system' | 'sni' | 'http' | 'dns' | 'inbound' | 'fakeIp'
  route: string
  routeKind?: ProxyLogRouteKind
  status: string
  statusCode?: string
  result?: string
  resultCode?: string
  resultParams?: Record<string, string>
  queryType?: string
}

export type CongestionController = 'cubic' | 'bbr' | 'bbr_quiche' | 'bbr2' | 'new_reno' | 'taut'
export type UdpRelayMode = 'native' | 'quic'

export type ProxyEch = {
  enabled?: boolean
  configList?: string
  dns?: string
}

type ProxyBase = {
  providerId?: string
  providerName?: string
  displayName?: string
  id?: string
  /** Traffic multiplier; defaults to 1, and 0 indicates free traffic. */
  multiplier?: number
  /** Shared per-node rate limit in bytes per second; 0 or omitted means unlimited. */
  rateLimit?: RateLimit
  /** Nominal bandwidth used only by auto-select groups for node selection; a single value applies to both upload and download. */
  bandwidth?: Rate | RateLimit
  /** Unique name referenced by routing rules. */
  name: string
  tags: string[]
  country?: string
  /** Upstream proxy or endpoint used to dial this server. */
  dialer?: string
  fingerprint?: string
  quicVersion?: 'v1' | 'v2'
  /** Optional TLS certificate verification hostname; defaults to SNI or server address. */
  tlsVerifyName?: string
  /** Per-node ECH configuration. */
  ech?: ProxyEch
  dns?: { upstream?: string; dnssec?: boolean }
  /** Destination address family reachable by this proxy; defaults to global egress. */
  targetFamily?: TargetFamily
}

export type TargetFamily = 'dual' | 'ipv4' | 'ipv6'

export type Socks5Proxy = ProxyBase & {
  type: 'socks5'
  server: string
  port: number
  tls?: boolean
  sni?: string
  skipCertVerify?: boolean
  username?: string
  password?: string
  udp?: boolean
}
export type HttpCarrier = 'h1' | 'h2' | 'h3'
export type HttpProxy = ProxyBase & {
  type: 'http'
  server: string
  port: number
  carrier?: HttpCarrier
  tls?: boolean
  sni?: string
  skipCertVerify?: boolean
  username?: string
  password?: string
}

/** TUIC authentication and QUIC transport fields. */
export type TuicProxy = ProxyBase & {
  type: 'tuic'
  server: string
  port: number
  uuid: string
  password: string
  sni?: string
  alpn: string[]
  skipCertVerify: boolean
  congestionController?: CongestionController
  /** Defaults to native. */
  udpRelayMode?: UdpRelayMode
  zeroRtt?: boolean
}

export type CageCableAccess = 'direct' | 'cdn'
export type CageCableServerAccess = CageCableAccess | CageCableAccess[]
export type CageCableCarrier = 'auto' | 'h2' | 'h3' | 'ws'

export type CageWireMode = 'chunked' | 'raw'
export type CageWireInitialPadding = 'off' | 'auto' | 'always'
export type CageWireKtlsMode = 'off' | 'on'

export type CageWireTls = {
  sni?: string
  fingerprint?: string
  alpn?: string[]
  sessionResumption?: boolean
  skipCertVerify?: boolean
}

export type CageWireTcp = {
  mode?: CageWireMode
  rawEscalationBytes?: number | null
  flowTrailer?: boolean
  initialPadding?: CageWireInitialPadding
  allowFlowTrailer?: boolean
}

export type CageWireReuse = {
  enabled?: boolean
  idleTimeoutSecs?: number
  maxIdlePerUser?: number
  maxIdleTotal?: number
  maxFlowsPerCarrier?: number
  maxCarrierAgeSecs?: number
  drainGraceSecs?: number
}

export type CageWirePrewarm = {
  enabled?: boolean
  minIdle?: number
  maxIdle?: number
  idleTtlSecs?: number
  deactivateAfterSecs?: number
}

export type CageWireLimits = {
  maxCarriers?: number
  maxCarriersPerUser?: number
  maxPreauth?: number
  maxOpening?: number
  maxOpeningPerUser?: number
  maxPredialBufferedBytes?: number
}

export type CageWireKtls = {
  enabled?: boolean
  pipeSizeKiB?: number
}

/** Cage Cable proxy node supporting direct and CDN access over H3/H2/WS carriers. */
export type CageCableProxy = ProxyBase & {
  type: 'cage-cable'
  access?: CageCableAccess
  carrier?: CageCableCarrier
  server: string
  port: number
  uuid: string
  psk: string
  serviceId?: string
  path?: string
  authHeader?: string
  proofHeader?: string
  sni?: string
  skipCertVerify: boolean
  congestionController: CongestionController
  h3Datagram?: boolean
}

/** Cage Wire proxy node using direct TCP + TLS 1.3 with sequential reuse and adaptive raw-stream escalation. */
export type CageWireProxy = ProxyBase & {
  type: 'cage-wire'
  server: string
  port: number
  uuid: string
  psk: string
  serviceId?: string
  tls?: CageWireTls
  path?: string
  authHeader?: string
  tcp?: CageWireTcp
  reuse?: CageWireReuse
  prewarm?: CageWirePrewarm
  openTimeoutSecs?: number
  recycleConfirmTimeoutSecs?: number
  ktls?: CageWireKtls
}

export type Prewarm = {
  enabled?: boolean
  capacity?: number
  maxIdleMs?: number
  activeMs?: number
  connectTimeoutMs?: number
}

export type VlessProxy = ProxyBase & {
  prewarm?: Prewarm
  type: 'vless'
  flow?: '' | 'xtls-rprx-vision'
  server: string
  port: number
  uuid: string
  tls: boolean
  sni?: string
  alpn: string[]
  skipCertVerify: boolean
  network: 'tcp' | 'ws' | 'grpc'
  wsPath: string
  wsHost?: string
  grpcServiceName?: string
}

export type AnyTlsProxy = ProxyBase & {
  type: 'anytls'
  multiplex?: { enabled?: boolean; maxStreams?: number }
  server: string
  port: number
  password: string
  sni?: string
  alpn?: string[]
  skipCertVerify?: boolean
}

export type TrojanProxy = Omit<VlessProxy, 'type' | 'uuid' | 'tls' | 'prewarm'> & { type: 'trojan'; password: string }

export type Hysteria2Proxy = ProxyBase & {
  type: 'hysteria2'
  server: string
  /** Single port or port-hopping set, e.g. `20000-50000` or `443,8443-8450`. */
  port: number | string
  /** Port-hopping interval in seconds; defaults to 30. */
  hopInterval?: number
  password: string
  sni?: string
  skipCertVerify: boolean
  obfsPassword?: string
}

export type WarpL4Proxy = ProxyBase & {
  type: 'warp-l4'
  server: string
  port: number
  privateKey?: string
  peerPublicKey?: string
  storage?: 'persistent' | 'memory'
  acceptTerms?: boolean
  license?: string
}

export type ProxyNode = WarpL4Proxy | HttpProxy | Socks5Proxy | TuicProxy | CageCableProxy | CageWireProxy | VlessProxy | TrojanProxy | AnyTlsProxy | Hysteria2Proxy
export type ProxyType = ProxyNode['type']

/** Rate: a number in bytes per second, or a bitrate string with units such as "10mbps". */
export type Rate = number | string
export type RateLimit = { upload?: Rate; download?: Rate }

export type GroupType = 'select' | 'fallback' | 'latency' | 'load-balance'
export type BalanceStrategy = 'consistent-hash' | 'round-robin' | 'least-load'

/** Health-check settings for automatic groups; omitted fields use backend defaults. */
export type GroupCheck = { url?: string; expectedStatus?: number; intervalSeconds?: number }

export type ProxyGroup = {
  name: string
  icon?: string
  type: GroupType
  /** Currently selected member for a manual select group. */
  selected?: string
  strategy?: BalanceStrategy
  check?: GroupCheck
} & (
  | { source: 'all' }
  | { source: 'manual'; members: string[] }
  | { source: 'filter'; filter: { countries?: string[]; tags?: string[]; providers?: string[]; name?: string } }
)

/** Direct egress via a specific interface: network service name or device name. */
export type InterfaceEndpoint = { name: string; type: 'interface'; interface: string; dialer?: never }

/** Cloudflare WARP IP tunnel. Auto-registers a device when credentials are omitted; manual credentials match the usque account format. */
export type WarpEndpoint = {
  name: string
  type: 'warp'
  /** Underlying endpoint carrying the tunnel. */
  dialer?: string
  /** Defaults to the registered endpoint when auto-registering. */
  server?: string
  port?: number
  h2Server?: string
  transport?: WarpTransport
  mtu?: number
  privateKey?: string
  peerPublicKey?: string
  ipv4?: string
  ipv6?: string
  /** Credential storage for auto-registration; defaults to persistent. */
  storage?: 'persistent' | 'memory'
  acceptTerms?: boolean
  license?: string
}

/** `wireguard` is only available with auto-registration and is excluded from `auto` fallback. */
export type WarpTransport = 'auto' | 'h3' | 'h2' | 'wireguard'

/** Single-peer WireGuard tunnel with fields mirroring wg-quick configuration. */
export type WireGuardEndpoint = {
  name: string
  type: 'wireguard'
  /** Underlying endpoint carrying the tunnel. */
  dialer?: string
  server: string
  port?: number
  privateKey: string
  peerPublicKey: string
  preSharedKey?: string
  ipv4?: string
  ipv6?: string
  dns?: string[]
  mtu?: number
  /** Persistent keepalive interval in seconds; 0 disables it. */
  keepalive?: number
  /** Three reserved header bytes as 3 integers or a Base64 string. */
  reserved?: number[] | string
}

export type EndpointNode = InterfaceEndpoint | WarpEndpoint | WireGuardEndpoint
export type EndpointType = EndpointNode['type']

/** Local network service; `available` indicates the interface is currently connected. */
export type NetworkService = { name: string; device: string; available: boolean }

export type InboundEchKey = {
  config: string
  privateKey: string
  retry: boolean
}

export type InboundEch = {
  enabled?: boolean
  publicCertificate: string
  publicPrivateKey: string
  keys: InboundEchKey[]
}

export type InboundKind = 'mixed' | 'transparent' | 'tun' | 'vless' | 'tuic' | 'trojan' | 'anytls' | 'cage-cable' | 'cage-wire'

export type InboundConfig = { name: string } & (
  | { type: 'vless' | 'tuic' | 'trojan' | 'anytls' | 'cage-cable' | 'cage-wire'; listen: string | string[]; bypassMark?: never; users: { id?: string; uuid?: string; password?: string; previousPsk?: string; name?: string; flow?: string; rateLimit?: RateLimit; maxConnections?: number }[]; tls?: { certificate: string; privateKey: string; alpn?: string[]; zeroRtt?: boolean; ech?: InboundEch }; network?: 'tcp' | 'ws' | 'grpc'; wsPath?: string; grpcServiceName?: string; congestionController?: CongestionController; fallback?: string; access?: CageCableServerAccess; serviceId?: string; path?: string; authHeader?: string; proofHeader?: string; altSvc?: string; h3Datagram?: boolean; allowUdp?: boolean; preauthTimeoutSecs?: number; openTimeoutSecs?: number; reuse?: CageWireReuse; tcp?: CageWireTcp; limits?: CageWireLimits; ktls?: CageWireKtls }
  | { type: 'mixed'; listen: string | string[]; bypassMark?: never; optimisticConnect?: boolean }
  | { type: 'transparent'; listen: string | string[]; bypassMark?: number }
  | ({ type: 'tun'; interfaceName: string } & (
      | { bypassMark: number; bypassInterface?: never }
      | { bypassInterface: string; bypassMark?: never }
    ))
)

export type RuleSet = {
  id?: string
  providerId?: string
  providerName?: string
  displayName?: string
  name: string
  icon?: string
  rules: string[]
}

export type NamedScript = {
  id?: string
  providerId?: string
  providerName?: string
  displayName?: string
  name: string
  /** Defines match(flow). */
  code: string
  /** Whether the script may invoke geoip. */
  geoip?: boolean
  /** Geosite categories the script is allowed to query. */
  geosite?: string[]
}

export type RoutingMode = 'global' | 'rule' | 'direct'
export type ModeDnsConfig = {
  upstream?: DnsConfig['upstream'] | null
  routing?: { mode?: DnsRoutingMode | null; rules?: DnsRoutingRule[] | null; fallback?: string[] | null } | null
  timeoutMs?: number | null
  maxInflight?: number | null
}
export type RoutingConfig = {
  mode?: RoutingMode
  global?: { outbound?: string | null; dns?: ModeDnsConfig | null }
  rule?: { dns?: ModeDnsConfig | null }
  direct?: { outbound?: string | null; dns?: ModeDnsConfig | null }
}

export type ClassifierCondition = string | (
  | { type: 'and' | 'or'; conditions: ClassifierCondition[] }
  | { type: 'not'; condition: ClassifierCondition }
  | { type: string; key?: string; value?: string | number | boolean | (string | number | boolean)[] }
)

export type ClassifierRule = {
  id?: string
  name?: string
  enabled?: boolean
  when: ClassifierCondition
  set: Record<string, string | boolean>
}

export type ProxyConfig = {
  $schema?: string
  version?: 1
  connectionRateHistory?: boolean
  providers?: Provider[]
  providerUpdate?: ProviderUpdate
  routing?: RoutingConfig
  backend?: string
  capture?: Record<string, unknown>
  sourceMacInterfaces?: string[]
  /** Per-platform capture settings preserved verbatim and parsed by each platform. */
  platforms?: Record<string, unknown>
  /** Include and exclude lists are stored separately; only the list matching the active mode takes effect. */
  applicationFilter?: { mode: 'all' | 'include' | 'exclude'; include: string[]; exclude: string[] }
  bypassDscp?: number
  egress?: Omit<import("./lib/config-v1.generated").EgressConfig, "dscp">
  privacy?: { blockStun?: boolean }
  bypassCidr?: string[]
  bypassPorts?: number[]
  dns?: DnsConfig
  inbounds?: InboundConfig[]
  proxies: ProxyNode[]
  proxyGroups?: ProxyGroup[]
  /** Endpoints (interfaces and IP tunnels), sharing the outbound namespace with proxies. */
  endpoints?: EndpointNode[]
  rules: string[]
  ruleSets?: RuleSet[]
  classifier?: ClassifierRule[]
  scripts?: NamedScript[]
  /** HTTP controller interface: listen address(es), WebUI flag, and optional built-in domain and virtual address. */
  controller?: { listen: string | string[]; webui?: boolean; domain?: string; httpsHost?: string; lanHttp?: string; address?: string }
  /** Low-level engine tuning; omitted fields use built-in defaults. */
  tweak?: Tweak
}

export type ProviderFormat = 'auto' | 'clash-domain' | 'clash-ipcidr' | 'clash-classical' | 'sing-box-json' | 'sing-box-srs' | 'geoip-mmdb' | 'geosite-dat' | 'asn-mmdb'
export type ProviderUpdate = { mode: 'direct' } | { mode: 'outbound' | 'direct-first'; outbound: string }
export type Provider = { id: string; name: string; url: string; format?: ProviderFormat; providerUpdate?: ProviderUpdate; userAgent?: string; authorization?: string; oauthCredentialId?: string; updateIntervalHours: number }
export type ProviderContact = {
  email?: string
  telegram?: string
  discord?: string
  website?: string
}

export type ProviderNotice = {
  id: string
  level: 'info' | 'warn' | 'critical'
  title: string
  message: string
  url?: string
  expiresAt?: number
}

export type ProviderMeta = {
  id?: string
  name?: string
  logoUrl?: string
  iconDarkUrl?: string
  homepageUrl?: string
  supportUrl?: string
  contact?: ProviderContact
  updateIntervalHours?: number
  refreshUrls?: string[]
  notices?: ProviderNotice[]
}

export type AccountMeta = {
  planName?: string
  status?: 'active' | 'suspended' | 'expired' | 'quota_exceeded'
  quotaBytes?: number
  usedBytes?: number
  uploadBytes?: number
  downloadBytes?: number
  periodResetAt?: number
  expiresAt?: number
  uploadLimitBps?: number
  downloadLimitBps?: number
  maxConnections?: number
  maxDevices?: number
}

export type RuleSetMeta = {
  id: string
  name: string
  description?: string
  icon?: string
  visibility?: string
  version?: number
  ruleCount?: number
  sha256?: string
  publishedAt?: number
}

export type SubscriptionUserInfo = {
  upload?: number
  download?: number
  total?: number
  expire?: number
}

export type SubscriptionMeta = {
  title?: string
  updateIntervalHours?: number
  webPageUrl?: string
  supportUrl?: string
  etag?: string
  userinfo?: SubscriptionUserInfo
  provider?: ProviderMeta
  account?: AccountMeta
  ruleSet?: RuleSetMeta
}

export type DiscoveryDocument = {
  schemaVersion: number
  issuer: string
  provider: ProviderMeta
  capabilities: {
    auth?: { methods?: string[]; authorizationServer?: string; clientId?: string }
    nodes?: { endpoint: string; formats?: string[] }
    ruleSets?: { endpoint: string; publicCatalog?: boolean }
    workspace?: { endpoint: string; modes?: string[]; realtime?: string[] }
  }
}

export type RuleSetCatalogEntry = {
  id: string
  name: string
  description?: string
  icon?: string
  visibility?: string
  version?: number
  ruleCount?: number
  sha256?: string
  publishedAt?: number
  url: string
}

export type RuleSetCatalog = {
  schemaVersion: number
  rev?: number
  provider?: ProviderMeta
  bundleUrl?: string
  ruleSets: RuleSetCatalogEntry[]
}

export type ProviderDiscoveryResult = {
  discoveryUrl: string
  discovery: DiscoveryDocument
  ruleSetCatalog?: RuleSetCatalog
  catalogError?: string
}

export type ProviderSnapshot = {
  nodeIds?: Record<string, string>
  id: string
  url: string
  resources: { proxies: ProxyNode[]; ruleSets: RuleSet[]; scripts?: NamedScript[] }
  etag?: string | null
  meta?: SubscriptionMeta | null
  lastAttemptAt?: number | null
  lastUpdatedAt?: number | null
  lastUpdatedVia?: string
  error?: string | null
  errorCode?: string | null
  errorActionUrl?: string | null
  retryAfterAt?: number | null
  stopAutoRefresh?: boolean
}

export type Tweak = {
  connection?: { connectTimeoutMs?: number; udpIdleTimeoutMs?: number }
  stack?: { tcpReceiveBufferBytes?: number; tcpSendBufferBytes?: number }
  quic?: {
    dedicatedDrivers?: boolean
    streamReceiveWindowBytes?: number
    receiveWindowBytes?: number
    sendWindowBytes?: number
    maxConnections?: number
    streamsPerConnection?: number
    maxTransmitSegments?: number
    maxTransmitDatagrams?: number
  }
  tcp?: { notSentLowatBytes?: number }
}

export type DnsMatch =
  | { 'domain.name': string[] }
  | { 'domain.suffix': string[] }
  | { 'domain.geo': string[] }
  | { 'query.type': string[] }
  | { inline_script: string }

export type DnsRoutingMode = 'dnsRules' | 'trafficRules'

export type DnsRoutingRule = {
  match: DnsMatch
  geosite?: string[]
  upstream: string[]
}

export type DnsListener = string | {
  type: 'dot' | 'doh' | 'doq'
  address: string
  tls: { certRef: string }
  path?: string
  allowPublic?: boolean
}

export type DnsConfig = {
  upstream: Array<{
    name: string
    type: 'system' | 'udp' | 'tcp' | 'dot' | 'doq' | 'doh'
    server?: string
    port?: number
    url?: string
    serverName?: string
    zeroRtt?: boolean
    bootstrap?: string[]
    outbound?: string
  }>
  listen?: DnsListener | DnsListener[]
  hijack?: Array<'udp:53' | 'tcp:53'>
  timeoutMs?: number
  maxInflight?: number
  /** Maximum response cache entries; 0 disables caching (configurable for common DNS only). */
  cacheCapacity?: number
  routing?: {
    mode?: DnsRoutingMode
    rules?: DnsRoutingRule[]
    fallback?: string[]
  }
  fakeIp?: {
    enabled?: boolean
    mode?: 'all' | 'include' | 'exclude'
    domain?: string[]
    domainSuffix?: string[]
    geosite?: string[]
    inet4Range?: string
    inet6Range?: string
    ttl?: number
  }
}

export type Settings = ProxyConfig

export type RuleDetectionInput = {
  host: string
  destinationIp?: string
  port: number
  transport: 'tcp' | 'udp'
  protocol?: 'tls' | 'quic' | 'http' | 'ssh' | 'socks4' | 'socks5' | 'http-connect'
  source?: { host: string; port: number }
  sourceMac?: string
  application?: { executable?: string; bundle_id?: string; signing_id?: string; owner_bundle_id?: string }
  network: { interface?: string; interface_type?: 'wifi' | 'wired' | 'cellular' | 'virtual'; service?: string }
  inbound?: { name: string; proto: 'socks5' | 'http' | 'transparent' | 'tun' | 'tuic' | 'vless' | 'trojan' | 'anytls' | 'hysteria2' | 'cage-cable' | 'cage-wire'; port: number }
}

export type RuleDetectionResult = {
  mode?: RoutingMode
  tags?: Record<string, boolean | string>
  decision: { type: 'pass' | 'direct' | 'block' } | { type: 'proxy'; outbound: string }
  matchedIndex: number | null
  matches: boolean[]
}

/** Normalize rule text or an array into active rule lines, ignoring blank lines and # comments. */
export const ruleLines = (rules: string | string[]): string[] =>
  storedRuleLines(rules)
    .map((line) => line.trim())
    .filter((line) => line !== '' && !line.startsWith('#'))

export const countRules = (rules: string | string[]) => ruleLines(rules).length

export type TabKey =
  | 'overview'
  | 'connections'
  | 'routes'
  | 'quality'
  | 'usage'
  | 'logs'
  | 'flows'
  | 'profiles'
  | 'proxies'
  | 'providers'
  | 'inbounds'
  | 'dns'
  | 'scripts'
  | 'settings'
  | 'nearby-devices'
  | 'tweak'
  | 'rules'
  | 'topology'
  | 'config'
  | 'system'
  | 'about'
  | 'diagnostics'
  | 'tls-capture'
  | 'http-records'

export type ConnectionBackend = 'unknown' | 'tun' | 'macosFlow' | 'windowsNetfilter' | 'windowsVpn' | 'macosPacket' | 'linuxTransparent' | 'mixed'

export type RouteKind = 'pending' | 'direct' | 'proxy' | 'blocked' | 'pass' | 'unforwarded' | 'unknown'

export interface Connection {
  routeTrace?: {
    tagRules: { rule: string; key: string; value: boolean | string }[]
    policy: { name: string; kind: string; selected: string | null } | null
    /** Final exit outbound first, followed by dialer dependencies in connection order. */
    outbounds: { name: string; protocol: string }[]
    complete: boolean
  }
  id: string
  instanceId: string
  runtimeName: string
  backend: ConnectionBackend
  capabilities: { canClose: boolean; traffic: boolean; lifecycle: boolean }
  inbound?: { name: string; proto: 'socks5' | 'http' | 'transparent' | 'tun' | 'tuic' | 'vless' | 'trojan' | 'anytls' | 'hysteria2' | 'cage-cable' | 'cage-wire'; port: number }
  source?: { host: string; port: number }
  sourceMac?: string
  network?: {
    interface?: string | null
    interface_type?: 'wifi' | 'wired' | 'cellular' | 'virtual' | null
    service?: string | null
    is_bound?: boolean | null
  }
  outboundName?: string
  application?: { pid?: number; uid?: number; executable?: string; bundle_id?: string; signing_id?: string; owner_bundle_id?: string }
  transport: string
  startTime: number
  endTime?: number
  duration: number
  appName: string
  appIdentifier: string
  appPath: string
  /** Ancestor process executable paths from nearest parent outward. */
  appAncestors?: string[]
  targetHost: string
  targetPort: number
  domain?: string
  domainSource?: 'system' | 'sni' | 'http' | 'dns' | 'fakeIp'
  /** Domain queried by the system resolver on behalf of an app; present only on DNS query connections. */
  queryDomain?: string
  protocol?: 'tls' | 'quic' | 'http' | 'ssh' | 'dns'
  matchedRule?: string
  /** Identifier of the matched rule condition at routing decision time. */
  ruleId?: string
  tags?: Record<string, boolean | string>
  route: string
  routeKind?: RouteKind
  status: 'active' | 'closed' | 'observed' | 'interrupted'
  statusText: string
  statusCode?: string
  /** Error details when the connection failed. */
  error?: string
  zeroRtt?: boolean
  connectionReused?: boolean
  timing?: ConnectionTimingSnapshot
  uploadBytes: number
  downloadBytes: number
}

export interface TrafficStats {
  totalProxiedRequests: number
  activeProxiedConnections: number
  totalDirectRequests: number
  totalBlockedRequests: number
  totalUploadBytes: number
  totalDownloadBytes: number
  uploadSpeed: number
  downloadSpeed: number
  /** Cumulative relayed traffic per outbound, sorted by total bytes descending. */
  outbounds?: OutboundTraffic[]
  /** Cumulative hit count per rule, sorted by hits descending. */
  rules?: RuleHits[]
}

export interface OutboundTraffic {
  name: string
  routeKind?: RouteKind
  uploadBytes: number
  downloadBytes: number
}

export interface RuleHits {
  /** Matched rule line; omitted when handled by the default policy. */
  rule?: string
  /** Actual route target: outbound name, direct, or reject. */
  target: string
  routeKind?: RouteKind
  hits: number
}

export type TrafficRateSample = { time: number; upload: number; download: number }

export type CoreMemoryUsage = {
  accounting: 'physicalFootprint' | 'resident'
  totalBytes: number
  activeConnections: number
  segments: { kind: string; bytes: number }[]
}

export type DataUsage = {
  statsBytes?: number
  historyBytes?: number
  totalBytes: number
  ruleUsage: number
  usage: number
  quality: number
  dnsQuality: number
  linkChecks: number
  events: number
  history: number
  dnsRecords: number
}

export interface ConnectionSnapshot {
  /** Last 5 minutes of aggregate traffic rate samples retained by the backend. */
  rateHistory?: TrafficRateSample[]
  active: Connection[]
  closed: Connection[]
  stats: TrafficStats
}

export const formatBytes = (bytes: number): string => {
  if (!bytes || bytes === 0) return '0 B'
  const k = 1024
  const sizes = ['B', 'KB', 'MB', 'GB', 'TB']
  const i = Math.min(Math.max(0, Math.floor(Math.log(bytes) / Math.log(k))), sizes.length - 1)
  const val = bytes / Math.pow(k, i)
  return `${val.toFixed(val >= 10 || i === 0 ? 1 : 2)} ${sizes[i]}`
}

export const formatSpeed = (bytesPerSec: number): string => {
  return `${formatBytes(bytesPerSec)}/s`
}

export const formatDuration = (seconds: number): string => {
  if (seconds < 1) return '< 1s'
  if (seconds < 60) return `${Math.floor(seconds)}s`
  const mins = Math.floor(seconds / 60)
  const secs = Math.floor(seconds % 60)
  if (mins < 60) return `${mins}m ${secs}s`
  const hours = Math.floor(mins / 60)
  const remMins = mins % 60
  return `${hours}h ${remMins}m`
}

export const PHASE_STYLES: Record<Phase, { color: string; dotClass: string }> = {
  unavailable: { color: 'text-muted-foreground', dotClass: 'bg-muted-foreground/40' },
  disconnected: { color: 'text-muted-foreground', dotClass: 'bg-zinc-400 dark:bg-zinc-600' },
  connecting: { color: 'text-amber-500', dotClass: 'bg-amber-500 animate-pulse' },
  connected: { color: 'text-emerald-600 dark:text-emerald-400', dotClass: 'bg-emerald-500' },
  disconnecting: { color: 'text-amber-500', dotClass: 'bg-amber-500 animate-pulse' },
  approval_required: { color: 'text-orange-500', dotClass: 'bg-orange-500' },
  error: { color: 'text-destructive', dotClass: 'bg-destructive' },
}

export function phaseLabel(phase: Phase): string {
  switch (phase) {
    case 'unavailable': return i18n.t('common:status.unavailable')
    case 'disconnected': return i18n.t('common:status.disconnected')
    case 'connecting': return i18n.t('common:status.connecting')
    case 'connected': return i18n.t('common:status.connected')
    case 'disconnecting': return i18n.t('common:status.disconnecting')
    case 'approval_required': return i18n.t('common:status.approvalRequired')
    case 'error': return i18n.t('common:status.error')
  }
}

export function getPhaseConfig(phase: Phase): { label: string; color: string; dotClass: string } {
  return { label: phaseLabel(phase), ...PHASE_STYLES[phase] }
}

export type LinkFeedback = {
  carrier: string
  clientServer: string
  requestAccepted: boolean
  serverTarget: string
  targetError?: { state: 'failed'; stage: string; code: string; message: string }
  transportError?: string
}
export type ConnectionTimingSnapshot = {
    link?: LinkFeedback
    measurementId?: string
    remote?: ConnectionTimingSnapshot[]
    remoteExpected?: boolean
    traceId: number
    durationMs: number
    truncated: boolean
    attributes?: Record<string, number>
    stages: {
      id: number
      parentId: number | null
      name: string
      startMs: number
      durationMs: number
      status: 'running' | 'completed' | 'failed' | 'cancelled'
    }[]
}
