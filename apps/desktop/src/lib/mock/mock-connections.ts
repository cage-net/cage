import type { Connection, ConnectionSnapshot, DnsConfig, GroupStatus, ProxyLogEvent, ProxyNode, RoutingMode, Settings } from '@/types'
import { RATE_HISTORY, type TrafficHistory } from '../traffic'
import type { HistoryPage, HistoryQuery } from '../history'
import type { LinkCheckSample, LinkCheckSnapshot } from '../link-check'
import { outboundFingerprint, type Measurements } from '../measurements'
import type { RouteLookup } from '../route-map'
import type { DnsDetection } from '../backend'
import type { DnsQualitySnapshot, DnsStats } from '../dns-quality'
import { modeDns } from '../routing'
import type { TrayGroup } from '../tray-bridge'

// Dev preview only: populates settings, connections, stats, and event logs when the URL includes ?mock so the UI can be styled without a backend service.

type Seed = Partial<Connection> & Pick<Connection, 'appName' | 'targetHost' | 'targetPort' | 'route'>

const seeds: Seed[] = [
  { appName: 'Safari', appIdentifier: 'com.apple.Safari', domain: 'www.apple.com', targetHost: '17.253.144.10', targetPort: 443, protocol: 'tls', route: 'Direct', routeKind: 'direct', matchedRule: 'DOMAIN-SUFFIX,apple.com', routeTrace: { tagRules: [], policy: null, outbounds: [{ name: 'DIRECT', protocol: 'direct' }], complete: true }, uploadBytes: 18_432, downloadBytes: 1_284_096 },
  { appName: 'Google Chrome', appIdentifier: 'com.google.Chrome', domain: 'www.youtube.com', domainSource: 'sni', targetHost: '142.250.66.78', targetPort: 443, protocol: 'quic', transport: 'UDP', route: 'Proxy', routeKind: 'proxy', outboundName: 'Frankfurt 01', matchedRule: 'DOMAIN-SUFFIX,youtube.com', zeroRtt: true, connectionReused: true, source: { host: '192.168.1.105', port: 51842 }, network: { service: 'Wi-Fi', interface: 'en0' }, tags: { media: true }, routeTrace: { tagRules: [{ rule: 'DOMAIN-SUFFIX,youtube.com', key: 'media', value: true }], policy: { name: 'Streaming', kind: 'fallback', selected: 'Frankfurt 01' }, outbounds: [{ name: 'Frankfurt 01', protocol: 'cage-wire' }, { name: 'Amsterdam 01', protocol: 'vless' }], complete: true }, uploadBytes: 402_112, downloadBytes: 86_507_520, timing: {
    traceId: 1, durationMs: 1078, truncated: false,
    link: { carrier: 'cage-wire', clientServer: 'connected', requestAccepted: true, serverTarget: 'replied' },
    stages: [
      { id: 1, parentId: null, name: 'outbound', startMs: 0.4, durationMs: 827.5, status: 'completed' },
      { id: 2, parentId: 1, name: 'connection-lock', startMs: 0.4, durationMs: 0.024, status: 'completed' },
      { id: 3, parentId: 1, name: 'establish', startMs: 0.43, durationMs: 827.5, status: 'completed' },
      { id: 4, parentId: 3, name: 'resolve', startMs: 0.43, durationMs: 597.2, status: 'completed' },
      { id: 5, parentId: 3, name: 'quic-connect', startMs: 597.7, durationMs: 230.2, status: 'completed' },
      { id: 6, parentId: 1, name: 'open-bi', startMs: 827.9, durationMs: 0.004, status: 'completed' },
      { id: 7, parentId: 1, name: 'connect-command', startMs: 827.91, durationMs: 0.01, status: 'completed' },
      { id: 8, parentId: null, name: 'first-upload', startMs: 828.7, durationMs: 0, status: 'completed' },
      { id: 9, parentId: null, name: 'downstream-wait', startMs: 828.7, durationMs: 249.3, status: 'completed' },
      { id: 10, parentId: null, name: 'first-download', startMs: 1078, durationMs: 0, status: 'completed' },
    ],
  } },
  { appName: 'Telegram', appIdentifier: 'ru.keepcoder.Telegram', targetHost: '149.154.167.51', targetPort: 443, route: 'Proxy', routeKind: 'proxy', outboundName: 'Singapore 02', matchedRule: 'IP-CIDR,149.154.160.0/20', routeTrace: { tagRules: [], policy: { name: 'Load Balance', kind: 'load-balance', selected: 'Singapore 02' }, outbounds: [{ name: 'Singapore 02', protocol: 'tuic' }], complete: true }, uploadBytes: 52_224, downloadBytes: 304_128 },
  { appName: 'mDNSResponder', appIdentifier: 'com.apple.mDNSResponder', targetHost: '1.1.1.1', targetPort: 53, transport: 'UDP', protocol: 'dns', queryDomain: 'api.github.com', route: 'Direct', routeKind: 'direct', matchedRule: 'GEOIP,GB', routeTrace: { tagRules: [], policy: null, outbounds: [{ name: 'DIRECT', protocol: 'direct' }], complete: true }, uploadBytes: 64, downloadBytes: 180 },
  { appName: 'curl', appIdentifier: '/usr/bin/curl', inbound: { name: 'mixed-local', proto: 'http', port: 7890 }, domain: 'www.gstatic.com', targetHost: '142.251.43.3', targetPort: 80, protocol: 'http', route: 'Proxy', routeKind: 'proxy', outboundName: 'Tokyo 01', matchedRule: 'MATCH', routeTrace: { tagRules: [], policy: { name: 'Proxy', kind: 'select', selected: 'Tokyo 01' }, outbounds: [{ name: 'Tokyo 01', protocol: 'hysteria2' }], complete: true }, uploadBytes: 96, downloadBytes: 210 },
  { appName: 'Spotify', appIdentifier: 'com.spotify.client', domain: 'audio-ak-spotify-com.akamaized.net', targetHost: '23.52.40.18', targetPort: 443, protocol: 'tls', route: 'Proxy', routeKind: 'proxy', outboundName: 'Tokyo 01', matchedRule: 'DOMAIN-KEYWORD,spotify', routeTrace: { tagRules: [{ rule: 'DOMAIN-KEYWORD,spotify', key: 'media', value: true }], policy: { name: 'Streaming', kind: 'fallback', selected: 'Tokyo 01' }, outbounds: [{ name: 'Tokyo 01', protocol: 'hysteria2' }], complete: true }, uploadBytes: 12_800, downloadBytes: 9_437_184 },
  { appName: 'Slack', appIdentifier: 'com.tinyspeck.slackmacgap', domain: 'wss-primary.slack.com', targetHost: '54.192.18.44', targetPort: 443, protocol: 'tls', route: 'Direct', routeKind: 'direct', matchedRule: 'DOMAIN-SUFFIX,slack.com', routeTrace: { tagRules: [], policy: null, outbounds: [{ name: 'DIRECT', protocol: 'direct' }], complete: true }, uploadBytes: 3_072, downloadBytes: 6_144 },
  { appName: 'Google Chrome', appIdentifier: 'com.google.Chrome', domain: 'ads.doubleclick.net', targetHost: '0.0.0.0', targetPort: 443, protocol: 'tls', route: 'Blocked', routeKind: 'blocked', matchedRule: 'DOMAIN-SUFFIX,doubleclick.net', status: 'closed', statusText: 'Blocked', uploadBytes: 0, downloadBytes: 0 },
  { appName: 'Visual Studio Code', appIdentifier: 'com.microsoft.VSCode', domain: 'marketplace.visualstudio.com', targetHost: '13.107.42.18', targetPort: 443, protocol: 'tls', route: 'Proxy', routeKind: 'proxy', matchedRule: 'DOMAIN-SUFFIX,visualstudio.com', status: 'closed', statusText: 'Closed', uploadBytes: 8_192, downloadBytes: 2_621_440 },
  { appName: 'curl', appIdentifier: 'com.apple.curl', inbound: { name: 'mixed-local', proto: 'http', port: 7890 }, appPath: '/usr/bin/curl', appAncestors: ['/opt/homebrew/Library/Homebrew/vendor/portable-ruby/3.4.7/bin/ruby', '/opt/homebrew/bin/fish', '/Applications/Ghostty.app/Contents/MacOS/ghostty'], domain: 'ghcr.io', domainSource: 'fakeIp', targetHost: '140.82.112.33', targetPort: 443, protocol: 'tls', route: 'Proxy', routeKind: 'proxy', outboundName: 'Los Angeles 01', matchedRule: 'MATCH', source: { host: '192.168.1.105', port: 54920 }, routeTrace: { tagRules: [], policy: { name: 'Proxy', kind: 'select', selected: 'Los Angeles 01' }, outbounds: [{ name: 'Los Angeles 01', protocol: 'vless' }], complete: true }, uploadBytes: 4_096, downloadBytes: 18_874_368 },
  { appName: 'ssh', appIdentifier: '/usr/bin/ssh', targetHost: '10.1.0.1', targetPort: 22, protocol: 'ssh', route: 'Pass', routeKind: 'pass', matchedRule: 'IP-CIDR,10.0.0.0/8', routeTrace: { tagRules: [], policy: null, outbounds: [{ name: 'PASS', protocol: 'direct' }], complete: true }, uploadBytes: 40_960, downloadBytes: 122_880 },
  { appName: 'Google Chrome', appIdentifier: 'com.google.Chrome', domain: 'gemini.google.com', domainSource: 'sni', targetHost: '142.250.196.110', targetPort: 443, protocol: 'tls', route: 'Proxy', routeKind: 'proxy', outboundName: 'Tokyo AI 01', matchedRule: 'DOMAIN-SUFFIX,google.com', routeTrace: { tagRules: [], policy: { name: 'AI Services', kind: 'latency', selected: 'Tokyo AI 01' }, outbounds: [{ name: 'Tokyo AI 01', protocol: 'cage-cable' }], complete: true }, status: 'closed', statusText: 'Failed', error: 'Upstream connection timed out', timing: { traceId: 2, durationMs: 3042, truncated: false, link: { carrier: 'cage-cable', clientServer: 'connected', requestAccepted: true, serverTarget: 'failed', targetError: { state: 'failed', stage: 'connect', code: 'timeout', message: '142.250.196.110:443 timed out' } }, stages: [{ id: 1, parentId: null, name: 'establish', startMs: 0, durationMs: 42, status: 'completed' }, { id: 2, parentId: null, name: 'downstream-wait', startMs: 42, durationMs: 3000, status: 'failed' }] }, uploadBytes: 517, downloadBytes: 0 },
  { appName: 'softwareupdated', appIdentifier: 'com.apple.softwareupdated', domain: 'swcdn.apple.com', targetHost: '17.253.85.201', targetPort: 443, protocol: 'tls', route: 'Direct', routeKind: 'direct', matchedRule: 'DOMAIN-SUFFIX,apple.com', routeTrace: { tagRules: [], policy: null, outbounds: [{ name: 'DIRECT', protocol: 'direct' }], complete: true }, uploadBytes: 24_576, downloadBytes: 734_003_200 },
]

export function mockSnapshot(now = Date.now()): ConnectionSnapshot {
  const connections: Connection[] = seeds.map((seed, index) => {
    const startTime = now - (index * 47 + 3) * 1000
    const status = seed.status ?? 'active'
    return {
      id: `mock/${index}`,
      instanceId: 'mock',
      runtimeName: 'mock',
      backend: 'macosFlow',
      capabilities: { canClose: status === 'active', traffic: true, lifecycle: true },
      transport: 'TCP',
      startTime,
      endTime: status === 'active' ? undefined : startTime + 2_000,
      duration: status === 'active' ? (now - startTime) / 1000 : 2,
      appIdentifier: '',
      appPath: '',
      statusText: 'Active',
      uploadBytes: 0,
      downloadBytes: 0,
      ...seed,
      status,
    }
  })
  const active = connections.filter((conn) => conn.status === 'active')
  const closed = connections.filter((conn) => conn.status !== 'active')
  return {
    active,
    closed,
    stats: {
      totalProxiedRequests: 1428,
      activeProxiedConnections: active.filter((conn) => conn.route === 'Proxy').length,
      totalDirectRequests: 3612,
      totalBlockedRequests: 194,
      totalUploadBytes: 84_520_192,
      totalDownloadBytes: 1_942_850_304,
      uploadSpeed: 184_320,
      downloadSpeed: 6_420_480,
      outbounds: [
        { name: 'Frankfurt 01', uploadBytes: 38_100_000, downloadBytes: 892_400_000 },
        { name: 'Japan 03', uploadBytes: 18_420_000, downloadBytes: 512_100_000 },
        { name: 'Singapore 02', uploadBytes: 12_900_000, downloadBytes: 286_700_000 },
        { name: 'Tokyo 01', uploadBytes: 9_100_000, downloadBytes: 168_200_000 },
        { name: 'Los Angeles 01', uploadBytes: 6_000_192, downloadBytes: 83_450_304 },
      ],
      rules: [
        { rule: 'RULE-SET,google,Proxy', target: 'Frankfurt 01', hits: 582 },
        { rule: 'RULE-SET,ai-services,AI Services', target: 'Tokyo 01', hits: 318 },
        { rule: 'DOMAIN-KEYWORD,spotify,Streaming', target: 'Japan 03', hits: 146 },
        { rule: 'GEOIP,GB,DIRECT', target: 'DIRECT', hits: 2890 },
        { rule: 'RULE-SET,ads-block,REJECT', target: 'REJECT', hits: 194 },
      ],
    },
  }
}

export function mockEvents(now = Date.now()): ProxyLogEvent[] {
  const rows: Omit<ProxyLogEvent, 'id' | 'timestamp'>[] = [
    { appName: 'Safari', appIdentifier: 'com.apple.Safari', domain: 'www.apple.com', targetHost: '17.253.144.10', targetPort: 443, route: 'Direct', status: 'Connected', result: 'DIRECT' },
    { appName: 'Google Chrome', appIdentifier: 'com.google.Chrome', domain: 'www.youtube.com', targetHost: '142.250.66.78', targetPort: 443, route: 'Proxy', status: 'Connected', result: 'Hong Kong 01' },
    { appName: 'mDNSResponder', appIdentifier: 'com.apple.mDNSResponder', domain: 'api.github.com', targetHost: 'api.github.com', targetPort: 53, queryType: 'A', route: 'Direct', status: 'Resolved', result: '20.205.243.168' },
    { appName: 'Google Chrome', appIdentifier: 'com.google.Chrome', domain: 'ads.doubleclick.net', targetHost: 'ads.doubleclick.net', targetPort: 443, route: 'Blocked', status: 'Blocked' },
    { appName: 'Telegram', appIdentifier: 'ru.keepcoder.Telegram', targetHost: '149.154.167.51', targetPort: 443, route: 'Proxy', status: 'Connected', result: 'Singapore 02' },
    { appName: 'ssh', appIdentifier: '/usr/bin/ssh', targetHost: '10.1.0.1', targetPort: 22, route: 'Pass', status: 'Connected' },
    { appName: 'Google Chrome', appIdentifier: 'com.google.Chrome', domain: 'gemini.google.com', targetHost: '142.250.196.110', targetPort: 443, route: 'Proxy', status: 'Failed', result: 'Upstream connection timed out' },
    { appName: 'Spotify', appIdentifier: 'com.spotify.client', domain: 'audio-ak-spotify-com.akamaized.net', targetHost: '23.52.40.18', targetPort: 443, route: 'Proxy', status: 'Connected', result: 'Japan 03' },
    { appName: '', appIdentifier: '', domain: 'time.apple.com', targetHost: 'time.apple.com', targetPort: 53, queryType: 'AAAA', route: 'Direct', status: 'Resolved', result: '2403:300:a0c:f000::1' },
    { appName: 'curl', appIdentifier: '/usr/bin/curl', domain: 'www.gstatic.com', targetHost: '142.251.43.3', targetPort: 80, route: 'Proxy', status: 'Connected', result: 'Hong Kong 01' },
  ]
  return rows.map((row, index) => ({ ...row, id: `mock-event-${index}`, timestamp: now - (rows.length - index) * 4_000 }))
}

/** Mock tray panel state with time-varying traffic rate curves. */
export function mockTrayView(now = Date.now()) {
  const wave = (index: number, scale: number) => Math.round((Math.sin((now / 1000 + index) / 3) + 1.4 + ((index * 37) % 11) / 10) * scale)
  const history = Array.from({ length: 60 }, (_, index): [number, number] => [wave(index, 6_000_000), wave(index + 7, 400_000)])
  return {
    status: { phase: 'connected' as const, enabled: true, canToggle: true, message: '', groups: mockGroupStatuses() },
    upload: history[59][1],
    download: history[59][0],
    history,
    busy: false,
    canToggle: true,
    error: null,
  }
}

export const mockTrayGroups: TrayGroup[] = [
  {
    name: 'Proxy',
    type: 'select' as const,
    selected: 'Hong Kong 01',
    members: ['Hong Kong 01', 'Hong Kong 02', 'Japan 03', 'Singapore 02', 'US West 01', 'Fallback'],
    countries: { 'Hong Kong 01': 'HK', 'Hong Kong 02': 'HK', 'Japan 03': 'JP', 'Singapore 02': 'SG', 'US West 01': 'US' },
  },
  {
    name: 'AI Services',
    type: 'latency' as const,
    automatic: true,
    selected: null,
    members: ['Tokyo 01', 'Los Angeles 01'],
    countries: { 'Tokyo 01': 'JP', 'Los Angeles 01': 'US' },
  },
  {
    name: 'Streaming',
    type: 'fallback' as const,
    automatic: true,
    selected: null,
    members: ['Japan 03', 'Singapore 02', 'Taiwan 01'],
    countries: { 'Japan 03': 'JP', 'Singapore 02': 'SG', 'Taiwan 01': 'TW' },
  },
  {
    name: 'Load Balance',
    type: 'load-balance' as const,
    automatic: true,
    balancing: true,
    selected: null,
    members: ['Hong Kong 01', 'Hong Kong 02', 'Singapore 02'],
    countries: { 'Hong Kong 01': 'HK', 'Hong Kong 02': 'HK', 'Singapore 02': 'SG' },
  },
]

const mockCountries: Record<string, string> = {
  '17.253.144.10': 'GB', '142.250.66.78': 'US', '149.154.167.51': 'NL', '1.1.1.1': 'AU', '142.251.43.3': 'JP',
  '23.52.40.18': 'DE', '54.192.18.44': 'IE', '13.107.42.18': 'US', '140.82.112.33': 'US', '17.253.85.201': 'GB',
}
const mockOutbounds: Record<string, string> = {
  'Frankfurt 01': 'DE',
  'Amsterdam 01': 'NL',
  'Hong Kong 01': 'HK',
  'Hong Kong 02': 'HK',
  'Singapore 02': 'SG',
  'Tokyo 01': 'JP',
  'Tokyo AI 01': 'JP',
  'Japan 03': 'JP',
  'Taiwan 01': 'TW',
  'Los Angeles 01': 'US',
  'US West 01': 'US',
}

/** Mock destination and outbound country lookup for connections. */
export const mockRouteLookup: RouteLookup = {
  ip: async (ip) => mockCountries[ip] ?? null,
  outbound: (name) => mockOutbounds[name],
}

/** Mock recent traffic rate samples so the overview chart renders a complete trend in preview mode. */
export function mockTrafficHistory(now = Date.now()): TrafficHistory {
  const rates = Array.from({ length: RATE_HISTORY }, (_, index) => {
    const time = now - (RATE_HISTORY - 1 - index) * 1000
    const burst = Math.sin(index / 11) * 0.5 + Math.cos(index / 23) * 0.35 + 1.2
    const spike = index % 47 < 6 ? 2.1 : 1
    return {
      time,
      download: Math.round(burst * spike * 2_400_000),
      upload: Math.round((burst * 0.7 + 0.3) * 180_000),
    }
  })
  return {
    rates,
    samples: RATE_HISTORY,
    apps: [
      { key: 'com.google.Chrome', name: 'Google Chrome', path: '/Applications/Google Chrome.app', identifier: 'com.google.Chrome', speed: 4_820_000, activeAt: now },
      { key: 'com.spotify.client', name: 'Spotify', path: '/Applications/Spotify.app', identifier: 'com.spotify.client', speed: 960_000, activeAt: now },
      { key: 'ru.keepcoder.Telegram', name: 'Telegram', path: '/Applications/Telegram.app', identifier: 'ru.keepcoder.Telegram', speed: 420_000, activeAt: now },
      { key: '/usr/bin/curl', name: 'curl', path: '/usr/bin/curl', identifier: '/usr/bin/curl', speed: 220_000, activeAt: now },
    ],
    bytes: new Map(),
    time: now,
  }
}

/** Mock health check statuses for automatic proxy groups. */
export function mockGroupStatuses(): GroupStatus[] {
  return [
    {
      name: 'AI Services',
      type: 'latency',
      current: 'Tokyo 01',
      members: [
        { name: 'Tokyo 01', state: 'healthy', latencyMs: 42 },
        { name: 'Los Angeles 01', state: 'healthy', latencyMs: 148 },
      ],
    },
    {
      name: 'Streaming',
      type: 'fallback',
      current: 'Japan 03',
      members: [
        { name: 'Japan 03', state: 'healthy', latencyMs: 56 },
        { name: 'Singapore 02', state: 'healthy', latencyMs: 74 },
        { name: 'Taiwan 01', state: 'unhealthy' },
      ],
    },
    {
      name: 'Load Balance',
      type: 'load-balance',
      members: [
        { name: 'Hong Kong 01', state: 'healthy', latencyMs: 28 },
        { name: 'Hong Kong 02', state: 'healthy', latencyMs: 35 },
        { name: 'Singapore 02', state: 'healthy', latencyMs: 74 },
      ],
    },
  ]
}

/** Mock proxies, groups, endpoints, inbounds, rules, and rule sets for browser preview. */
export function mockSettings(): Settings {
  return {
    routing: { mode: 'rule' },
    bypassDscp: 0,
    bypassCidr: ['127.0.0.0/8', '10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'],
    inbounds: [
      { name: 'mixed-local', type: 'mixed', listen: '127.0.0.1:7890' },
      { name: 'transparent-local', type: 'transparent', listen: '127.0.0.1:7892' },
    ],
    proxies: [
      {
        name: 'Frankfurt 01',
        type: 'tuic',
        server: '198.51.100.10',
        port: 443,
        uuid: '6f2d8b1a-4c3e-4d1a-9f8e-1234567890ab',
        password: 'mock-password',
        skipCertVerify: false,
        congestionController: 'bbr',
        udpRelayMode: 'native',
        alpn: ['h3'],
        country: 'DE',
        tags: ['EU', 'Low Latency'],
      },
      {
        name: 'Amsterdam 01',
        type: 'vless',
        flow: 'xtls-rprx-vision',
        server: '198.51.100.22',
        port: 443,
        uuid: '9b12c34d-5e6f-47a8-9b0c-abcdef123456',
        tls: true,
        alpn: ['h2', 'http/1.1'],
        skipCertVerify: false,
        network: 'tcp',
        wsPath: '',
        country: 'NL',
        tags: ['BGP'],
      },
      {
        name: 'Singapore 02',
        type: 'tuic',
        server: '203.0.113.12',
        port: 9443,
        uuid: '3a7e1f4c-8d2b-4a9e-b123-7890abcdef12',
        password: 'mock-password',
        alpn: ['h3'],
        skipCertVerify: false,
        congestionController: 'bbr',
        udpRelayMode: 'quic',
        zeroRtt: true,
        country: 'SG',
        tags: ['Streaming'],
      },
      {
        name: 'Tokyo 01',
        type: 'hysteria2',
        server: '203.0.113.18',
        port: '443,20000-20500',
        hopInterval: 30,
        password: 'mock-password',
        skipCertVerify: false,
        country: 'JP',
        tags: ['AI', 'Streaming'],
      },
      {
        name: 'Tokyo AI 01',
        type: 'vless',
        flow: 'xtls-rprx-vision',
        server: '203.0.113.88',
        port: 443,
        uuid: '4e8b7a2c-9d1f-4c3a-8b5e-2f1a9c0d3e4f',
        tls: true,
        alpn: ['h2'],
        skipCertVerify: false,
        network: 'tcp',
        wsPath: '',
        country: 'JP',
        tags: ['AI'],
      },
      {
        name: 'Japan 03',
        type: 'tuic',
        server: '203.0.113.44',
        port: 9443,
        uuid: '8c4d2e1f-7a6b-4c9d-8e2f-456789abcdef',
        password: 'mock-password',
        alpn: ['h3'],
        skipCertVerify: false,
        congestionController: 'bbr_quiche',
        dialer: 'Frankfurt 01',
        country: 'JP',
        tags: ['Streaming', 'Native'],
      },
      {
        name: 'Taiwan 01',
        type: 'trojan',
        server: '203.0.113.9',
        port: 443,
        password: 'mock-password',
        alpn: ['h2', 'http/1.1'],
        skipCertVerify: false,
        network: 'ws',
        wsPath: '/ws',
        country: 'TW',
        tags: ['Media'],
      },
      {
        name: 'Los Angeles 01',
        type: 'vless',
        server: '198.51.100.24',
        port: 443,
        uuid: '1d2e3f4a-5b6c-4d7e-8f9a-0b1c2d3e4f5a',
        tls: true,
        alpn: ['http/1.1'],
        skipCertVerify: false,
        network: 'ws',
        wsPath: '/ray',
        country: 'US',
        tags: ['AI', 'US West'],
      },
      {
        name: 'US West 01',
        type: 'socks5',
        server: '198.51.100.88',
        port: 1080,
        country: 'US',
        tags: ['Backup'],
      },
    ],
    endpoints: [
      {
        name: 'WARP Egress',
        type: 'warp',
        transport: 'auto',
        storage: 'persistent',
        acceptTerms: true,
      },
      {
        name: 'Corp WireGuard',
        type: 'wireguard',
        server: '192.0.2.50',
        port: 51820,
        privateKey: 'mock-private-key',
        peerPublicKey: 'mock-peer-public-key',
        ipv4: '10.66.0.2/32',
        mtu: 1420,
        keepalive: 25,
      },
    ],
    proxyGroups: [
      { name: 'Proxy', type: 'select', source: 'all', selected: 'Frankfurt 01' },
      { name: 'AI Services', type: 'latency', source: 'filter', filter: { tags: ['AI'] } },
      { name: 'Streaming', type: 'fallback', source: 'manual', members: ['Japan 03', 'Singapore 02', 'Taiwan 01'] },
      { name: 'Load Balance', type: 'load-balance', strategy: 'consistent-hash', source: 'filter', filter: { countries: ['DE', 'NL', 'SG'] } },
    ],
    ruleSets: [
      {
        name: 'ads-block',
        rules: ['DOMAIN-SUFFIX,doubleclick.net', 'DOMAIN-SUFFIX,googlesyndication.com', 'DOMAIN-SUFFIX,adservice.google.com'],
      },
      {
        name: 'ai-services',
        rules: ['DOMAIN-SUFFIX,openai.com', 'DOMAIN-SUFFIX,chatgpt.com', 'DOMAIN-SUFFIX,anthropic.com', 'DOMAIN-SUFFIX,claude.ai', 'DOMAIN-SUFFIX,oaistatic.com'],
      },
      {
        name: 'google',
        rules: ['DOMAIN-SUFFIX,google.com', 'DOMAIN-SUFFIX,gstatic.com', 'DOMAIN-SUFFIX,googleapis.com', 'DOMAIN-SUFFIX,youtube.com', 'DOMAIN-SUFFIX,googlevideo.com', 'DOMAIN-SUFFIX,gemini.google.com'],
      },
      {
        name: 'telegram',
        rules: ['DOMAIN-SUFFIX,t.me', 'DOMAIN-SUFFIX,telegram.org', 'IP-CIDR,149.154.160.0/20', 'IP-CIDR,91.108.4.0/22'],
      },
    ],
    scripts: [
      {
        name: 'Work Hours',
        id: 'work-hours',
        code: "function match(flow) {\n  const hour = new Date().getHours()\n  return hour >= 9 && hour < 18 && flow.domain?.endsWith('.internal') === true\n}",
        geosite: ['cn'],
      },
    ],
    rules: [
      '# Ad blocking & common services',
      'RULE-SET,ads-block,REJECT',
      'RULE-SET,ai-services,AI Services',
      'RULE-SET,google,Proxy',
      'RULE-SET,telegram,Singapore 02',
      'DOMAIN-KEYWORD,spotify,Streaming',
      'APP.BUNDLE-ID,com.apple.Safari,DIRECT',
      '# disabled: DOMAIN-SUFFIX,github.com,Proxy',
      'IP-CIDR,10.0.0.0/8,Corp WireGuard',
      'GEOIP,LAN,PASS',
      'GEOIP,GB,DIRECT',
      'GEOSITE,PRIVATE,DIRECT',
      'script.ref,work-hours,DIRECT',
      'MATCH,Proxy',
    ],
    dns: {
      listen: ['127.0.0.1:53'],
      hijack: ['udp:53', 'tcp:53'],
      upstream: [
        { name: 'System', type: 'system' },
        { name: 'Quad9 DoH', type: 'doh', url: 'https://dns.quad9.net/dns-query', bootstrap: ['9.9.9.9'] },
        { name: 'Cloudflare DoH', type: 'doh', url: 'https://cloudflare-dns.com/dns-query', bootstrap: ['1.1.1.1'], outbound: 'Frankfurt 01' },
        { name: 'Google DoQ', type: 'doq', server: 'dns.google', port: 853, bootstrap: ['8.8.8.8'], outbound: 'Proxy' },
      ],
      routing: {
        rules: [
          { match: { 'domain.geo': ['private'] }, upstream: ['System'] },
          { match: { 'domain.suffix': ['google.com', 'youtube.com'] }, upstream: ['Google DoQ', 'Cloudflare DoH'] },
        ],
        fallback: ['Cloudflare DoH', 'Quad9 DoH'],
      },
      fakeIp: {
        enabled: true,
        mode: 'exclude',
        geosite: ['private'],
        inet4Range: '198.18.0.0/15',
        ttl: 1,
      },
    },
  }
}

/** Mock proxy status bars and link-check latencies for browser preview. */
export function mockLinkCheckSnapshot(proxies: ProxyNode[], now = Date.now()): LinkCheckSnapshot {
  const intervalSeconds = 60
  const makeSamples = (baseLatency: number, pattern: number[]): LinkCheckSample[] =>
    pattern.map((state, index) => {
      const time = now - (pattern.length - 1 - index) * intervalSeconds * 1000
      if (state === 0) {
        return { time, latencyMs: null, error: 'Connection timed out', event: null, failures: 1, successes: 0, unhealthy: true, networkUnavailable: false }
      }
      const latencyMs = state === 2 ? baseLatency + 920 : baseLatency + ((index * 17) % 35)
      return { time, latencyMs, error: null, event: null, failures: 0, successes: 1, unhealthy: false, networkUnavailable: false }
    })

  const patterns: Record<string, [number, number[]]> = {
    'Frankfurt 01': [18, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]],
    'Amsterdam 01': [22, [1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1]],
    'Singapore 02': [72, [1, 1, 1, 2, 2, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]],
    'Tokyo 01': [42, [1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]],
    'Tokyo AI 01': [48, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 2, 0, 0, 0, 0, 0]],
    'Japan 03': [56, [1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1]],
    'Taiwan 01': [84, [1, 2, 2, 1, 1, 1, 1, 0, 0, 1, 1, 1, 2, 1, 1, 1, 1, 1, 0, 0, 1, 1, 1, 0]],
    'Los Angeles 01': [148, [1, 1, 2, 1, 1, 1, 1, 1, 2, 2, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1]],
    'US West 01': [210, [2, 2, 1, 1, 2, 0, 1, 1, 2, 2, 1, 1, 2, 1, 1, 2, 2, 1, 1, 1, 2, 1, 1, 1]],
  }

  const paths = proxies.map((proxy) => {
    const [baseLatency, pattern] = patterns[proxy.name] ?? [90, Array<number>(24).fill(1)]
    const recent = makeSamples(baseLatency, pattern)
    const latest = recent.at(-1) ?? null
    const succeeded = recent.filter((sample) => sample.latencyMs !== null).length
    let trailingFailures = 0
    for (let i = recent.length - 1; i >= 0; i--) {
      if (recent[i].unhealthy) trailingFailures++
      else break
    }
    return {
      id: proxy.id ?? proxy.name,
      name: proxy.name,
      revision: 'mock',
      coreVersion: 'mock',
      selected: true,
      state: trailingFailures >= 2 ? 'unavailable' : latest?.unhealthy ? 'suspect' : 'available',
      latest,
      count: recent.length,
      succeeded,
      recent,
    }
  })

  return {
    settings: { enabled: true, intervalSeconds, url: 'https://www.gstatic.com/generate_204', expectedStatus: 204, paths: paths.map((path) => path.id) },
    running: false,
    paused: false,
    storageError: null,
    paths,
    history: [],
    truncated: false,
    since: now - 24 * intervalSeconds * 1000,
    until: now,
  }
}

/** Mock latency measurements for displaying proxy and endpoint latencies without a backend. */
export function mockMeasurements(settings: Settings, now = Date.now()): Measurements {
  const outbounds = [...settings.proxies, ...(settings.endpoints ?? [])]
  const latencies: Record<string, { latencyMs?: number; error?: string }> = {
    'Frankfurt 01': { latencyMs: 18 },
    'Amsterdam 01': { latencyMs: 22 },
    'Singapore 02': { latencyMs: 74 },
    'Tokyo 01': { latencyMs: 42 },
    'Tokyo AI 01': { error: 'Handshake timed out' },
    'Japan 03': { latencyMs: 56 },
    'Taiwan 01': { error: 'Connection timed out' },
    'Los Angeles 01': { latencyMs: 148 },
    'US West 01': { latencyMs: 215 },
    'WARP Egress': { latencyMs: 112 },
    'Corp WireGuard': { latencyMs: 19 },
  }
  return {
    latency: Object.fromEntries(
      outbounds.map((outbound) => {
        const sample = latencies[outbound.name] ?? { latencyMs: 95 }
        return [
          outbound.name,
          {
            fingerprint: outboundFingerprint(outbounds, outbound.name),
            testedAt: now - 35_000,
            result: { name: outbound.name, latencyMs: sample.latencyMs ?? null, error: sample.error ?? null },
          },
        ]
      }),
    ),
    speed: {},
  }
}

const emptyDnsStats = (): DnsStats => ({
  count: 0, answers: 0, nxDomain: 0, noData: 0, serverErrors: 0, refused: 0,
  timeouts: 0, transportErrors: 0, invalidResponses: 0, cancelled: 0,
  networkUnavailable: 0, overloaded: 0, latencyCount: 0, latencyBins: [], maxMs: 0,
})

/** Mock 24-hour passive status bars and latencies for DNS servers in backendless preview. */
export function mockDnsQualitySnapshot(
  upstreams: DnsConfig['upstream'],
  now = Date.now(),
): DnsQualitySnapshot {
  const HOUR_MS = 3_600_000
  const endHour = Math.floor(now / HOUR_MS) * HOUR_MS
  const patterns: Record<string, [number, number[]]> = {
    'System': [12, [1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1]],
    'AliDNS DoH': [28, [1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 1, 1]],
    'Cloudflare DoH': [64, [1, 1, 2, 1, 1, 1, 1, 1, 1, 0, 1, 1, 1, 2, 1, 1, 1, 1, 1, 1, 1, 2, 1, 1]],
    'Google DoQ': [92, [1, 1, 1, 2, 1, 1, 0, 1, 1, 1, 2, 1, 1, 1, 1, 1, 0, 0, 1, 1, 2, 1, 1, 0]],
  }

  const resolverBuckets = upstreams.map((upstream, idx) => {
    const [baseLatency, pattern] = patterns[upstream.name] ?? [48 + idx * 18, Array<number>(24).fill(1)]
    const points = pattern.map((state, index) => {
      const time = endHour - (pattern.length - 1 - index) * HOUR_MS
      if (state === 0) {
        return { time, succeeded: 0, failed: 3, timeouts: 3, p50: null }
      }
      if (state === 2) {
        return {
          time,
          succeeded: 18,
          failed: 2,
          timeouts: 1,
          p50: baseLatency + 140 + ((index * 19) % 45),
        }
      }
      return {
        time,
        succeeded: 24 + ((index * 7) % 20),
        failed: 0,
        timeouts: 0,
        p50: baseLatency + ((index * 11) % 18),
      }
    })
    return {
      resolverId: `mock-dns-${idx}`,
      name: upstream.name,
      protocol: upstream.type,
      points,
    }
  })

  return {
    since: endHour - 23 * HOUR_MS,
    until: endHour + HOUR_MS,
    resolutionMs: HOUR_MS,
    availableSince: endHour - 23 * HOUR_MS,
    persistedAt: now,
    mode: 'memory',
    storageError: null,
    dropped: 0,
    interrupted: false,
    truncated: false,
    summary: {
      queries: emptyDnsStats(),
      attempts: emptyDnsStats(),
      memoryCache: 0,
      restoredCache: 0,
      upstreamQueries: 0,
      local: 0,
      admission: 0,
    },
    rows: [],
    history: [],
    resolverBuckets,
    ruleHits: { rules: [3820, 764, 129, 41, 17, 9], fallback: 12406 },
  }
}

const mockCnSuffixes = ['cn', 'baidu.com', 'qq.com', 'taobao.com', 'alibaba.com', 'bilibili.com', '163.com', 'jd.com']

function matchDomainList(
  domain: string,
  list: { domain?: string[]; domainSuffix?: string[]; geosite?: string[] },
): 'domain' | 'domainSuffix' | 'geosite' | null {
  const normalized = domain.trim().replace(/\.$/, '').toLowerCase()
  if (list.domain?.some((item) => item.trim().toLowerCase() === normalized)) return 'domain'
  if (
    list.domainSuffix?.some((suffix) => {
      const target = suffix.trim().toLowerCase()
      return normalized === target || normalized.endsWith(`.${target}`)
    })
  ) {
    return 'domainSuffix'
  }
  if (
    list.geosite?.some((code) => {
      const tag = code.trim().toLowerCase()
      if (tag === 'cn') return mockCnSuffixes.some((s) => normalized === s || normalized.endsWith(`.${s}`))
      if (tag === 'google') return ['google.com', 'youtube.com', 'gstatic.com', 'googleapis.com'].some((s) => normalized === s || normalized.endsWith(`.${s}`))
      return false
    })
  ) {
    return 'geosite'
  }
  return null
}

/** Mock DNS routing policy evaluation and lookup results for interactive ?mock preview. */
export function mockDnsDetection(
  settings: Settings,
  scope: 'common' | RoutingMode,
  domain: string,
  recordType = 'A',
): DnsDetection {
  const dns = scope === 'common' ? settings.dns : modeDns(settings, scope)
  if (dns?.routing?.mode === 'trafficRules') {
    return {
      matchedIndex: null,
      matchedBy: 'trafficRules',
      upstream: dns.upstream.map((item) => item.name),
      fakeIp: evalMockFakeIp(settings.dns?.fakeIp, domain),
    }
  }
  const rules = dns?.routing?.rules ?? []
  for (let i = 0; i < rules.length; i++) {
    const condition = rules[i].match
    const matchedBy = 'domain.name' in condition && matchDomainList(domain, { domain: condition['domain.name'] }) ? 'domain.name'
      : 'domain.suffix' in condition && matchDomainList(domain, { domainSuffix: condition['domain.suffix'] }) ? 'domain.suffix'
      : 'domain.geo' in condition && matchDomainList(domain, { geosite: condition['domain.geo'] }) ? 'domain.geo'
      : 'query.type' in condition && condition['query.type'].some((type) => type.toUpperCase() === recordType.toUpperCase()) ? 'query.type'
      : null
    if (matchedBy) {
      const fakeIp = evalMockFakeIp(settings.dns?.fakeIp, domain)
      return { matchedIndex: i, matchedBy, upstream: rules[i].upstream, fakeIp }
    }
  }
  const fakeIp = evalMockFakeIp(settings.dns?.fakeIp, domain)
  if (dns?.routing) {
    return { matchedIndex: null, matchedBy: 'fallback', upstream: dns.routing.fallback ?? [], fakeIp }
  }
  return {
    matchedIndex: null,
    matchedBy: 'all',
    upstream: (dns?.upstream ?? []).map((u) => u.name),
    fakeIp,
  }
}

function evalMockFakeIp(fakeIp: DnsConfig['fakeIp'], domain: string): boolean {
  if (!fakeIp?.enabled) return false
  const mode = fakeIp.mode ?? 'exclude'
  if (mode === 'all') return true
  const listed = matchDomainList(domain, fakeIp) !== null
  return mode === 'include' ? listed : !listed
}

export function mockDnsQuery(domain: string, kind: string, fakeIp: boolean): string {
  const fqdn = domain.endsWith('.') ? domain : `${domain}.`
  if (fakeIp && (kind === 'A' || kind === 'AAAA')) {
    return kind === 'A'
      ? `Query: ${fqdn} A\nStatus: No Error\n${fqdn} 1 IN A 198.18.0.42`
      : `Query: ${fqdn} AAAA\nStatus: No Error\nNo answer records`
  }
  if (kind === 'AAAA') {
    return `Query: ${fqdn} AAAA\nStatus: No Error\n${fqdn} 300 IN AAAA 2606:2800:220:1:248:1893:25c8:1946`
  }
  if (kind === 'TXT') {
    return `Query: ${fqdn} TXT\nStatus: No Error\n${fqdn} 300 IN TXT "v=spf1 -all"`
  }
  if (kind === 'MX') {
    return `Query: ${fqdn} MX\nStatus: No Error\n${fqdn} 300 IN MX 10 mail.${fqdn}`
  }
  if (kind === 'CNAME') {
    return `Query: ${fqdn} CNAME\nStatus: No Error\n${fqdn} 300 IN CNAME edge.${fqdn}`
  }
  if (kind === 'HTTPS') {
    return `Query: ${fqdn} HTTPS\nStatus: No Error\n${fqdn} 300 IN HTTPS 1 . alpn="h2,h3"`
  }
  return `Query: ${fqdn} A\nStatus: No Error\n${fqdn} 120 IN A 93.184.216.34\n${fqdn} 120 IN A 93.184.216.35`
}


const historySeeds: Array<Seed & { ageMinutes: number; durationSec: number }> = [
  { ageMinutes: 6, durationSec: 3.1, appName: 'Google Chrome', appIdentifier: 'com.google.Chrome', domain: 'api.openai.com', domainSource: 'sni', targetHost: '104.18.7.192', targetPort: 443, protocol: 'tls', route: 'Proxy', routeKind: 'proxy', outboundName: 'Tokyo AI 01', matchedRule: 'RULE-SET,ai-services', status: 'closed', statusText: 'Failed', error: 'Proxy handshake timed out', uploadBytes: 1_240, downloadBytes: 0, timing: { traceId: 101, durationMs: 3100, truncated: false, link: { carrier: 'vless', clientServer: 'failed', requestAccepted: false, serverTarget: 'pending', transportError: '203.0.113.88:443 handshake timed out' }, stages: [{ id: 1, parentId: null, name: 'establish', startMs: 0, durationMs: 3100, status: 'failed' }] } },
  { ageMinutes: 14, durationSec: 18.4, appName: 'Safari', appIdentifier: 'com.apple.Safari', domain: 'bahamut.com.tw', domainSource: 'sni', targetHost: '104.16.120.42', targetPort: 443, protocol: 'tls', route: 'Proxy', routeKind: 'proxy', outboundName: 'Taiwan 01', matchedRule: 'DOMAIN-SUFFIX,bahamut.com.tw', status: 'closed', statusText: 'Failed', error: 'Upstream connection reset', uploadBytes: 3_520, downloadBytes: 12_800 },
  { ageMinutes: 23, durationSec: 42.7, appName: 'Visual Studio Code', appIdentifier: 'com.microsoft.VSCode', domain: 'api.github.com', domainSource: 'sni', targetHost: '20.205.243.168', targetPort: 443, protocol: 'tls', route: 'Proxy', routeKind: 'proxy', outboundName: 'Frankfurt 01', matchedRule: 'DOMAIN-SUFFIX,github.com', status: 'closed', statusText: 'Closed', uploadBytes: 94_208, downloadBytes: 1_843_200 },
  { ageMinutes: 48, durationSec: 112.5, appName: 'Google Chrome', appIdentifier: 'com.google.Chrome', domain: 'r3---sn-ogueln7s.googlevideo.com', domainSource: 'sni', targetHost: '142.250.71.14', targetPort: 443, protocol: 'quic', transport: 'UDP', route: 'Proxy', routeKind: 'proxy', outboundName: 'Singapore 02', matchedRule: 'DOMAIN-SUFFIX,googlevideo.com', zeroRtt: true, status: 'closed', statusText: 'Closed', uploadBytes: 215_040, downloadBytes: 42_991_616 },
  { ageMinutes: 95, durationSec: 1.2, appName: 'Safari', appIdentifier: 'com.apple.Safari', domain: 'www.bbc.co.uk', domainSource: 'sni', targetHost: '151.101.0.81', targetPort: 443, protocol: 'tls', route: 'Direct', routeKind: 'direct', matchedRule: 'GEOIP,GB', status: 'closed', statusText: 'Closed', uploadBytes: 14_336, downloadBytes: 860_160 },
  { ageMinutes: 180, durationSec: 6.8, appName: 'curl', appIdentifier: '/usr/bin/curl', domain: 'registry.npmjs.org', domainSource: 'fakeIp', targetHost: '104.16.25.34', targetPort: 443, protocol: 'tls', route: 'Proxy', routeKind: 'proxy', outboundName: 'Los Angeles 01', matchedRule: 'MATCH', status: 'closed', statusText: 'Closed', uploadBytes: 8_192, downloadBytes: 6_291_456 },
  { ageMinutes: 420, durationSec: 0.4, appName: 'Google Chrome', appIdentifier: 'com.google.Chrome', domain: 'pagead2.googlesyndication.com', targetHost: '0.0.0.0', targetPort: 443, protocol: 'tls', route: 'Blocked', routeKind: 'blocked', matchedRule: 'RULE-SET,ads-block', status: 'closed', statusText: 'Blocked', uploadBytes: 0, downloadBytes: 0 },
  { ageMinutes: 2_160, durationSec: 54.0, appName: 'Spotify', appIdentifier: 'com.spotify.client', domain: 'ap-gue1.spotify.com', targetHost: '35.186.224.24', targetPort: 443, protocol: 'tls', route: 'Proxy', routeKind: 'proxy', outboundName: 'Tokyo 01', matchedRule: 'DOMAIN-KEYWORD,spotify', status: 'closed', statusText: 'Closed', uploadBytes: 48_128, downloadBytes: 14_680_064 },
]

/** Mock paginated connection history for live + history preview in ?mock mode. */
export function mockHistoryPage(query: HistoryQuery, now = Date.now()): HistoryPage {
  const since = query.since ?? 0
  const until = query.until ?? now
  const limit = query.limit ?? 100
  const allItems: Array<{ seq: number; conn: Connection }> = historySeeds.map((seed, index) => {
    const startTime = now - seed.ageMinutes * 60_000
    const endTime = startTime + Math.round(seed.durationSec * 1000)
    const status = seed.status ?? 'closed'
    return {
      seq: 1000 - index,
      conn: {
        id: `hist-${index}`,
        instanceId: 'mock',
        runtimeName: 'mock',
        backend: 'macosFlow',
        capabilities: { canClose: false, traffic: true, lifecycle: true },
        transport: 'TCP',
        startTime,
        endTime,
        duration: seed.durationSec,
        appIdentifier: '',
        appPath: '',
        statusText: 'Closed',
        uploadBytes: 0,
        downloadBytes: 0,
        ...seed,
        status,
      },
    }
  })

  const filtered = allItems.filter(({ seq, conn }) => {
    if (query.before !== undefined && seq >= query.before) return false
    if (conn.startTime < since || conn.startTime > until) return false
    if (query.application) {
      const key = conn.appIdentifier || conn.appPath || conn.appName
      if (key !== query.application) return false
    }
    if (query.route && conn.route !== query.route) return false
    if (query.failed && !conn.error) return false
    if (query.status && conn.status !== query.status) return false
    if (query.search) {
      const q = query.search.toLowerCase()
      const hay = `${conn.appName} ${conn.appIdentifier} ${conn.domain ?? ''} ${conn.targetHost} ${conn.outboundName ?? ''} ${conn.matchedRule ?? ''}`.toLowerCase()
      if (!hay.includes(q)) return false
    }
    return true
  })

  const pageSlice = filtered.slice(0, limit)
  const hasMore = filtered.length > limit
  return {
    enabled: true,
    storageError: null,
    dropped: 0,
    evicted: 0,
    persistedAt: now - 1500,
    availableSince: now - 7 * 24 * 3_600_000,
    interrupted: false,
    items: pageSlice.map((entry) => entry.conn),
    next: hasMore ? pageSlice.at(-1)?.seq ?? null : null,
    detail: null,
  }
}
