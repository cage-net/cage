import { describe, expect, test } from 'bun:test'
import { computeNodeHealthMap, listUnhealthyNodes } from '@/lib/node-health'
import {
  computeConnectionsSummary,
  computeProtocolBadges,
  computeRowStatus,
  computeTrafficBar,
  DEFAULT_CONNECTION_SORT,
  formatConnectionTime,
  mergeUnifiedConnections,
  nextConnectionSort,
} from '@/lib/connections-view-visual'
import type { LinkCheckSnapshot } from '@/lib/link-check'
import type { QualitySnapshot } from '@/lib/quality'
import type { Connection, ConnectionSnapshot, ProxyNode } from '@/types'

function makeConn(partial: Partial<Connection> & { id: string }): Connection {
  return {
    instanceId: 'inst-1',
    runtimeName: 'default',
    backend: 'macosFlow',
    capabilities: { canClose: true, traffic: true, lifecycle: true },
    transport: 'TCP',
    startTime: 1_700_000_000_000,
    duration: 12,
    appName: 'Google Chrome',
    appIdentifier: 'com.google.Chrome',
    appPath: '/Applications/Google Chrome.app',
    targetHost: '142.250.66.78',
    targetPort: 443,
    route: 'Proxy',
    routeKind: 'proxy',
    outboundName: 'Hong Kong 01',
    status: 'active',
    statusText: 'Active',
    uploadBytes: 1024,
    downloadBytes: 4096,
    ...partial,
  }
}

const sampleProxies: ProxyNode[] = [
  {
    id: 'p-hk',
    name: 'Hong Kong 01',
    type: 'socks5',
    server: '1.1.1.1',
    port: 1080,
    country: 'HK',
    tags: [],
  },
  {
    id: 'p-ai',
    name: 'AI Tokyo 01',
    type: 'socks5',
    server: '2.2.2.2',
    port: 1080,
    country: 'JP',
    tags: ['AI'],
  },
  {
    id: 'p-tw',
    name: 'Taiwan 01',
    type: 'socks5',
    server: '3.3.3.3',
    port: 1080,
    country: 'TW',
    tags: [],
  },
]

describe('node-health', () => {
  test('classifies unavailable and suspect linkCheck paths as down with trailing failure count', () => {
    const now = 1_700_000_000_000
    const linkCheck: LinkCheckSnapshot = {
      settings: { enabled: true, intervalSeconds: 60, url: 'https://example.com', expectedStatus: 204, paths: ['p-hk', 'p-ai', 'p-tw'] },
      running: false,
      paused: false,
      storageError: null,
      history: [],
      truncated: false,
      since: now - 3600_000,
      until: now,
      paths: [
        {
          id: 'p-hk',
          name: 'Hong Kong 01',
          revision: '1',
          coreVersion: '1',
          selected: true,
          state: 'available',
          count: 2,
          succeeded: 2,
          latest: { time: now, latencyMs: 32, error: null, event: null, failures: 0, successes: 1, unhealthy: false, networkUnavailable: false },
          recent: [
            { time: now - 60_000, latencyMs: 30, error: null, event: null, failures: 0, successes: 1, unhealthy: false, networkUnavailable: false },
            { time: now, latencyMs: 32, error: null, event: null, failures: 0, successes: 1, unhealthy: false, networkUnavailable: false },
          ],
        },
        {
          id: 'p-ai',
          name: 'AI Tokyo 01',
          revision: '1',
          coreVersion: '1',
          selected: true,
          state: 'unavailable',
          count: 3,
          succeeded: 0,
          latest: { time: now, latencyMs: null, error: 'Handshake timed out', event: 'unavailable', failures: 3, successes: 0, unhealthy: true, networkUnavailable: false },
          recent: [
            { time: now - 120_000, latencyMs: null, error: 'Handshake timed out', event: null, failures: 1, successes: 0, unhealthy: true, networkUnavailable: false },
            { time: now - 60_000, latencyMs: null, error: 'Handshake timed out', event: null, failures: 2, successes: 0, unhealthy: true, networkUnavailable: false },
            { time: now, latencyMs: null, error: 'Handshake timed out', event: 'unavailable', failures: 3, successes: 0, unhealthy: true, networkUnavailable: false },
          ],
        },
        {
          id: 'p-tw',
          name: 'Taiwan 01',
          revision: '1',
          coreVersion: '1',
          selected: true,
          state: 'suspect',
          count: 2,
          succeeded: 1,
          latest: { time: now, latencyMs: null, error: 'Connection timed out', event: null, failures: 1, successes: 0, unhealthy: true, networkUnavailable: false },
          recent: [
            { time: now - 60_000, latencyMs: 85, error: null, event: null, failures: 0, successes: 1, unhealthy: false, networkUnavailable: false },
            { time: now, latencyMs: null, error: 'Connection timed out', event: null, failures: 1, successes: 0, unhealthy: true, networkUnavailable: false },
          ],
        },
      ],
    }

    const connections = [
      makeConn({ id: 'inst-1/1', outboundName: 'AI Tokyo 01', error: 'Handshake timed out', status: 'closed', statusText: 'Connect failed' }),
      makeConn({ id: 'inst-1/2', outboundName: 'AI Tokyo 01', error: 'Handshake timed out', status: 'closed', statusText: 'Connect failed' }),
      makeConn({ id: 'inst-1/3', outboundName: 'Hong Kong 01' }),
    ]

    const map = computeNodeHealthMap({ proxies: sampleProxies, linkCheck, connections })
    expect(map.get('hong kong 01')?.status).toBe('healthy')
    expect(map.get('ai tokyo 01')?.status).toBe('down')
    expect(map.get('ai tokyo 01')?.label).toBe('Unavailable')
    expect(map.get('ai tokyo 01')?.reason).toContain('3 consecutive check failures')
    expect(map.get('ai tokyo 01')?.affectedConnections).toBe(2)
    expect(map.get('taiwan 01')?.status).toBe('down')
    expect(map.get('taiwan 01')?.label).toBe('Check Failed')

    const down = listUnhealthyNodes(map)
    expect(down.map((n) => n.name)).toEqual(['AI Tokyo 01', 'Taiwan 01'])
  })

  test('does not blame proxy node when link timing shows clientServer connected and only serverTarget failed', () => {
    const connections = [
      makeConn({
        id: 'inst-1/10',
        outboundName: 'Hong Kong 01',
        status: 'closed',
        statusText: 'Connect failed',
        error: 'Target connection timed out',
        timing: {
          traceId: 1,
          durationMs: 3000,
          truncated: false,
          link: {
            carrier: 'cage-wire',
            clientServer: 'connected',
            requestAccepted: true,
            serverTarget: 'failed',
          },
          stages: [],
        },
      }),
    ]

    const map = computeNodeHealthMap({ proxies: sampleProxies, connections })
    expect(map.get('hong kong 01')?.status).toBe('healthy')
    expect(listUnhealthyNodes(map)).toHaveLength(0)
  })

  test('flags node as down immediately when clientServer fails or quality bucket fails >= 50%', () => {
    const now = 1_700_000_000_000
    const quality: QualitySnapshot = {
      enabled: true,
      storageError: null,
      dropped: 0,
      persistedAt: now,
      availableSince: now - 86_400_000,
      since: now - 86_400_000,
      until: now,
      resolutionMs: 3_600_000,
      current: [{ id: 'p-tw', name: 'Taiwan 01', protocol: 'trojan', revision: '1', server: '3.3.3.3', port: 1080 }],
      rows: [],
      totals: [],
      history: [],
      segments: [],
      proxyBuckets: [
        {
          proxyId: 'p-tw',
          points: [{ time: now - 1800_000, connected: 1, connectFailed: 4, connectP50: null, nodeRttMeanMs: null }],
        },
      ],
    }

    const connections = [
      makeConn({
        id: 'inst-1/11',
        outboundName: 'AI Tokyo 01',
        status: 'closed',
        statusText: 'Connect failed',
        error: 'TLS handshake failed',
        timing: {
          traceId: 2,
          durationMs: 400,
          truncated: false,
          link: {
            carrier: 'vless',
            clientServer: 'failed',
            requestAccepted: false,
            serverTarget: 'pending',
            transportError: 'connection reset',
          },
          stages: [],
        },
      }),
    ]

    const map = computeNodeHealthMap({ proxies: sampleProxies, quality, connections })
    expect(map.get('ai tokyo 01')?.status).toBe('down')
    expect(map.get('ai tokyo 01')?.label).toBe('Node Unreachable')
    expect(map.get('taiwan 01')?.status).toBe('down')
    expect(map.get('taiwan 01')?.source).toBe('quality')
  })
})

describe('connections-view-visual', () => {
  const snapshot: ConnectionSnapshot = {
    active: [
      makeConn({ id: 'inst-1/a1', startTime: 3000, uploadBytes: 1000, downloadBytes: 50_000_000, outboundName: 'Hong Kong 01' }),
      makeConn({ id: 'inst-1/a2', startTime: 1000, route: 'Direct', routeKind: 'direct', outboundName: undefined, uploadBytes: 200, downloadBytes: 800 }),
    ],
    closed: [
      makeConn({ id: 'inst-1/c1', startTime: 4000, status: 'closed', statusText: 'Connect failed', error: 'Timed out', outboundName: 'AI Tokyo 01', uploadBytes: 500, downloadBytes: 0 }),
    ],
    stats: {
      totalProxiedRequests: 10,
      activeProxiedConnections: 1,
      totalDirectRequests: 5,
      totalBlockedRequests: 0,
      totalUploadBytes: 1700,
      totalDownloadBytes: 50_000_800,
      uploadSpeed: 0,
      downloadSpeed: 0,
    },
  }

  const historyItems: Connection[] = [
    // Same ID as live active (raw id = 'a1'); should be deduplicated in favor of the live record
    makeConn({ id: 'a1', startTime: 3000, uploadBytes: 10, downloadBytes: 20, status: 'active' }),
    // Purely historical closed connection
    makeConn({ id: 'h1', startTime: 2000, status: 'closed', statusText: 'Closed', route: 'Blocked', routeKind: 'blocked', outboundName: undefined, uploadBytes: 0, downloadBytes: 0 }),
  ]

  const resolveLabel = (c: Connection) => c.outboundName ?? c.route

  test('merges live and history by ID with live precedence, sorted newest-first by default', () => {
    const { beforeRouteFilter, rows } = mergeUnifiedConnections({
      snapshot,
      historyItems,
      pageIndex: 0,
      statusFilter: 'all',
      routeFilter: 'all',
      appFilter: null,
      nodeFilter: null,
      searchQuery: '',
      sort: DEFAULT_CONNECTION_SORT,
      resolvePolicyLabel: resolveLabel,
    })

    expect(rows.map((r) => r.connection.id)).toEqual([
      'inst-1/c1',
      'inst-1/a1',
      'inst-1/h1',
      'inst-1/a2',
    ])
    // a1 must retain the live 50 MB download count and live-active source rather than the historical 20 B record
    const a1 = rows.find((r) => r.connection.id === 'inst-1/a1')
    expect(a1?.source).toBe('live-active')
    expect(a1?.connection.downloadBytes).toBe(50_000_000)

    const h1 = rows.find((r) => r.connection.id === 'inst-1/h1')
    expect(h1?.source).toBe('history')
    expect(h1?.rawHistoryId).toBe('h1')
    expect(h1?.connection.capabilities.canClose).toBe(false)

    const summary = computeConnectionsSummary(beforeRouteFilter, rows)
    expect(summary.visibleCount).toBe(4)
    expect(summary.activeCount).toBe(2)
    expect(summary.failedCount).toBe(1)
    expect(summary.routeSegments.find((s) => s.kind === 'proxy')?.count).toBe(2)
    expect(summary.routeSegments.find((s) => s.kind === 'direct')?.count).toBe(1)
    expect(summary.routeSegments.find((s) => s.kind === 'blocked')?.count).toBe(1)
  })

  test('supports active-only filter, failed filter, node filter, and pagination isolation', () => {
    const activeOnly = mergeUnifiedConnections({
      snapshot,
      historyItems,
      pageIndex: 0,
      statusFilter: 'active',
      routeFilter: 'all',
      appFilter: null,
      nodeFilter: null,
      searchQuery: '',
      sort: DEFAULT_CONNECTION_SORT,
      resolvePolicyLabel: resolveLabel,
    })
    expect(activeOnly.rows.map((r) => r.connection.id)).toEqual(['inst-1/a1', 'inst-1/a2'])

    const nodeFiltered = mergeUnifiedConnections({
      snapshot,
      historyItems,
      pageIndex: 0,
      statusFilter: 'all',
      routeFilter: 'all',
      appFilter: null,
      nodeFilter: 'AI Tokyo 01',
      searchQuery: '',
      sort: DEFAULT_CONNECTION_SORT,
      resolvePolicyLabel: resolveLabel,
    })
    expect(nodeFiltered.rows.map((r) => r.connection.id)).toEqual(['inst-1/c1'])

    // Page 2 strictly renders historical pagination without mixing in top-level live active connections
    const page2 = mergeUnifiedConnections({
      snapshot,
      historyItems,
      pageIndex: 1,
      statusFilter: 'all',
      routeFilter: 'all',
      appFilter: null,
      nodeFilter: null,
      searchQuery: '',
      sort: DEFAULT_CONNECTION_SORT,
      resolvePolicyLabel: resolveLabel,
    })
    expect(page2.rows.every((r) => r.source === 'history')).toBe(true)
  })

  test('cycles sort order cleanly and computes traffic bars, protocol badges, row status, and time format', () => {
    const s1 = nextConnectionSort(DEFAULT_CONNECTION_SORT, 'traffic')
    expect(s1).toEqual({ key: 'traffic', direction: 'desc' })
    const s2 = nextConnectionSort(s1, 'traffic')
    expect(s2).toEqual({ key: 'traffic', direction: 'asc' })
    const s3 = nextConnectionSort(s2, 'traffic')
    expect(s3).toEqual(DEFAULT_CONNECTION_SORT)

    const bigBar = computeTrafficBar(10_000_000, 90_000_000, 100_000_000)
    expect(bigBar.fillPct).toBe(100)
    expect(bigBar.uploadPct).toBeCloseTo(10, 1)
    expect(bigBar.downloadPct).toBeCloseTo(90, 1)

    const tinyBar = computeTrafficBar(64, 180, 100_000_000)
    expect(tinyBar.fillPct).toBeGreaterThanOrEqual(3)
    expect(tinyBar.fillPct).toBeLessThan(15)

    const proto = computeProtocolBadges(
      makeConn({ id: 'p', transport: 'UDP', protocol: 'quic', zeroRtt: true, connectionReused: true }),
    )
    expect(proto.chips).toEqual(['UDP', 'QUIC'])
    expect(proto.signals).toEqual(['0-RTT', 'Reused'])

    expect(computeRowStatus(makeConn({ id: 'x', status: 'active' }), 'live-active').tone).toBe('active')
    expect(computeRowStatus(makeConn({ id: 'x', status: 'active' }), 'history').label).toBe('Active Snapshot')
    expect(computeRowStatus(makeConn({ id: 'x', status: 'closed', error: 'timeout' }), 'live-closed').tone).toBe('failed')

    const now = new Date(2026, 11, 5, 14, 30, 0).getTime()
    const earlierToday = new Date(2026, 11, 5, 9, 5, 12).getTime()
    const yesterday = new Date(2026, 11, 4, 21, 8, 0).getTime()
    expect(formatConnectionTime(earlierToday, now)).toMatch(/09:05:12/)
    expect(formatConnectionTime(yesterday, now)).toBe('12-04 21:08')
  })
})
