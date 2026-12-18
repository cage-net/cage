import { backend } from '../backend'
import type { BandwidthSnapshot } from '../bandwidth'
import type { DnsQualityPoint, DnsQualityQuery, DnsQualityRow, DnsQualitySnapshot, DnsStats, DnsSummary } from '../dns-quality'
import type { LinkCheckPath, LinkCheckRequest, LinkCheckSample, LinkCheckSettings, LinkCheckSnapshot } from '../link-check'
import type { Histogram, QualityIdentity, QualityPoint, QualityQuery, QualityRow, QualitySegment, QualitySnapshot, QualityStats } from '../quality'

// Use mock quality report data (proxy quality / DNS quality / link checks) in dev preview when the URL includes ?mock.
const mocked = import.meta.env.DEV && typeof window !== 'undefined' && new URLSearchParams(window.location.search).has('mock')

const MINUTE_MS = 60_000
const HOUR_MS = 3_600_000
const DAY_MS = 24 * HOUR_MS

const HISTOGRAM_BOUNDS = [
  1, 2, 3, 5, 8, 12, 18, 27, 40, 60, 90, 135, 200, 300, 450, 675, 1000, 1500,
  2250, 3375, 5000, 7500, 11250, 17000, 25000, 38000, 57000, 85000, 128000, 192000, 288000, Number.POSITIVE_INFINITY,
]

function makeHistogram(count: number, p50: number, p95: number): Histogram {
  const bins = new Array<number>(32).fill(0)
  if (count <= 0) return { bins, count: 0, sumMs: 0, maxMs: 0 }
  const findBin = (ms: number) => {
    const idx = HISTOGRAM_BOUNDS.findIndex((b) => ms <= b)
    return idx === -1 ? 31 : idx
  }
  const lowBin = findBin(p50 * 0.72)
  const midBin = findBin(p50)
  const highBin = findBin(p95)
  const tailBin = findBin(p95 * 1.15)
  const c1 = Math.floor(count * 0.35)
  const c2 = Math.floor(count * 0.45)
  const c3 = Math.floor(count * 0.16)
  const c4 = Math.max(0, count - c1 - c2 - c3)
  bins[lowBin] += c1
  bins[midBin] += c2
  bins[highBin] += c3
  bins[tailBin] += c4
  const maxMs = Math.round(p95 * 1.18)
  return { bins, count, sumMs: count * p50 * 1.08, maxMs }
}

type ProxySeed = {
  id: string
  name: string
  protocol: string
  transport: string
  removed?: boolean
  rttP50: number
  rttP95: number
  lossPct: number
  p50: number
  p95: number
  freshP50: number
  reusedP50: number | null
  firstDownP50: number
  firstDownP95: number
  connected: number
  failed: number
  timeouts: number
  transferErrors: number
  cancelled: number
  unknownClosed: number
  noDownstream: number
  uploadMB: number
  downloadMB: number
  peakDownMBs: number
  estUpMbps: number | null
  estDownMbps: number | null
  learning: boolean
  active: number
  connecting: number
  histScale: number
}

const proxySeeds: ProxySeed[] = [
  {
    id: 'mock-hk-01', name: 'Hong Kong 01', protocol: 'vless', transport: 'TCP',
    rttP50: 26, rttP95: 38, lossPct: 0.2,
    p50: 36, p95: 82, freshP50: 44, reusedP50: 18, firstDownP50: 72, firstDownP95: 148,
    connected: 682, failed: 2, timeouts: 1, transferErrors: 1, cancelled: 14, unknownClosed: 0, noDownstream: 2,
    uploadMB: 142, downloadMB: 2180, peakDownMBs: 18.4, estUpMbps: 120, estDownMbps: 480, learning: false, active: 6, connecting: 1, histScale: 28,
  },
  {
    id: 'mock-jp-01', name: 'Tokyo 01', protocol: 'trojan', transport: 'TCP',
    rttP50: 44, rttP95: 62, lossPct: 0.6,
    p50: 62, p95: 136, freshP50: 76, reusedP50: 30, firstDownP50: 108, firstDownP95: 220,
    connected: 412, failed: 3, timeouts: 2, transferErrors: 2, cancelled: 9, unknownClosed: 1, noDownstream: 1,
    uploadMB: 96, downloadMB: 1340, peakDownMBs: 12.1, estUpMbps: 85, estDownMbps: 310, learning: false, active: 4, connecting: 0, histScale: 22,
  },
  {
    id: 'mock-sg-02', name: 'Singapore 02', protocol: 'hysteria2', transport: 'UDP',
    rttP50: 68, rttP95: 118, lossPct: 2.4,
    p50: 94, p95: 215, freshP50: 106, reusedP50: 44, firstDownP50: 148, firstDownP95: 295,
    connected: 245, failed: 9, timeouts: 6, transferErrors: 6, cancelled: 7, unknownClosed: 2, noDownstream: 0,
    uploadMB: 64, downloadMB: 890, peakDownMBs: 24.6, estUpMbps: 150, estDownMbps: 520, learning: true, active: 3, connecting: 0, histScale: 18,
  },
  {
    id: 'mock-sg-02', name: 'Singapore 02', protocol: 'hysteria2', transport: 'TCP',
    rttP50: 64, rttP95: 98, lossPct: 1.1,
    p50: 81, p95: 174, freshP50: 92, reusedP50: 36, firstDownP50: 124, firstDownP95: 246,
    connected: 168, failed: 2, timeouts: 1, transferErrors: 1, cancelled: 4, unknownClosed: 0, noDownstream: 0,
    uploadMB: 38, downloadMB: 520, peakDownMBs: 15.2, estUpMbps: 150, estDownMbps: 520, learning: true, active: 2, connecting: 0, histScale: 16,
  },
  {
    id: 'mock-us-01', name: 'Los Angeles 01', protocol: 'shadowsocks', transport: 'TCP',
    rttP50: 148, rttP95: 295, lossPct: 6.8,
    p50: 186, p95: 540, freshP50: 214, reusedP50: 98, firstDownP50: 290, firstDownP95: 680,
    connected: 88, failed: 17, timeouts: 12, transferErrors: 8, cancelled: 5, unknownClosed: 3, noDownstream: 4,
    uploadMB: 28, downloadMB: 215, peakDownMBs: 4.2, estUpMbps: 42, estDownMbps: 115, learning: true, active: 1, connecting: 0, histScale: 15,
  },
  {
    id: 'mock-tw-01', name: 'Taiwan 01', protocol: 'vless', transport: 'TCP',
    rttP50: 52, rttP95: 88, lossPct: 3.1,
    p50: 144, p95: 288, freshP50: 160, reusedP50: null, firstDownP50: 218, firstDownP95: 405,
    connected: 15, failed: 1, timeouts: 1, transferErrors: 0, cancelled: 2, unknownClosed: 0, noDownstream: 0,
    uploadMB: 6, downloadMB: 48, peakDownMBs: 3.8, estUpMbps: null, estDownMbps: null, learning: true, active: 0, connecting: 0, histScale: 10,
  },
  {
    id: 'mock-removed-01', name: 'Taipei Legacy', protocol: 'vmess', transport: 'TCP', removed: true,
    rttP50: 48, rttP95: 94, lossPct: 4.5,
    p50: 78, p95: 192, freshP50: 91, reusedP50: 40, firstDownP50: 132, firstDownP95: 258,
    connected: 52, failed: 6, timeouts: 4, transferErrors: 2, cancelled: 3, unknownClosed: 1, noDownstream: 0,
    uploadMB: 11, downloadMB: 140, peakDownMBs: 5.4, estUpMbps: null, estDownMbps: null, learning: false, active: 0, connecting: 0, histScale: 40,
  },
]

function buildStats(seed: ProxySeed, scale: number, p50 = seed.p50, p95 = seed.p95, gaps = 0): QualityStats {
  const connected = Math.max(0, Math.round(seed.connected * scale))
  const connectFailed = Math.max(0, Math.round(seed.failed * scale))
  const connectTimeouts = Math.min(connectFailed, Math.round(seed.timeouts * scale))
  const cancelled = Math.round(seed.cancelled * scale)
  const txPackets = Math.max(0, Math.round(connected * 65))
  const txRetransmits = Math.round(txPackets * (seed.lossPct / 100))
  return {
    attempts: connected + connectFailed + cancelled,
    connected,
    connectFailed,
    connectTimeouts,
    cancelledConnect: Math.floor(cancelled / 3),
    normalClosed: Math.max(0, connected - Math.round(seed.transferErrors * scale)),
    transferErrors: Math.round(seed.transferErrors * scale),
    cancelled,
    unknownClosed: Math.round(seed.unknownClosed * scale),
    noDownstream: Math.round(seed.noDownstream * scale),
    uploadBytes: Math.round(seed.uploadMB * 1024 * 1024 * scale),
    downloadBytes: Math.round(seed.downloadMB * 1024 * 1024 * scale),
    peakUpload: Math.round(seed.peakDownMBs * 0.25 * 1024 * 1024),
    peakDownload: Math.round(seed.peakDownMBs * 1.15 * 1024 * 1024),
    peakUpload10s: Math.round(seed.peakDownMBs * 0.2 * 1024 * 1024),
    peakDownload10s: Math.round(seed.peakDownMBs * 1024 * 1024),
    peakActive: Math.max(1, seed.active + 2),
    observedMs: HOUR_MS,
    gaps,
    connect: makeHistogram(connected, p50, p95),
    freshConnect: makeHistogram(Math.round(connected * 0.65), seed.freshP50, seed.freshP50 * 1.9),
    reusedConnect: makeHistogram(seed.reusedP50 ? Math.round(connected * 0.35) : 0, seed.reusedP50 ?? 0, (seed.reusedP50 ?? 0) * 1.8),
    firstDownstream: makeHistogram(connected, seed.firstDownP50, seed.firstDownP95),
    nodeRttHist: makeHistogram(connected, seed.rttP50, seed.rttP95),
    txPackets,
    txRetransmits,
    stages: {},
  }
}

function makeIdentity(seed: ProxySeed, revision = 'rev-2', coreVersion = '0.3.0'): QualityIdentity {
  return { id: seed.id, revision, name: seed.name, protocol: seed.protocol, coreVersion }
}

function periodParams(hours: number) {
  const h = Math.max(1, hours || 24)
  if (h <= 6) return { resolutionMs: MINUTE_MS, steps: 24, scale: h / 24 }
  if (h <= 90 * 24) return { resolutionMs: HOUR_MS, steps: Math.min(48, Math.max(24, h)), scale: h / 24 }
  return { resolutionMs: DAY_MS, steps: 30, scale: h / 24 }
}

export async function mockQuality(query: QualityQuery): Promise<QualitySnapshot> {
  const now = Date.now()
  const { resolutionMs, steps, scale } = periodParams(query.hours)
  const until = Math.floor(now / resolutionMs) * resolutionMs + resolutionMs
  const since = until - steps * resolutionMs

  const matched = proxySeeds.filter(
    (seed) =>
      (!query.proxyId || seed.id === query.proxyId) &&
      (!query.transport || seed.transport === query.transport),
  )

  const current: QualityIdentity[] = []
  const seenCurrent = new Set<string>()
  for (const seed of proxySeeds) {
    if (!seed.removed && !seenCurrent.has(seed.id)) {
      seenCurrent.add(seed.id)
      current.push(makeIdentity(seed))
    }
  }

  const rows: QualityRow[] = matched.map((seed) => {
    const stats = buildStats(seed, scale)
    return {
      key: { identity: makeIdentity(seed), transport: seed.transport },
      stats,
      connectP50: seed.p50,
      connectP95: seed.p95,
      freshConnectP50: seed.freshP50,
      reusedConnectP50: seed.reusedP50,
      firstDownstreamP50: seed.firstDownP50,
      firstDownstreamP95: seed.firstDownP95,
      nodeRttP50: seed.rttP50,
      nodeRttP95: seed.rttP95,
    }
  })

  const totals: QualityRow[] = matched.map((seed) => {
    const stats = buildStats(seed, seed.histScale)
    return {
      key: { identity: makeIdentity(seed), transport: seed.transport },
      stats,
      connectP50: seed.p50,
      connectP95: seed.p95,
      freshConnectP50: seed.freshP50,
      reusedConnectP50: seed.reusedP50,
      firstDownstreamP50: seed.firstDownP50,
      firstDownstreamP95: seed.firstDownP95,
      nodeRttP50: seed.rttP50,
      nodeRttP95: seed.rttP95,
    }
  })

  const history: QualityPoint[] = []
  const gapStart = Math.floor(steps * 0.28)
  const gapEnd = gapStart + 1
  for (let i = 0; i < steps; i++) {
    const time = since + i * resolutionMs
    const isGap = i >= gapStart && i <= gapEnd
    const wave = 1 + Math.sin(i * 0.65) * 0.14 + ((i * 7) % 5 - 2) * 0.03
    const failWave = 1 + Math.cos(i * 0.55) * 0.35
    let connected = 0
    let connectFailed = 0
    let p50Num = 0
    let p95Num = 0
    let rttP50Num = 0
    let rttP95Num = 0
    let txPackets = 0
    let txRetransmits = 0
    for (const seed of matched) {
      if (seed.removed && i > Math.floor(steps * 0.45)) continue
      const c = Math.max(1, Math.round((seed.connected * scale) / steps))
      const f = Math.round(((seed.failed * scale) / steps) * failWave)
      const pkt = c * 65
      const lost = Math.round(pkt * (seed.lossPct / 100) * failWave)
      connected += c
      connectFailed += f
      p50Num += seed.p50 * wave * c
      p95Num += seed.p95 * wave * c
      rttP50Num += seed.rttP50 * wave * c
      rttP95Num += seed.rttP95 * wave * c
      txPackets += pkt
      txRetransmits += lost
    }
    if (connected === 0 && connectFailed === 0) continue
    const p50 = connected > 0 ? Math.round(p50Num / connected) : null
    const p95 = connected > 0 ? Math.round(p95Num / connected) : null
    const nodeRttP50 = connected > 0 ? Math.round(rttP50Num / connected) : null
    const nodeRttP95 = connected > 0 ? Math.round(rttP95Num / connected) : null
    const stats = buildStats(matched[0] ?? proxySeeds[0], 0, p50 ?? 0, p95 ?? 0, isGap ? 1 : 0)
    stats.connected = connected
    stats.connectFailed = connectFailed
    stats.attempts = connected + connectFailed
    stats.txPackets = txPackets
    stats.txRetransmits = txRetransmits
    history.push({ time, stats, connectP50: p50, connectP95: p95, nodeRttP50, nodeRttP95 })
  }

  const segments: QualitySegment[] =
    query.proxyId && matched.length > 0 && !matched[0].removed
      ? (() => {
          const seed = matched[0]
          const split = since + Math.floor(steps * 0.6) * resolutionMs
          return [
            {
              since,
              until: split,
              revision: 'rev-1',
              coreVersion: '0.2.9',
              stats: buildStats(seed, scale * 0.6, seed.p50 + 6, seed.p95 + 14),
              connectP50: seed.p50 + 6,
              connectP95: seed.p95 + 14,
              nodeRttP50: seed.rttP50 + 4,
              nodeRttP95: seed.rttP95 + 10,
            },
            {
              since: split,
              until,
              revision: 'rev-2',
              coreVersion: '0.3.0',
              stats: buildStats(seed, scale * 0.4, seed.p50, seed.p95),
              connectP50: seed.p50,
              connectP95: seed.p95,
              nodeRttP50: seed.rttP50,
              nodeRttP95: seed.rttP95,
            },
          ]
        })()
      : []

  const failures = matched.flatMap((seed) => {
    const count = Math.min(6, Math.max(0, Math.round(seed.failed)))
    return Array.from({ length: count }, (_, idx) => ({
      time: now - (idx * 23 + 7) * MINUTE_MS,
      proxyId: seed.id,
      revision: 'rev-2',
      transport: seed.transport,
      connectionId: 1000 + idx,
      phase: idx % 3 === 2 ? 'transfer' : 'connect',
      category: idx % 2 === 0 ? 'timeout' : 'error',
    }))
  })

  const bandwidth: BandwidthSnapshot[] = []
  const seenBw = new Set<string>()
  for (const seed of proxySeeds) {
    if (seed.removed || seenBw.has(seed.id)) continue
    seenBw.add(seed.id)
    bandwidth.push({
      identity: makeIdentity(seed),
      upload: seed.estUpMbps
        ? { bytesPerSecond: (seed.estUpMbps * 1e6) / 8, observedAt: now - 45_000, samples: seed.learning ? 4 : 28, source: 'passive', confident: !seed.learning }
        : null,
      download: seed.estDownMbps
        ? { bytesPerSecond: (seed.estDownMbps * 1e6) / 8, observedAt: now - 30_000, samples: seed.learning ? 5 : 34, source: 'passive', confident: !seed.learning }
        : null,
      uploadSpeed: seed.active * 120_000,
      downloadSpeed: seed.active * 860_000,
      active: seed.active,
      connecting: seed.connecting,
      pending: 0,
    })
  }

  const live = matched.map((seed) => ({
    key: { identity: makeIdentity(seed), transport: seed.transport },
    active: seed.active,
    connecting: seed.connecting,
  }))

  return {
    bandwidth,
    live,
    current,
    since,
    until,
    resolutionMs,
    persistedAt: now - 15_000,
    mode: 'persistent',
    storageError: null,
    dropped: 0,
    interrupted: false,
    availableSince: since,
    truncated: false,
    rows,
    totals,
    history,
    segments,
    failures,
  }
}

type DnsSeed = {
  resolverId: string
  name: string
  protocol: string
  revision: string
  network: string
  attempts: number
  p50: number
  p95: number
  timeouts: number
  transportErrors: number
  nxDomain: number
  noData: number
  cancelled: number
  networkUnavailable: number
  serverErrors: number
}

const dnsSeeds: DnsSeed[] = [
  { resolverId: 'cf-doh', name: 'Cloudflare DoH', protocol: 'doh', revision: 'a18c4f02e9', network: '5e2b91a0f3', attempts: 3420, p50: 24, p95: 58, timeouts: 5, transportErrors: 2, nxDomain: 118, noData: 42, cancelled: 12, networkUnavailable: 3, serverErrors: 1 },
  { resolverId: 'ali-dot', name: 'AliDNS DoT', protocol: 'dot', revision: 'a18c4f02e9', network: '5e2b91a0f3', attempts: 1770, p50: 19, p95: 44, timeouts: 1, transportErrors: 1, nxDomain: 64, noData: 19, cancelled: 4, networkUnavailable: 1, serverErrors: 0 },
  { resolverId: 'google-doq', name: 'Google DoQ', protocol: 'doq', revision: 'a18c4f02e9', network: '5e2b91a0f3', attempts: 486, p50: 41, p95: 118, timeouts: 10, transportErrors: 4, nxDomain: 21, noData: 9, cancelled: 6, networkUnavailable: 2, serverErrors: 2 },
]

function makeDnsStats(seed: DnsSeed, scale: number): DnsStats {
  const count = Math.max(1, Math.round(seed.attempts * scale))
  const timeouts = Math.round(seed.timeouts * scale)
  const transportErrors = Math.round(seed.transportErrors * scale)
  const serverErrors = Math.round(seed.serverErrors * scale)
  const nxDomain = Math.round(seed.nxDomain * scale)
  const noData = Math.round(seed.noData * scale)
  const cancelled = Math.round(seed.cancelled * scale)
  const networkUnavailable = Math.round(seed.networkUnavailable * scale)
  const failed = timeouts + transportErrors + serverErrors
  const answers = Math.max(0, count - failed - nxDomain - noData - cancelled - networkUnavailable)
  return {
    count,
    answers,
    nxDomain,
    noData,
    serverErrors,
    refused: 0,
    timeouts,
    transportErrors,
    invalidResponses: 0,
    cancelled,
    networkUnavailable,
    overloaded: 0,
    latencyCount: Math.max(0, count - cancelled - networkUnavailable),
    latencyBins: [],
    maxMs: seed.p95 * 1.4,
  }
}

export async function mockDnsQuality(query: DnsQualityQuery): Promise<DnsQualitySnapshot> {
  const now = Date.now()
  const { resolutionMs, steps, scale } = periodParams(query.hours ?? 24)
  const until = Math.floor(now / resolutionMs) * resolutionMs + resolutionMs
  const since = until - steps * resolutionMs

  const matched = dnsSeeds.filter(
    (seed) => !query.resolverId || seed.resolverId === query.resolverId,
  )

  const rows: DnsQualityRow[] = matched.map((seed) => ({
    key: {
      identity: { resolverId: seed.resolverId, name: seed.name, protocol: seed.protocol, revision: seed.revision },
      network: seed.network,
      kind: 'attempt',
      source: 'upstream',
    },
    stats: makeDnsStats(seed, scale),
    p50: seed.p50,
    p95: seed.p95,
  }))

  const sumAttemptStats = (items: DnsStats[]): DnsStats =>
    items.reduce<DnsStats>(
      (acc, item) => ({
        count: acc.count + item.count,
        answers: acc.answers + item.answers,
        nxDomain: acc.nxDomain + item.nxDomain,
        noData: acc.noData + item.noData,
        serverErrors: acc.serverErrors + item.serverErrors,
        refused: acc.refused + item.refused,
        timeouts: acc.timeouts + item.timeouts,
        transportErrors: acc.transportErrors + item.transportErrors,
        invalidResponses: acc.invalidResponses + item.invalidResponses,
        cancelled: acc.cancelled + item.cancelled,
        networkUnavailable: acc.networkUnavailable + item.networkUnavailable,
        overloaded: acc.overloaded + item.overloaded,
        latencyCount: acc.latencyCount + item.latencyCount,
        latencyBins: [],
        maxMs: Math.max(acc.maxMs, item.maxMs),
      }),
      {
        count: 0, answers: 0, nxDomain: 0, noData: 0, serverErrors: 0, refused: 0,
        timeouts: 0, transportErrors: 0, invalidResponses: 0, cancelled: 0,
        networkUnavailable: 0, overloaded: 0, latencyCount: 0, latencyBins: [], maxMs: 0,
      },
    )

  const attempts = sumAttemptStats(rows.map((r) => r.stats))
  const memoryCache = Math.round(8420 * scale)
  const restoredCache = Math.round(312 * scale)
  const local = Math.round(640 * scale)
  const upstreamQueries = Math.round(5190 * scale)
  const queries: DnsStats = { ...attempts, count: memoryCache + restoredCache + local + upstreamQueries }
  const summary: DnsSummary = { queries, attempts, memoryCache, restoredCache, upstreamQueries, local, admission: 0 }

  const history: DnsQualityPoint[] = []
  const gapStart = Math.floor(steps * 0.28)
  for (let i = 0; i < steps; i++) {
    if (i === gapStart || i === gapStart + 1) continue
    const time = since + i * resolutionMs
    const wave = 1 + Math.sin(i * 0.6) * 0.16
    const pointStats = sumAttemptStats(matched.map((s) => makeDnsStats(s, scale / steps)))
    const weight = matched.reduce((acc, s) => acc + s.attempts, 0)
    const p50 = weight ? Math.round((matched.reduce((acc, s) => acc + s.p50 * s.attempts, 0) / weight) * wave) : null
    const p95 = weight ? Math.round((matched.reduce((acc, s) => acc + s.p95 * s.attempts, 0) / weight) * wave) : null
    history.push({
      time,
      summary: { ...summary, attempts: pointStats },
      p50,
      p95,
    })
  }

  return {
    since,
    until,
    resolutionMs,
    availableSince: since,
    persistedAt: now - 15_000,
    mode: 'persistent',
    storageError: null,
    dropped: 0,
    interrupted: false,
    truncated: false,
    summary,
    rows,
    history,
  }
}

let mockLinkSettings: LinkCheckSettings = {
  enabled: true,
  intervalSeconds: 300,
  url: 'https://cp.cloudflare.com/generate_204',
  expectedStatus: 204,
  paths: ['direct', 'mock-hk-01', 'mock-jp-01', 'mock-us-01'],
}

const linkSeedDefs = [
  { id: 'direct', name: 'Direct', baseMs: 48, state: 'available', failEvery: 0 },
  { id: 'mock-hk-01', name: 'Hong Kong 01', baseMs: 76, state: 'available', failEvery: 17 },
  { id: 'mock-jp-01', name: 'Tokyo 01', baseMs: 114, state: 'available', failEvery: 13 },
  { id: 'mock-us-01', name: 'Los Angeles 01', baseMs: 268, state: 'unavailable', failEvery: 4 },
]

function buildLinkHistory(baseMs: number, failEvery: number, state: string, since: number, until: number, intervalSeconds: number): LinkCheckSample[] {
  const stepMs = intervalSeconds * 1000
  const count = Math.min(48, Math.max(12, Math.floor((until - since) / stepMs)))
  const start = until - count * stepMs
  const samples: LinkCheckSample[] = []
  let consecutiveFailures = 0
  for (let i = 0; i < count; i++) {
    if (i === 10 || i === 11) continue
    const time = start + i * stepMs
    const failed =
      (state === 'unavailable' && i >= count - 3) ||
      (failEvery > 0 && i > 2 && i % failEvery === 0)
    if (failed) {
      consecutiveFailures++
      samples.push({
        time,
        latencyMs: null,
        error: 'Connection timed out',
        event: consecutiveFailures === 3 ? 'unavailable' : null,
        failures: consecutiveFailures,
        successes: 0,
        unhealthy: consecutiveFailures >= 3,
        networkUnavailable: false,
      })
    } else {
      const recovered = consecutiveFailures >= 3
      consecutiveFailures = 0
      samples.push({
        time,
        latencyMs: Math.round(baseMs + Math.sin(i * 0.7) * 9 + ((i * 5) % 7)),
        error: null,
        event: recovered ? 'recovered' : null,
        failures: 0,
        successes: 1,
        unhealthy: false,
        networkUnavailable: false,
      })
    }
  }
  return samples
}

export async function mockLinkCheck(request: LinkCheckRequest): Promise<LinkCheckSnapshot> {
  if (request.operation === 'configure') {
    mockLinkSettings = { ...request.settings }
  }
  const now = Date.now()
  const hours = request.operation === 'read' ? (request.hours ?? 24) : 24
  const since = now - hours * HOUR_MS
  const selectedId = request.operation === 'read' ? (request.pathId ?? 'direct') : 'direct'

  const historyByPath = new Map<string, LinkCheckSample[]>()
  const paths: LinkCheckPath[] = linkSeedDefs.map((def) => {
    const samples = buildLinkHistory(def.baseMs, def.failEvery, def.state, since, now, mockLinkSettings.intervalSeconds)
    historyByPath.set(def.id, samples)
    const latest = samples.at(-1) ?? null
    const succeeded = samples.filter((s) => s.latencyMs !== null).length
    return {
      id: def.id,
      name: def.name,
      revision: 'rev-2',
      coreVersion: '0.3.0',
      selected: mockLinkSettings.paths.includes(def.id),
      state: def.state,
      latest,
      count: samples.length,
      succeeded,
      recent: samples.slice(-24),
    }
  })

  return {
    settings: mockLinkSettings,
    running: false,
    paused: false,
    storageError: null,
    paths,
    history: historyByPath.get(selectedId) ?? [],
    truncated: false,
    since,
    until: now,
  }
}

export const qualityMocked = mocked
export const qualityCall = mocked ? mockQuality : backend?.quality
export const dnsQualityCall = mocked ? mockDnsQuality : backend?.dnsQuality
export const linkCheckCall = mocked ? mockLinkCheck : backend?.linkCheck
