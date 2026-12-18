export type QualityQuery = { hours: number; proxyId?: string; transport?: string; includeBuckets?: boolean }
export type QualityBucketSummary = {
  time: number
  connected: number
  connectFailed: number
  connectTimeouts: number
  transferErrors: number
  connectP50: number | null
  nodeRttMeanMs?: number | null
  gaps: number
}
export type ProxyQualityBuckets = { proxyId: string; points: QualityBucketSummary[] }
export type QualityIdentity = { id: string; revision: string; name: string; protocol: string; coreVersion: string }
export type Histogram = { count: number; bins: number[]; sumMs: number; maxMs: number }
export type QualityStats = {
  attempts: number; connected: number; connectFailed: number; connectTimeouts: number; cancelledConnect: number
  remoteConnectFailed?: number
  normalClosed: number; transferErrors: number; cancelled: number; unknownClosed: number; noDownstream: number
  uploadBytes: number; downloadBytes: number; peakUpload: number; peakDownload: number
  peakUpload10s: number; peakDownload10s: number; peakActive: number; observedMs: number; gaps: number
  connect: Histogram; freshConnect: Histogram; reusedConnect: Histogram; firstDownstream: Histogram
  nodeRttHist?: Histogram
  txPackets?: number
  txRetransmits?: number
  stages: Record<string, Histogram>
}
export type QualityRow = {
  key: { identity: QualityIdentity; transport: string }; stats: QualityStats
  connectP50: number | null; connectP95: number | null; freshConnectP50: number | null; reusedConnectP50: number | null
  firstDownstreamP50: number | null; firstDownstreamP95: number | null
  nodeRttP50?: number | null; nodeRttP95?: number | null
}
export type QualityPoint = {
  time: number; stats: QualityStats
  connectP50: number | null; connectP95: number | null
  nodeRttP50?: number | null; nodeRttP95?: number | null
}
export type QualitySegment = {
  since: number; until: number; revision: string; coreVersion: string; stats: QualityStats
  connectP50: number | null; connectP95: number | null
  nodeRttP50?: number | null; nodeRttP95?: number | null
}
export type QualitySnapshot = {
  bandwidth?: import('./bandwidth').BandwidthSnapshot[]
  live: Array<{ key: QualityRow['key']; active: number; connecting: number }>
  current: QualityIdentity[]; since: number; until: number; resolutionMs: number; persistedAt: number | null
  mode: 'memory' | 'persistent'; storageError: string | null; dropped: number
  interrupted: boolean; availableSince: number; truncated: boolean
  rows: QualityRow[]; totals: QualityRow[]; history: QualityPoint[]; segments: QualitySegment[]
  proxyBuckets?: ProxyQualityBuckets[]
  failures: Array<{ time: number; proxyId: string; revision: string; transport: string; connectionId: number; phase: string; category: string }>
}

/** Histogram upper bounds (in ms), aligned with crates/observation/src/quality.rs. */
const HISTOGRAM_BOUNDS = [
  1, 2, 3, 5, 8, 12, 18, 27, 40, 60, 90, 135, 200, 300, 450, 675, 1000, 1500,
  2250, 3375, 5000, 7500, 11250, 17000, 25000, 38000, 57000, 85000, 128000, 192000, 288000, Number.POSITIVE_INFINITY,
] as const

/** Merges multiple histograms and computes an approximate percentile, consistent with backend Histogram::percentile. */
export function histogramPercentile(histograms: readonly (Histogram | undefined)[], fraction: number): number | null {
  let total = 0
  let maxMs = 0
  const bins = new Array<number>(HISTOGRAM_BOUNDS.length).fill(0)
  for (const histogram of histograms) {
    if (!histogram || histogram.count <= 0) continue
    total += histogram.count
    if (histogram.maxMs > maxMs) maxMs = histogram.maxMs
    const limit = Math.min(bins.length, histogram.bins.length)
    for (let index = 0; index < limit; index++) {
      bins[index] += histogram.bins[index]
    }
  }
  if (total === 0) return null
  const rank = Math.max(1, Math.ceil(total * fraction))
  let seen = 0
  for (let index = 0; index < bins.length; index++) {
    seen += bins[index]
    if (seen >= rank) {
      return Math.min(HISTOGRAM_BOUNDS[index], maxMs)
    }
  }
  return null
}

/** Cancelled and unfinished connections are excluded from connect failure rate; returns null when no outcomes are decided. */
export function connectFailureRate(stats: Pick<QualityStats, 'connected' | 'connectFailed'>): number | null {
  const completed = stats.connected + stats.connectFailed
  return completed ? stats.connectFailed / completed : null
}

/** Upstream retransmission / packet loss rate; returns null when no transmit packet samples exist. */
export function packetLossRate(stats: Pick<QualityStats, 'txPackets' | 'txRetransmits'>): number | null {
  const sent = stats.txPackets ?? 0
  if (sent <= 0) return null
  return Math.min(1, (stats.txRetransmits ?? 0) / sent)
}

/** Mid-stream transfer error rate for established connections (drop rate); returns null when none are established. */
export function transferErrorRate(stats: Pick<QualityStats, 'connected' | 'transferErrors'>): number | null {
  return stats.connected > 0 ? Math.min(1, stats.transferErrors / stats.connected) : null
}

/** Estimated node latency jitter (P95 - P50). */
export function rttJitter(p50: number | null | undefined, p95: number | null | undefined): number | null {
  if (p50 == null || p95 == null) return null
  return Math.max(0, p95 - p50)
}

export type QualityHealth = 'good' | 'warn' | 'bad'

/** Health tier classification used to filter degraded or slow nodes. */
export function qualityRowHealth(row: Pick<QualityRow, 'connectP50' | 'nodeRttP50' | 'stats'>): QualityHealth {
  const failureRate = connectFailureRate(row.stats)
  const lossRate = packetLossRate(row.stats)
  const disconnectRate = transferErrorRate(row.stats)
  const latency = row.nodeRttP50 ?? row.connectP50
  if (
    (failureRate !== null && failureRate >= 0.1) ||
    (lossRate !== null && lossRate >= 0.05) ||
    (disconnectRate !== null && disconnectRate >= 0.05) ||
    (latency !== null && latency >= 180)
  ) {
    return 'bad'
  }
  if (
    (failureRate !== null && failureRate >= 0.02) ||
    (lossRate !== null && lossRate >= 0.015) ||
    (disconnectRate !== null && disconnectRate >= 0.015) ||
    (latency !== null && latency >= 90)
  ) {
    return 'warn'
  }
  return 'good'
}

export type QualityAggregate = {
  connectP50: number | null
  connectP95: number | null
  nodeRttP50: number | null
  nodeRttP95: number | null
  connected: number
  connectFailed: number
  remoteConnectFailed: number
  connectTimeouts: number
  transferErrors: number
  txPackets: number
  txRetransmits: number
  uploadBytes: number
  downloadBytes: number
  peakDownload10s: number
  peakRow: QualityRow | null
  samples: number
  connectSamples: number
}

/** Aggregates multiple proxy quality rows for the top summary bar. */
export function summarizeQualityRows(rows: readonly QualityRow[]): QualityAggregate {
  let connected = 0
  let connectFailed = 0
  let remoteConnectFailed = 0
  let connectTimeouts = 0
  let transferErrors = 0
  let txPackets = 0
  let txRetransmits = 0
  let uploadBytes = 0
  let downloadBytes = 0
  let peakDownload10s = 0
  let peakRow: QualityRow | null = null
  let connectSamples = 0
  const connects: Histogram[] = []
  const nodeRtts: (Histogram | undefined)[] = []

  for (const row of rows) {
    const { stats } = row
    connected += stats.connected
    connectFailed += stats.connectFailed
    remoteConnectFailed += stats.remoteConnectFailed ?? 0
    connectTimeouts += stats.connectTimeouts
    transferErrors += stats.transferErrors
    txPackets += stats.txPackets ?? 0
    txRetransmits += stats.txRetransmits ?? 0
    uploadBytes += stats.uploadBytes
    downloadBytes += stats.downloadBytes
    connectSamples += stats.connect.count
    connects.push(stats.connect)
    nodeRtts.push(stats.nodeRttHist)
    if (stats.peakDownload10s > peakDownload10s) {
      peakDownload10s = stats.peakDownload10s
      peakRow = row
    }
  }

  return {
    connectP50: histogramPercentile(connects, 0.5),
    connectP95: histogramPercentile(connects, 0.95),
    nodeRttP50: histogramPercentile(nodeRtts, 0.5),
    nodeRttP95: histogramPercentile(nodeRtts, 0.95),
    connected,
    connectFailed,
    remoteConnectFailed,
    connectTimeouts,
    transferErrors,
    txPackets,
    txRetransmits,
    uploadBytes,
    downloadBytes,
    peakDownload10s,
    peakRow,
    samples: connected + connectFailed,
    connectSamples,
  }
}

/** Observation gaps are not zero-filled; disconnected intervals are rendered as separate segments. */
export function trendSegments(points: QualityPoint[], resolution: number, value: (point: QualityPoint) => number | null) {
  const segments: Array<Array<{ time: number; value: number }>> = []
  let previous: number | null = null
  for (const point of points) {
    const next = value(point)
    if (next === null || point.stats.gaps > 0) { previous = null; continue }
    if (previous === null || point.time - previous > resolution * 1.5) segments.push([])
    segments[segments.length - 1].push({ time: point.time, value: next })
    previous = point.time
  }
  return segments
}

export function qualityRowId(row: QualityRow) {
  return JSON.stringify([row.key.identity.id, row.key.transport])
}

/** Timestamps of config revisions and core version updates between adjacent segments. */
export function qualityChanges(segments: QualitySegment[]) {
  return segments.slice(1).map((segment, index) => ({
    time: segment.since,
    config: segment.revision !== segments[index].revision,
    program: segment.coreVersion !== segments[index].coreVersion,
  }))
}

/** Strips build metadata to display only the release version number. */
export const releaseVersion = (version: string) => version.split('+')[0]
