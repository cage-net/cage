export type DnsQualityQuery = { hours?: number; resolverId?: string; revision?: string; network?: string; includeBuckets?: boolean }
export type DnsResolverBucketSummary = { time: number; succeeded: number; failed: number; timeouts: number; p50: number | null }
export type DnsResolverBuckets = { resolverId: string; name: string; protocol: string; points: DnsResolverBucketSummary[] }
export type DnsStats = {
  count: number; answers: number; nxDomain: number; noData: number; serverErrors: number; refused: number
  timeouts: number; transportErrors: number; invalidResponses: number; cancelled: number
  networkUnavailable: number; overloaded: number; latencyCount: number; latencyBins: number[]; fineLatencyBins?: number[]; maxMs: number
}
export type DnsKey = { identity: { resolverId: string; name: string; protocol: string; revision: string }; network: string | null; kind: string; source: string }
export type DnsSummary = { queries: DnsStats; attempts: DnsStats; memoryCache: number; restoredCache: number; upstreamQueries: number; local: number; admission: number }
export type DnsQualityRow = { key: DnsKey; stats: DnsStats; p50: number | null; p95: number | null }
export type DnsQualityPoint = { time: number; summary: DnsSummary; p50: number | null; p95: number | null }
export type DnsQualitySnapshot = {
  since: number; until: number; resolutionMs: number; availableSince: number | null; persistedAt: number | null
  mode: 'memory' | 'persistent'; storageError: string | null; dropped: number; interrupted: boolean; truncated: boolean
  summary: DnsSummary; rows: DnsQualityRow[]; history: DnsQualityPoint[]; resolverBuckets?: DnsResolverBuckets[]
  /** Hit counts per current routing rule in the window, in rule order; `fallback` counts queries matching no rule. */
  ruleHits?: DnsRuleHits
}
export type DnsRuleHits = { rules: number[]; fallback: number }
/** Negative responses count as valid results; cancellations, network unavailability, and local rate limiting are not attributed to the resolver. */
export function dnsFailureRate(stats: Pick<DnsStats, 'answers' | 'nxDomain' | 'noData' | 'serverErrors' | 'refused' | 'timeouts' | 'transportErrors' | 'invalidResponses'>): number | null {
  const failed = stats.serverErrors + stats.refused + stats.timeouts + stats.transportErrors + stats.invalidResponses
  const completed = stats.answers + stats.nxDomain + stats.noData + failed
  return completed ? failed / completed : null
}
export function dnsCacheRate(summary: Pick<DnsSummary, 'memoryCache' | 'restoredCache' | 'upstreamQueries'>): number | null {
  const hits = summary.memoryCache + summary.restoredCache
  return hits + summary.upstreamQueries ? hits / (hits + summary.upstreamQueries) : null
}
export function dnsTrendSegments(points: DnsQualityPoint[], resolution: number, value: (point: DnsQualityPoint) => number | null) {
  const segments: Array<Array<{ time: number; value: number }>> = []
  let previous: number | null = null
  for (const point of points) {
    const next = value(point)
    if (next === null) { previous = null; continue }
    if (previous === null || point.time - previous > resolution * 1.5) segments.push([])
    segments[segments.length - 1].push({ time: point.time, value: next })
    previous = point.time
  }
  return segments
}
