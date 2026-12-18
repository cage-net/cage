import type { Connection, ProxyNode } from '@/types'
import { connectionRouteKind } from './connection-route'
import { formatMs } from './format'
import { activeLocale, i18n } from './i18n'
import type { LinkCheckPath, LinkCheckSample, LinkCheckSnapshot } from './link-check'
import {
  buildLinkPathStatusBars,
  buildProxyStatusBars,
  STATUS_SLOT_COUNT,
  type ProxyStatusBarsModel,
} from './proxy-status-bars'
import type { ProxyQualityBuckets, QualitySnapshot } from './quality'

const HOUR_MS = 3_600_000
const RECENT_QUALITY_WINDOW_MS = 3 * HOUR_MS
const SLOW_LATENCY_MS = 1000

export type NodeHealthStatus = 'healthy' | 'degraded' | 'down'
export type NodeHealthSource = 'linkCheck' | 'quality' | 'connections' | 'none'

export interface NodeHealth {
  /** Node display name */
  name: string
  /** Lowercase lookup key */
  key: string
  /** Country code (for rendering the flag) */
  country?: string
  /** Overall health status */
  status: NodeHealthStatus
  /** Primary signal source */
  source: NodeHealthSource
  /** Short status label, e.g. "Unavailable", "Check failed", "High latency" */
  label: string
  /** Detailed attribution summary */
  reason: string
  /** Latest sample or connection timestamp (ms) */
  updatedAt?: number
  /** Total matching connections in the current list */
  affectedConnections: number
  /** Failed matching connections in the current list */
  failedConnections: number
  /** 24-slot heartbeat status bar matching the Proxies page */
  bars: ProxyStatusBarsModel
}

function isLinkSampleFailed(sample: LinkCheckSample): boolean {
  return !sample.networkUnavailable && (sample.latencyMs == null || Boolean(sample.error))
}

const LEGACY_CONNECT_FAILED = '\u8fde\u63a5\u5931\u8d25'

function emptyBars(name: string): ProxyStatusBarsModel {
  return {
    source: 'none',
    slots: Array.from({ length: STATUS_SLOT_COUNT }, () => ({
      state: 'empty' as const,
      tooltip: i18n.t('connections:nodeHealth.noLinkCheckRecords'),
    })),
    summary: i18n.t('connections:nodeHealth.noLinkCheckSummary', { name }),
  }
}

function matchLinkPath(
  name: string,
  proxy: ProxyNode | undefined,
  linkCheck?: LinkCheckSnapshot | null,
): LinkCheckPath | undefined {
  if (!linkCheck) return undefined
  const candidates = linkCheck.paths.filter((path) => path.id !== 'direct')
  if (proxy?.id) {
    const byId = candidates.find((path) => path.id === proxy.id)
    if (byId) return byId
  }
  const lower = name.toLowerCase()
  return candidates.find((path) => path.name.toLowerCase() === lower)
}

function matchQualityBuckets(
  name: string,
  proxy: ProxyNode | undefined,
  quality?: QualitySnapshot | null,
): ProxyQualityBuckets | undefined {
  const buckets = quality?.proxyBuckets
  if (!buckets?.length) return undefined
  if (proxy?.id) {
    const byId = buckets.find((item) => item.proxyId === proxy.id)
    if (byId) return byId
  }
  const lower = name.toLowerCase()
  const identity = quality?.current.find((item) => item.name.toLowerCase() === lower)
  return identity ? buckets.find((item) => item.proxyId === identity.id) : undefined
}

function buildNodeBars(
  name: string,
  proxy: ProxyNode | undefined,
  linkPath: LinkCheckPath | undefined,
  linkCheck?: LinkCheckSnapshot | null,
  quality?: QualitySnapshot | null,
): ProxyStatusBarsModel {
  if (proxy) {
    return buildProxyStatusBars(proxy, linkCheck, quality)
  }
  if (linkPath) {
    return buildLinkPathStatusBars(linkPath)
  }
  return emptyBars(name)
}

/**
 * Computes health status for all known proxy nodes (active link checks > recent 3h connection quality > live connection failures).
 * Returns a map keyed by lowercase node name so the connection viewer, detail drawer, and sidebar share the same verdict.
 */
export function computeNodeHealthMap({
  proxies,
  linkCheck,
  quality,
  connections = [],
}: {
  proxies: ProxyNode[]
  linkCheck?: LinkCheckSnapshot | null
  quality?: QualitySnapshot | null
  connections?: Connection[]
}): Map<string, NodeHealth> {
  const proxyByKey = new Map<string, ProxyNode>()
  const displayNameByKey = new Map<string, string>()

  for (const proxy of proxies) {
    const key = proxy.name.trim().toLowerCase()
    if (!key) continue
    proxyByKey.set(key, proxy)
    displayNameByKey.set(key, proxy.displayName?.trim() || proxy.name.trim())
  }

  for (const path of linkCheck?.paths ?? []) {
    if (path.id === 'direct') continue
    const key = path.name.trim().toLowerCase()
    if (!key) continue
    if (!displayNameByKey.has(key)) displayNameByKey.set(key, path.name.trim())
  }

  const connsByKey = new Map<string, Connection[]>()
  for (const conn of connections) {
    if (connectionRouteKind(conn) !== 'proxy') continue
    const outbound = conn.outboundName?.trim()
    if (!outbound) continue
    const key = outbound.toLowerCase()
    if (!displayNameByKey.has(key)) displayNameByKey.set(key, outbound)
    const list = connsByKey.get(key)
    if (list) list.push(conn)
    else connsByKey.set(key, [conn])
  }

  const result = new Map<string, NodeHealth>()

  for (const [key, displayName] of displayNameByKey) {
    const proxy = proxyByKey.get(key)
    const canonicalName = proxy?.name ?? displayName
    const linkPath = matchLinkPath(canonicalName, proxy, linkCheck)
    const qualityBuckets = matchQualityBuckets(canonicalName, proxy, quality)
    const nodeConns = connsByKey.get(key) ?? []
    const affectedConnections = nodeConns.length
    const failedConns = nodeConns.filter(
      (c) =>
        Boolean(c.error) ||
        c.statusCode === 'connectFailed' ||
        c.statusText === LEGACY_CONNECT_FAILED ||
        c.statusText === 'Connect failed',
    )
    const failedConnections = failedConns.length

    let status: NodeHealthStatus = 'healthy'
    let source: NodeHealthSource = 'none'
    let label = i18n.t('connections:nodeHealth.labels.healthy')
    let reason = i18n.t('connections:nodeHealth.reasons.healthy')
    let updatedAt: number | undefined

    // 1. Active link checks (same source as the Proxies page status bars)
    if (
      linkPath &&
      linkPath.state !== 'networkUnavailable' &&
      linkPath.state !== 'unselected' &&
      linkPath.state !== 'unknown'
    ) {
      const recent = linkPath.recent?.length
        ? linkPath.recent
        : linkPath.latest
          ? [linkPath.latest]
          : []
      const latest = recent.at(-1) ?? linkPath.latest
      if (latest && !latest.networkUnavailable) {
        updatedAt = latest.time
        let trailingFailures = 0
        for (let i = recent.length - 1; i >= 0; i--) {
          const sample = recent[i]
          if (sample.networkUnavailable) continue
          if (isLinkSampleFailed(sample)) trailingFailures++
          else break
        }

        if (linkPath.state === 'unavailable' || trailingFailures >= 2) {
          status = 'down'
          source = 'linkCheck'
          label = i18n.t('connections:nodeHealth.labels.unavailable')
          reason = trailingFailures >= 2
            ? latest.error
              ? i18n.t('connections:nodeHealth.reasons.consecutiveFailuresWithError', { count: trailingFailures, error: latest.error })
              : i18n.t('connections:nodeHealth.reasons.consecutiveFailures', { count: trailingFailures })
            : latest.error
              ? i18n.t('connections:nodeHealth.reasons.linkCheckUnavailableWithError', { error: latest.error })
              : i18n.t('connections:nodeHealth.reasons.linkCheckUnavailable')
        } else if (linkPath.state === 'suspect' || trailingFailures === 1) {
          status = 'down'
          source = 'linkCheck'
          label = i18n.t('connections:nodeHealth.labels.checkFailed')
          reason = latest.error
            ? i18n.t('connections:nodeHealth.reasons.lastCheckFailedWithError', { error: latest.error })
            : i18n.t('connections:nodeHealth.reasons.lastCheckFailed')
        } else if (latest.latencyMs != null && latest.latencyMs >= SLOW_LATENCY_MS) {
          status = 'degraded'
          source = 'linkCheck'
          label = i18n.t('connections:nodeHealth.labels.highLatency')
          reason = i18n.t('connections:nodeHealth.reasons.highLatency', { latency: formatMs(latest.latencyMs) })
        } else {
          const windowSamples = recent.slice(-6)
          const recentFails = windowSamples.filter(isLinkSampleFailed).length
          if (recentFails >= 2) {
            status = 'degraded'
            source = 'linkCheck'
            label = i18n.t('connections:nodeHealth.labels.unstable')
            reason = i18n.t('connections:nodeHealth.reasons.unstable', { failed: recentFails, total: windowSamples.length })
          } else {
            source = 'linkCheck'
            reason = latest.latencyMs != null
              ? i18n.t('connections:nodeHealth.reasons.linkCheckHealthyWithLatency', { latency: formatMs(latest.latencyMs) })
              : i18n.t('connections:nodeHealth.reasons.linkCheckHealthy')
          }
        }
      }
    }

    // 2. Recent 3-hour connection quality buckets (fallback or supplement to active checks)
    if (status !== 'down' && quality && qualityBuckets?.points.length) {
      const cutoff = quality.until - RECENT_QUALITY_WINDOW_MS
      const activeRecent = qualityBuckets.points
        .filter((point) => point.time >= cutoff && point.connected + point.connectFailed > 0)
        .sort((a, b) => b.time - a.time)
      const latestBucket = activeRecent[0]
      if (latestBucket) {
        const total = latestBucket.connected + latestBucket.connectFailed
        const failRate = latestBucket.connectFailed / total
        if (latestBucket.connected === 0 || (total >= 2 && failRate >= 0.5)) {
          status = 'down'
          source = 'quality'
          label = i18n.t('connections:nodeHealth.labels.connectionError')
          reason = i18n.t('connections:nodeHealth.reasons.recentConnectFailures', { failed: latestBucket.connectFailed, total })
          updatedAt = updatedAt ?? latestBucket.time
        } else if (latestBucket.connectFailed > 0 && status === 'healthy') {
          status = 'degraded'
          source = 'quality'
          label = i18n.t('connections:nodeHealth.labels.partialFailure')
          reason = i18n.t('connections:nodeHealth.reasons.recentConnectFailures', { failed: latestBucket.connectFailed, total })
          updatedAt = updatedAt ?? latestBucket.time
        } else if (
          latestBucket.connectP50 != null &&
          latestBucket.connectP50 >= SLOW_LATENCY_MS &&
          status === 'healthy'
        ) {
          status = 'degraded'
          source = 'quality'
          label = i18n.t('connections:nodeHealth.labels.slowConnect')
          reason = i18n.t('connections:nodeHealth.reasons.slowConnect', { duration: formatMs(latestBucket.connectP50) })
          updatedAt = updatedAt ?? latestBucket.time
        }
      }
    }

    // 3. Live failures in the current connection list (zero-delay gap fill; avoid blaming the node when failure is clearly target-side)
    if (status !== 'down' && failedConns.length > 0) {
      const clientServerFailed = failedConns.find((c) => c.timing?.link?.clientServer === 'failed')
      const nodeBlameFailures = failedConns.filter((c) => {
        const link = c.timing?.link
        if (link?.clientServer === 'connected' && link.serverTarget === 'failed') return false
        return true
      })
      const okCount = affectedConnections - failedConnections

      if (clientServerFailed) {
        status = 'down'
        source = 'connections'
        label = i18n.t('connections:nodeHealth.labels.unreachable')
        const detail = clientServerFailed.timing?.link?.transportError ?? clientServerFailed.error
        reason = detail
          ? i18n.t('connections:nodeHealth.reasons.nodeConnectFailedWithDetail', { detail })
          : i18n.t('connections:nodeHealth.reasons.nodeConnectFailed')
        updatedAt = updatedAt ?? clientServerFailed.startTime
      } else if (nodeBlameFailures.length >= 2 && okCount === 0) {
        status = 'down'
        source = 'connections'
        label = i18n.t('connections:nodeHealth.labels.consecutiveFailures')
        const sampleErr = nodeBlameFailures[0]?.error
        reason = sampleErr
          ? i18n.t('connections:nodeHealth.reasons.allConnectionsFailedWithError', { count: nodeBlameFailures.length, error: sampleErr })
          : i18n.t('connections:nodeHealth.reasons.allConnectionsFailed', { count: nodeBlameFailures.length })
        updatedAt = updatedAt ?? nodeBlameFailures[0]?.startTime
      } else if (nodeBlameFailures.length >= 1 && status === 'healthy') {
        status = 'degraded'
        source = 'connections'
        label = i18n.t('connections:nodeHealth.labels.recentFailures')
        const sampleErr = nodeBlameFailures[0]?.error
        reason = sampleErr
          ? i18n.t('connections:nodeHealth.reasons.someConnectionsFailedWithError', { count: nodeBlameFailures.length, error: sampleErr })
          : i18n.t('connections:nodeHealth.reasons.someConnectionsFailed', { count: nodeBlameFailures.length })
        updatedAt = updatedAt ?? nodeBlameFailures[0]?.startTime
      }
    }

    result.set(key, {
      name: displayName,
      key,
      country: proxy?.country,
      status,
      source,
      label,
      reason,
      updatedAt,
      affectedConnections,
      failedConnections,
      bars: buildNodeBars(displayName, proxy, linkPath, linkCheck, quality),
    })
  }

  return result
}

const SEVERITY_RANK: Record<NodeHealthStatus, number> = {
  down: 0,
  degraded: 1,
  healthy: 2,
}

/** Lists unhealthy nodes (down before degraded, ordered within each tier by affected connections descending). */
export function listUnhealthyNodes(
  healthMap: Map<string, NodeHealth>,
  options: { includeDegraded?: boolean } = {},
): NodeHealth[] {
  const { includeDegraded = false } = options
  const items: NodeHealth[] = []
  for (const item of healthMap.values()) {
    if (item.status === 'down' || (includeDegraded && item.status === 'degraded')) {
      items.push(item)
    }
  }
  return items.sort((a, b) => {
    const sev = SEVERITY_RANK[a.status] - SEVERITY_RANK[b.status]
    if (sev !== 0) return sev
    if (b.affectedConnections !== a.affectedConnections) {
      return b.affectedConnections - a.affectedConnections
    }
    if (b.failedConnections !== a.failedConnections) {
      return b.failedConnections - a.failedConnections
    }
    return a.name.localeCompare(b.name, activeLocale())
  })
}
