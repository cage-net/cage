import type { ProxyNode } from '@/types'
import { formatHourRange, formatMs, formatShortTimeWithSeconds } from './format'
import i18n from './i18n'
import type { LinkCheckPath, LinkCheckSample, LinkCheckSnapshot } from './link-check'
import type { ProxyQualityBuckets, QualityBucketSummary, QualitySnapshot } from './quality'

export const STATUS_SLOT_COUNT = 24
const HOUR_MS = 3_600_000
const SLOW_LATENCY_MS = 1000

export type StatusSlotState = 'empty' | 'ok' | 'degraded' | 'failed' | 'unavailable'
export type StatusBarSource = 'linkCheck' | 'quality' | 'none'

export type StatusSlot = {
  state: StatusSlotState
  tooltip: string
}

export type ProxyStatusBarsModel = {
  source: StatusBarSource
  slots: StatusSlot[]
  summary: string
}

const formatTime = formatShortTimeWithSeconds

function findLinkPath(proxy: ProxyNode, snapshot?: LinkCheckSnapshot | null): LinkCheckPath | undefined {
  if (!snapshot) return undefined
  const candidates = snapshot.paths.filter((path) => path.id !== 'direct')
  if (proxy.id) {
    const byId = candidates.find((path) => path.id === proxy.id)
    if (byId) return byId
  }
  return candidates.find((path) => path.name === proxy.name)
}

function findQualityBuckets(proxy: ProxyNode, snapshot?: QualitySnapshot | null): ProxyQualityBuckets | undefined {
  const buckets = snapshot?.proxyBuckets
  if (!buckets?.length) return undefined
  if (proxy.id) {
    const byId = buckets.find((item) => item.proxyId === proxy.id)
    if (byId) return byId
  }
  const identity = snapshot?.current.find((item) => item.name === proxy.name)
  return identity ? buckets.find((item) => item.proxyId === identity.id) : undefined
}

function slotFromLinkSample(sample: LinkCheckSample): StatusSlot {
  const timestamp = formatTime(sample.time)
  if (sample.networkUnavailable) {
    return { state: 'unavailable', tooltip: i18n.t('proxies:statusBars.networkUnavailable', { time: timestamp }) }
  }
  if (sample.latencyMs == null || sample.error) {
    return { state: 'failed', tooltip: i18n.t('proxies:statusBars.linkFailed', { time: timestamp, error: sample.error ?? i18n.t('proxies:statusBars.checkFailedDefault') }) }
  }
  if (sample.latencyMs >= SLOW_LATENCY_MS) {
    return { state: 'degraded', tooltip: i18n.t('proxies:statusBars.linkSlow', { time: timestamp, ms: sample.latencyMs }) }
  }
  return { state: 'ok', tooltip: i18n.t('proxies:statusBars.linkOk', { time: timestamp, ms: sample.latencyMs }) }
}

function slotFromQualityBucket(hourStart: number, point?: QualityBucketSummary): StatusSlot {
  const range = formatHourRange(hourStart)
  const completed = (point?.connected ?? 0) + (point?.connectFailed ?? 0)
  if (!point || completed === 0) {
    return { state: 'empty', tooltip: i18n.t('proxies:statusBars.bucketEmpty', { range }) }
  }
  const rttText = point.nodeRttMeanMs != null ? i18n.t('proxies:statusBars.bucketRttSuffix', { rtt: formatMs(point.nodeRttMeanMs) }) : ''
  if (point.connected === 0 || point.connectFailed / completed >= 0.5) {
    return {
      state: 'failed',
      tooltip: i18n.t('proxies:statusBars.bucketFailed', { range, failed: point.connectFailed, total: completed, rtt: rttText }),
    }
  }
  if (point.connectFailed > 0) {
    return {
      state: 'degraded',
      tooltip: i18n.t('proxies:statusBars.bucketDegraded', { range, succeeded: point.connected, total: completed, rtt: rttText }),
    }
  }
  if (point.connectP50 != null && point.connectP50 >= SLOW_LATENCY_MS) {
    return {
      state: 'degraded',
      tooltip: i18n.t('proxies:statusBars.bucketSlow', { range, count: point.connected, rtt: rttText }),
    }
  }
  return {
    state: 'ok',
    tooltip: i18n.t('proxies:statusBars.bucketOk', { range, count: point.connected, rtt: rttText }),
  }
}

/** Builds a 24-slot availability heartbeat bar from a single link-check path. */
export function buildLinkPathStatusBars(path: LinkCheckPath): ProxyStatusBarsModel {
  const recentSamples = path.recent?.length
    ? path.recent.slice(-STATUS_SLOT_COUNT)
    : path.count > 0 && path.latest
      ? [path.latest]
      : []

  if (recentSamples.length > 0) {
    const padding = STATUS_SLOT_COUNT - recentSamples.length
    const noEarlier = i18n.t('proxies:statusBars.noEarlierLinkChecks')
    const slots: StatusSlot[] = [
      ...Array.from({ length: padding }, () => ({ state: 'empty' as const, tooltip: noEarlier })),
      ...recentSamples.map(slotFromLinkSample),
    ]
    const failed = recentSamples.filter((sample) => !sample.networkUnavailable && (sample.latencyMs == null || sample.error)).length
    return {
      source: 'linkCheck',
      slots,
      summary: failed > 0
        ? i18n.t('proxies:statusBars.pathSummaryFailed', { name: path.name, count: recentSamples.length, failed })
        : i18n.t('proxies:statusBars.pathSummaryOk', { name: path.name, count: recentSamples.length }),
    }
  }

  const noLinkChecks = i18n.t('proxies:statusBars.noLinkChecks')
  return {
    source: 'none',
    slots: Array.from({ length: STATUS_SLOT_COUNT }, () => ({
      state: 'empty' as const,
      tooltip: noLinkChecks,
    })),
    summary: i18n.t('proxies:statusBars.pathSummaryNone', { name: path.name }),
  }
}

/** Prefers the latest 24 active link-check samples, falling back to 24-hour observed connection quality when unavailable. */
export function buildProxyStatusBars(
  proxy: ProxyNode,
  linkCheck?: LinkCheckSnapshot | null,
  quality?: QualitySnapshot | null,
): ProxyStatusBarsModel {
  const path = findLinkPath(proxy, linkCheck)
  const recentSamples = path?.recent?.length
    ? path.recent.slice(-STATUS_SLOT_COUNT)
    : path && path.count > 0 && path.latest
      ? [path.latest]
      : []

  if (recentSamples.length > 0) {
    const padding = STATUS_SLOT_COUNT - recentSamples.length
    const noEarlier = i18n.t('proxies:statusBars.noEarlierLinkChecks')
    const slots: StatusSlot[] = [
      ...Array.from({ length: padding }, () => ({ state: 'empty' as const, tooltip: noEarlier })),
      ...recentSamples.map(slotFromLinkSample),
    ]
    const failed = recentSamples.filter((sample) => !sample.networkUnavailable && (sample.latencyMs == null || sample.error)).length
    return {
      source: 'linkCheck',
      slots,
      summary: failed > 0
        ? i18n.t('proxies:statusBars.proxyLinkFailed', { count: recentSamples.length, failed })
        : i18n.t('proxies:statusBars.proxyLinkOk', { count: recentSamples.length }),
    }
  }

  const bucketGroup = findQualityBuckets(proxy, quality)
  if (quality && bucketGroup) {
    const endHour = Math.floor(quality.until / HOUR_MS) * HOUR_MS
    const startHour = endHour - (STATUS_SLOT_COUNT - 1) * HOUR_MS
    const hasTraffic = bucketGroup.points.some((point) => point.time >= startHour && point.connected + point.connectFailed > 0)
    if (hasTraffic) {
      const byHour = new Map(bucketGroup.points.map((point) => [point.time, point]))
      const slots: StatusSlot[] = Array.from({ length: STATUS_SLOT_COUNT }, (_, index) => {
        const hourStart = startHour + index * HOUR_MS
        return slotFromQualityBucket(hourStart, byHour.get(hourStart))
      })
      const activeHours = slots.filter((slot) => slot.state !== 'empty').length
      const failedHours = slots.filter((slot) => slot.state === 'failed').length
      return {
        source: 'quality',
        slots,
        summary: failedHours > 0
          ? i18n.t('proxies:statusBars.proxyQualityFailed', { count: activeHours, failed: failedHours })
          : i18n.t('proxies:statusBars.proxyQualityOk', { count: activeHours }),
      }
    }
  }

  const noHistoryTooltip = i18n.t('proxies:statusBars.noHistoryTooltip')
  return {
    source: 'none',
    slots: Array.from({ length: STATUS_SLOT_COUNT }, () => ({
      state: 'empty' as const,
      tooltip: noHistoryTooltip,
    })),
    summary: i18n.t('proxies:statusBars.noHistorySummary'),
  }
}
