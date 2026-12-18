import type { DnsConfig } from '@/types'
import {
  dnsFailureRate,
  type DnsQualitySnapshot,
  type DnsResolverBucketSummary,
  type DnsResolverBuckets,
} from './dns-quality'
import { formatHourRange } from './format'
import { i18n } from './i18n'
import { STATUS_SLOT_COUNT, type StatusSlot } from './proxy-status-bars'

const HOUR_MS = 3_600_000
const SLOW_DNS_MS = 500

export type DnsServerStatus = {
  bars: { summary: string; slots: StatusSlot[] }
  latencyMs: number | null
  label: string
  tone: 'ok' | 'degraded' | 'failed' | 'none'
  tooltip?: string
}

export type ParsedDnsLookup = {
  query: string | null
  status: string | null
  truncated: boolean
  empty: boolean
  records: string[]
}

function matchResolverBuckets(
  upstream: DnsConfig['upstream'][number],
  snapshot?: DnsQualitySnapshot | null,
): DnsResolverBuckets | undefined {
  const list = snapshot?.resolverBuckets
  if (!list?.length) return undefined
  const targetName = upstream.name.trim().toLowerCase()
  const matches = list.filter(
    (entry) => entry.name.trim().toLowerCase() === targetName && entry.protocol === upstream.type,
  )
  if (matches.length <= 1) return matches[0]
  return [...matches].sort((a, b) => {
    const latestA = a.points.at(-1)?.time ?? 0
    const latestB = b.points.at(-1)?.time ?? 0
    return latestB - latestA
  })[0]
}

function slotFromDnsBucket(hourStart: number, point?: DnsResolverBucketSummary): StatusSlot {
  const range = formatHourRange(hourStart)
  const completed = (point?.succeeded ?? 0) + (point?.failed ?? 0)
  if (!point || completed === 0) {
    return { state: 'empty', tooltip: i18n.t('dns:statusBars.slotEmpty', { range }) }
  }
  const p50 = point.p50 != null ? i18n.t('dns:statusBars.p50Suffix', { ms: Math.round(point.p50) }) : ''
  if (point.succeeded === 0 || point.failed / completed >= 0.5) {
    const timeouts = point.timeouts ? i18n.t('dns:statusBars.timeoutsPart', { count: point.timeouts }) : ''
    return {
      state: 'failed',
      tooltip: i18n.t('dns:statusBars.slotFailed', { range, failed: point.failed, completed, timeouts }),
    }
  }
  if (point.failed > 0) {
    return {
      state: 'degraded',
      tooltip: i18n.t('dns:statusBars.slotPartial', { range, succeeded: point.succeeded, completed, p50 }),
    }
  }
  if (point.p50 != null && point.p50 >= SLOW_DNS_MS) {
    return {
      state: 'degraded',
      tooltip: i18n.t('dns:statusBars.slotSlow', { range, count: point.succeeded, p50 }),
    }
  }
  return {
    state: 'ok',
    tooltip: i18n.t('dns:statusBars.slotOk', { range, count: point.succeeded, p50 }),
  }
}

function summarizeMatchedRows(
  upstream: DnsConfig['upstream'][number],
  snapshot?: DnsQualitySnapshot | null,
  resolverId?: string,
) {
  const targetName = upstream.name.trim().toLowerCase()
  const rows = (snapshot?.rows ?? []).filter((row) => {
    if (row.key.kind !== 'attempt') return false
    if (resolverId) return row.key.identity.resolverId === resolverId
    return row.key.identity.name.trim().toLowerCase() === targetName && row.key.identity.protocol === upstream.type
  })
  if (!rows.length) return null
  const combined = rows.reduce(
    (acc, row) => ({
      answers: acc.answers + row.stats.answers,
      nxDomain: acc.nxDomain + row.stats.nxDomain,
      noData: acc.noData + row.stats.noData,
      serverErrors: acc.serverErrors + row.stats.serverErrors,
      refused: acc.refused + row.stats.refused,
      timeouts: acc.timeouts + row.stats.timeouts,
      transportErrors: acc.transportErrors + row.stats.transportErrors,
      invalidResponses: acc.invalidResponses + row.stats.invalidResponses,
    }),
    {
      answers: 0,
      nxDomain: 0,
      noData: 0,
      serverErrors: 0,
      refused: 0,
      timeouts: 0,
      transportErrors: 0,
      invalidResponses: 0,
    },
  )
  const sortedByCount = [...rows].sort((a, b) => b.stats.count - a.stats.count)
  const dominant = sortedByCount.find((row) => row.p50 != null) ?? sortedByCount[0]
  return {
    failureRate: dnsFailureRate(combined),
    p50: dominant?.p50 ?? null,
    p95: dominant?.p95 ?? null,
    timeouts: combined.timeouts,
    succeeded: combined.answers + combined.nxDomain + combined.noData,
    failed:
      combined.serverErrors +
      combined.refused +
      combined.timeouts +
      combined.transportErrors +
      combined.invalidResponses,
  }
}

/** Builds 24-hour status bars and a latency summary from passive DNS quality buckets. */
export function buildDnsStatus(
  upstream: DnsConfig['upstream'][number],
  snapshot?: DnsQualitySnapshot | null,
): DnsServerStatus {
  const bucketGroup = matchResolverBuckets(upstream, snapshot)
  const rowSummary = summarizeMatchedRows(upstream, snapshot, bucketGroup?.resolverId)

  if (snapshot && bucketGroup?.points.length) {
    const endHour = Math.floor(Math.max(0, snapshot.until - 1) / HOUR_MS) * HOUR_MS
    const startHour = endHour - (STATUS_SLOT_COUNT - 1) * HOUR_MS
    const pointsInWindow = bucketGroup.points.filter((point) => point.time >= startHour && point.succeeded + point.failed > 0)
    if (pointsInWindow.length > 0) {
      const byHour = new Map(bucketGroup.points.map((point) => [point.time, point]))
      const slots: StatusSlot[] = Array.from({ length: STATUS_SLOT_COUNT }, (_, index) => {
        const hourStart = startHour + index * HOUR_MS
        return slotFromDnsBucket(hourStart, byHour.get(hourStart))
      })
      const activeHours = slots.filter((slot) => slot.state !== 'empty').length
      const failedHours = slots.filter((slot) => slot.state === 'failed').length
      const latestPoint = pointsInWindow.at(-1)!
      const totalSucceeded = pointsInWindow.reduce((sum, point) => sum + point.succeeded, 0)
      const totalFailed = pointsInWindow.reduce((sum, point) => sum + point.failed, 0)
      const latencyMs = latestPoint.p50 ?? rowSummary?.p50 ?? null

      let label = ''
      let tone: DnsServerStatus['tone'] = 'none'
      if (latestPoint.succeeded === 0 && latestPoint.failed > 0) {
        label = i18n.t(latestPoint.timeouts === latestPoint.failed ? 'dns:statusBars.labelTimeout' : 'dns:statusBars.labelError')
        tone = 'failed'
      } else if (latencyMs != null) {
        label = `${Math.round(latencyMs)} ms`
        tone = latencyMs < 300 ? 'ok' : latencyMs < 600 ? 'degraded' : 'failed'
      } else if (latestPoint.failed > 0) {
        label = i18n.t('dns:statusBars.labelError')
        tone = 'degraded'
      }

      const latencyTooltip =
        rowSummary?.p50 != null
          ? rowSummary.p95 != null
            ? i18n.t('dns:statusBars.p50P95Suffix', { p50: Math.round(rowSummary.p50), p95: Math.round(rowSummary.p95) })
            : i18n.t('dns:statusBars.p50Suffix', { ms: Math.round(rowSummary.p50) })
          : latestPoint.p50 != null
            ? i18n.t('dns:statusBars.lastHourP50Suffix', { p50: Math.round(latestPoint.p50) })
            : ''
      const failedPart = totalFailed ? i18n.t('dns:statusBars.failedPart', { count: totalFailed }) : ''
      const tooltip = i18n.t('dns:statusBars.tooltip24h', { succeeded: totalSucceeded, failedPart, latencyTooltip })

      return {
        bars: {
          slots,
          summary:
            failedHours > 0
              ? i18n.t('dns:statusBars.summaryFailed', { active: activeHours, failed: failedHours })
              : i18n.t('dns:statusBars.summaryActive', { active: activeHours }),
        },
        latencyMs,
        label,
        tone,
        tooltip,
      }
    }
  }

  // If buckets are missing but summary rows exist (e.g. cross-version or older samples), still display passive aggregate latency/status.
  if (rowSummary && rowSummary.succeeded + rowSummary.failed > 0) {
    const latencyMs = rowSummary.p50
    const label =
      rowSummary.succeeded === 0 && rowSummary.failed > 0
        ? i18n.t(rowSummary.timeouts === rowSummary.failed ? 'dns:statusBars.labelTimeout' : 'dns:statusBars.labelError')
        : latencyMs != null
          ? `${Math.round(latencyMs)} ms`
          : ''
    const tone: DnsServerStatus['tone'] =
      rowSummary.succeeded === 0 && rowSummary.failed > 0
        ? 'failed'
        : latencyMs == null
          ? 'none'
          : latencyMs < 300
            ? 'ok'
            : latencyMs < 600
              ? 'degraded'
              : 'failed'
    const noBucketData = i18n.t('dns:statusBars.noBucketData')
    const failedPart = rowSummary.failed ? i18n.t('dns:statusBars.failedPart', { count: rowSummary.failed }) : ''
    const latencyTooltip = latencyMs != null ? i18n.t('dns:statusBars.p50Suffix', { ms: Math.round(latencyMs) }) : ''
    return {
      bars: {
        slots: Array.from({ length: STATUS_SLOT_COUNT }, () => ({
          state: 'empty' as const,
          tooltip: noBucketData,
        })),
        summary: noBucketData,
      },
      latencyMs,
      label,
      tone,
      tooltip: i18n.t('dns:statusBars.tooltip24h', { succeeded: rowSummary.succeeded, failedPart, latencyTooltip }),
    }
  }

  return {
    bars: {
      slots: Array.from({ length: STATUS_SLOT_COUNT }, () => ({
        state: 'empty' as const,
        tooltip: i18n.t('dns:statusBars.noQueriesPassive'),
      })),
      summary: i18n.t('dns:statusBars.noQueries'),
    },
    latencyMs: null,
    label: '',
    tone: 'none',
  }
}

export function parseDnsLookupAnswer(answer: string | null | undefined): ParsedDnsLookup {
  const lines = (answer ?? '')
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean)
  let query: string | null = null
  let status: string | null = null
  let truncated = false
  let empty = false
  const records: string[] = []
  for (const line of lines) {
    // Supports both newer English prefixes and legacy backend Chinese diagnostic output.
    if (line.startsWith('Query:')) query = line.slice(6).trim()
    else if (line.startsWith('Status:')) status = line.slice(7).trim()
    else if (line === 'Response truncated') truncated = true
    else if (line === 'No answer records') empty = true
    else if (line.startsWith('\u67e5\u8be2\uff1a')) query = line.slice(3).trim()
    else if (line.startsWith('\u72b6\u6001\uff1a')) status = line.slice(3).trim()
    else if (line === '\u54cd\u5e94\u88ab\u622a\u65ad') truncated = true
    else if (line === '\u65e0\u5e94\u7b54\u8bb0\u5f55') empty = true
    else records.push(line)
  }
  return { query, status, truncated, empty, records }
}

/** Returns true if the lookup status indicates no error (backend outputs RFC description `No Error`). */
export function isDnsLookupStatusOk(status: string | null | undefined): boolean {
  return status?.replace(/\s+/g, '').toLowerCase() === 'noerror'
}
