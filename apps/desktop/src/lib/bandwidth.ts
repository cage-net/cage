import type { ProxyNode } from '@/types'
import { formatNumber } from './format'
import { i18n } from './i18n'
import { rateBytes } from './proxies'
import type { QualityIdentity } from './quality'

export type BandwidthEstimate = {
  bytesPerSecond: number
  observedAt: number
  samples: number
  source: 'passive' | 'speedtest' | 'history'
  confident: boolean
}
export type BandwidthSnapshot = {
  identity: QualityIdentity
  upload: BandwidthEstimate | null
  download: BandwidthEstimate | null
  uploadSpeed: number
  downloadSpeed: number
  active: number
  connecting: number
  pending: number
}

export function bandwidthSourceLabel(source: BandwidthEstimate['source']): string {
  return i18n.t(`common:bandwidth.sources.${source}`)
}

export const bandwidthMbps = (bytes: number | undefined | null) =>
  bytes == null ? '—' : `${formatNumber(bytes * 8 / 1e6, { maximumFractionDigits: 1 })} Mbps`

/** Matches backend behavior: use configured nominal bandwidth first, falling back to a confident estimate when unknown. */
export function effectiveCapacity(proxy: ProxyNode | undefined, snapshot: BandwidthSnapshot, direction: 'upload' | 'download'): number {
  const configured = proxy?.bandwidth
  const nominal = configured === undefined ? 0 : rateBytes(typeof configured === 'object' ? configured[direction] ?? 0 : configured)
  const limit = rateBytes(proxy?.rateLimit?.[direction] ?? 0)
  const estimate = snapshot[direction]
  const capacity = nominal || (estimate?.confident ? estimate.bytesPerSecond : 0)
  return limit ? Math.min(capacity, limit) : capacity
}

export function bandwidthUtilization(proxy: ProxyNode | undefined, snapshot: BandwidthSnapshot): number | null {
  const up = effectiveCapacity(proxy, snapshot, 'upload')
  const down = effectiveCapacity(proxy, snapshot, 'download')
  if ((!up && !down) || (!up && snapshot.uploadSpeed > 0) || (!down && snapshot.downloadSpeed > 0)) return null
  return Math.max(up ? snapshot.uploadSpeed / up : 0, down ? snapshot.downloadSpeed / down : 0)
}
