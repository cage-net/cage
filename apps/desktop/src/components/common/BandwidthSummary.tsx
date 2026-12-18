import { useTranslation } from 'react-i18next'
import type { ProxyNode } from '@/types'
import { bandwidthMbps, bandwidthSourceLabel, bandwidthUtilization, type BandwidthSnapshot } from '@/lib/bandwidth'
import { formatDateTime } from '@/lib/format'

export function BandwidthSummary({ snapshot, proxy, compact = false }: { snapshot: BandwidthSnapshot; proxy?: ProxyNode; compact?: boolean }) {
  const { t, i18n } = useTranslation('common')
  const utilization = bandwidthUtilization(proxy, snapshot)
  const estimates = [snapshot.upload, snapshot.download].filter((estimate) => estimate !== null)
  const learning = estimates.length === 0 || estimates.some((estimate) => !estimate.confident)
  const dates = estimates.map((estimate) => estimate.observedAt)
  const listSep = i18n.resolvedLanguage === 'zh-CN' ? '、' : ', '
  const detailSep = i18n.resolvedLanguage === 'zh-CN' ? '；' : '; '
  const sources = [...new Set(estimates.map((estimate) => bandwidthSourceLabel(estimate.source)))].join(listSep)
  const details = estimates
    .map((estimate) => `${bandwidthSourceLabel(estimate.source)} · ${formatDateTime(estimate.observedAt)} · ${estimate.confident ? t('bandwidth.confident') : t('bandwidth.learning')}`)
    .join(detailSep)
  return <span className="inline-flex flex-col gap-1 text-xs text-muted-foreground" title={details || undefined}>
    <span>
      {compact ? t('bandwidth.estimatedCompact') : t('bandwidth.estimatedFull')} {bandwidthMbps(snapshot.upload?.bytesPerSecond)} / {bandwidthMbps(snapshot.download?.bytesPerSecond)}
      {learning ? ` · ${t('bandwidth.learning')}` : ''}
    </span>
    <span>
      {compact ? t('bandwidth.currentCompact') : t('bandwidth.currentFull')} {bandwidthMbps(snapshot.uploadSpeed)} / {bandwidthMbps(snapshot.downloadSpeed)} · {t('bandwidth.connections', { count: snapshot.active })}
      {snapshot.connecting > 0 ? t('bandwidth.connecting', { count: snapshot.connecting }) : ''}
      {utilization === null ? '' : t('bandwidth.utilization', { percent: (utilization * 100).toFixed(0) })}
    </span>
    {!compact && sources && <span>{sources} · {t('bandwidth.updatedAt', { time: formatDateTime(Math.max(...dates)) })}</span>}
  </span>
}
