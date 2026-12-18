import { useTranslation } from 'react-i18next'
import { formatShortTime } from '@/lib/format'

export interface TelemetryStatus {
  storageError?: boolean | string | null
  mode?: string
  dropped?: number
  interrupted?: boolean
  truncated?: boolean
  since: number
  availableSince?: number | null
}

/** Shared error and coverage notices for quality and DNS statistics views. */
export function TelemetryNotices({
  error,
  snapshot,
  truncatedMessage,
  availableSinceMessage,
}: {
  error?: string
  snapshot: TelemetryStatus | null
  truncatedMessage: string
  availableSinceMessage?: (availableSince: number) => string
}) {
  const { t } = useTranslation('common')
  const memoryOnly = snapshot?.mode === 'memory'
  return (
    <>
      {error && (
        <p role="alert" className="text-xs text-destructive">
          {error}
          {snapshot ? t('telemetry.staleSuffix') : ''}
        </p>
      )}
      {snapshot?.storageError && (
        <p role="alert" className="text-xs text-destructive">
          {t('telemetry.storageError')}
          {memoryOnly ? t('telemetry.memoryOnlySentence') : ''}
        </p>
      )}
      {snapshot && !snapshot.storageError && memoryOnly && (
        <p className="text-xs text-muted-foreground">{t('telemetry.memoryOnly')}</p>
      )}
      {!!snapshot?.dropped && (
        <p className="text-xs text-destructive">{t('telemetry.dropped')}</p>
      )}
      {snapshot?.interrupted && (
        <p className="text-xs text-muted-foreground">{t('telemetry.interrupted')}</p>
      )}
      {snapshot?.truncated && (
        <p className="text-xs text-muted-foreground">{truncatedMessage}</p>
      )}
      {snapshot?.availableSince != null && snapshot.availableSince > snapshot.since && (
        <p className="text-xs text-muted-foreground">
          {availableSinceMessage
            ? availableSinceMessage(snapshot.availableSince)
            : t('telemetry.availableSince', { time: formatShortTime(snapshot.availableSince) })}
        </p>
      )}
    </>
  )
}

/** Shared time-range and aggregation-granularity footer for quality and DNS statistics views. */
export function TelemetryFooter({
  since,
  until,
  resolutionMs,
  persistedAt,
  className = 'text-xs text-muted-foreground',
}: {
  since: number
  until: number
  resolutionMs: number
  persistedAt?: number | null
  className?: string
}) {
  const { t } = useTranslation('common')
  const granularity = resolutionMs === 60_000
    ? t('time.perMinute')
    : resolutionMs === 3_600_000
      ? t('time.perHour')
      : t('time.perDay')
  return (
    <p className={className}>
      {t('telemetry.footerRange', { since: formatShortTime(since), until: formatShortTime(until), granularity })}
      {persistedAt ? t('telemetry.footerSavedAt', { time: formatShortTime(persistedAt) }) : ''}
    </p>
  )
}
