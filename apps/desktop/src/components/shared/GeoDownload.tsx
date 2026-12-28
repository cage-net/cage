import { Check, Globe, LoaderCircle } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { downloadGeo, localGeo, useGeoData } from '@/lib/geo-data'

export function GeoDownload({ placement }: { placement: 'welcome' | 'routes' | 'overview' | 'settings' }) {
  const { t } = useTranslation('settings')
  const { status, action, result, ready, missingIp, checkFailed } = useGeoData()
  if (!localGeo) return null
  const loading = action === 'download'
  const failed = result === 'downloadFailed'
  const settings = placement === 'settings'
  const compact = placement === 'overview'
  const invalidLocal = [status?.ip, status?.site].some(file => file?.source === 'local' && !file.valid)
  const button = (
    <Button size="sm" variant={settings ? 'default' : compact ? 'link' : 'outline'}
      className={compact ? 'h-auto p-0' : 'shrink-0'} disabled={!!action} onClick={() => void downloadGeo()}>
      {loading && <LoaderCircle aria-hidden className="size-3.5 animate-spin motion-reduce:animate-none" />}
      {loading ? t('system.geo.downloading') : failed ? t('system.geo.retry')
        : settings && ready ? t('system.geo.update') : compact ? t('system.geo.downloadData') : t('system.geo.downloadButton')}
    </Button>
  )
  if (settings) return button
  if (placement === 'welcome') {
    return (
      <div className="flex items-center justify-between gap-4 px-4 py-3" role="status">
        <div className="min-w-0">
          <div className="font-medium text-foreground">{t('system.geo.title')}</div>
          <p className="mt-0.5 text-xs text-muted-foreground">
            {t(invalidLocal ? 'system.geo.replaceLocal' : failed && !ready ? 'system.geo.welcomeFailed' : 'system.geo.welcomeHint')}
          </p>
        </div>
        {ready && !loading ? (
          <span className="flex shrink-0 items-center gap-1 text-xs text-muted-foreground">
            <Check aria-hidden className="size-4" />{t('system.geo.ready')}
          </span>
        ) : !status && !checkFailed ? <LoaderCircle aria-hidden className="size-4 animate-spin" /> : button}
      </div>
    )
  }
  if (!status || !missingIp) return null
  return (
    <div role="status" className={compact ? 'mt-3 flex flex-col items-start gap-1 text-xs text-muted-foreground'
      : 'mt-4 flex items-center gap-3 rounded-lg bg-muted/50 px-4 py-2.5 text-[13px] text-muted-foreground'}>
      {!compact && <Globe aria-hidden className="size-4 shrink-0" />}
      {status.ip?.source === 'local' && !status.ip.valid
        ? <span>{t('system.geo.replaceLocal')}</span>
        : <>
          <span className="flex-1">{t(failed ? 'system.geo.downloadFailed' : 'system.geo.mapHint')}</span>
          {button}
        </>}
    </div>
  )
}
