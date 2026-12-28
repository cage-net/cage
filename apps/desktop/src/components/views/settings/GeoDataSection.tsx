import { useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { Section } from '@/components/common/ConfigForm'
import { GeoDownload } from '@/components/shared/GeoDownload'
import { Button } from '@/components/ui/button'
import { importGeo, localGeo, useGeoData } from '@/lib/geo-data'
import { activeLocale } from '@/lib/i18n'
import { formatBytes } from '@/types'

const files = { ip: 'GeoIP', site: 'GeoSite', asn: 'ASN' } as const

export function GeoDataSection({ usesExtension }: { usesExtension: boolean }) {
  const { t } = useTranslation('settings')
  const input = useRef<HTMLInputElement>(null)
  const { status, action, result, error, checkFailed } = useGeoData()
  const message = result && (result === 'importFailed' || result === 'downloadFailed')
    ? error || t(`system.geo.${result}`)
    : result && t(`system.geo.${result}`, { error })

  return (
    <Section title={t('system.geo.title')}>
      <div className="divide-y divide-border rounded-xl border border-border bg-card text-[13px]">
        {status && <dl className="divide-y divide-border">
          {(Object.keys(files) as Array<keyof typeof files>).map(key => {
            const file = status[key]
            return (
              <div key={key} className="flex items-center gap-3 px-4 py-3">
                <dt className="w-16 shrink-0 font-medium">{files[key]}</dt>
                <dd className="flex flex-1 flex-wrap items-center gap-x-3 gap-y-1 text-muted-foreground">
                  <span>{!file ? t('system.geo.missing') : !file.valid ? t('system.geo.invalid') : t('system.geo.ready')}</span>
                  {file && <>
                    <span className="text-xs">{t(`system.geo.source.${file.source}`)}</span>
                    <span className="ml-auto text-right tabular-nums">{formatBytes(file.bytes)}</span>
                    {file.modified != null && <time className="w-24 text-right tabular-nums" dateTime={new Date(file.modified).toISOString()}>
                      {new Date(file.modified).toLocaleDateString(activeLocale())}
                    </time>}
                  </>}
                </dd>
              </div>
            )
          })}
        </dl>}
        <div className="flex flex-wrap items-center justify-between gap-3 px-4 py-3">
          <p className="min-w-0 flex-[1_1_16rem] text-muted-foreground [overflow-wrap:anywhere]" role="status">
            {checkFailed ? t('system.geo.checkFailed') : message || t(localGeo ? 'system.geo.downloadHint' : 'system.geo.hint')}
          </p>
          <input ref={input} type="file" accept=".dat,.mmdb" hidden onChange={(event) => {
            const file = event.currentTarget.files?.[0]
            event.currentTarget.value = ''
            if (file) void importGeo(file, usesExtension)
          }} />
          <div className="flex flex-wrap gap-2">
            <Button variant="outline" size="sm" disabled={!!action} onClick={() => input.current?.click()}>
              {t('system.geo.importButton')}
            </Button>
            <GeoDownload placement="settings" />
          </div>
        </div>
      </div>
    </Section>
  )
}
