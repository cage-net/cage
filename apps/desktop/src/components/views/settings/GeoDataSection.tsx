import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { invoke } from '@tauri-apps/api/core'
import { Section } from '@/components/common/ConfigForm'
import { Button } from '@/components/ui/button'
import { clearSiteCategories } from '@/lib/geo'
import { clearIpInfo } from '@/lib/ip-info'
import { remoteAddress } from '@/lib/remote-backends'

export function GeoDataSection({ usesExtension }: { usesExtension: boolean }) {
  const { t } = useTranslation('settings')
  const input = useRef<HTMLInputElement>(null)
  const [action, setAction] = useState<'import' | 'download' | null>(null)
  const [message, setMessage] = useState('')

  async function download() {
    setAction('download')
    setMessage('')
    try {
      const changed = await invoke<boolean>('providers', { request: { operation: 'updateGeo' } })
      clearSiteCategories()
      clearIpInfo()
      window.dispatchEvent(new Event('cage-providers-updated'))
      setMessage(t(changed ? 'system.geo.downloaded' : 'system.geo.unchanged'))
    } catch (error) {
      setMessage(typeof error === 'string' ? error : t('system.geo.downloadFailed'))
    } finally {
      setAction(null)
    }
  }

  async function importFile(file: File) {
    if (file.size > 64 * 1024 * 1024) {
      setMessage(t('system.geo.fileTooLarge'))
      return
    }
    setAction('import')
    setMessage('')
    try {
      const extensionError = await invoke<string | null>('import_geo_data', await file.arrayBuffer(), {
        headers: { 'x-cage-geo-file': file.name.toLowerCase() },
      })
      clearSiteCategories()
      clearIpInfo()
      setMessage(extensionError && usesExtension
        ? t('system.geo.importedNeedsExtension', { error: extensionError })
        : t('system.geo.imported'))
    } catch (error) {
      setMessage(typeof error === 'string' ? error : t('system.geo.importFailed'))
    } finally {
      setAction(null)
    }
  }

  return (
    <Section title={t('system.geo.title')}>
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-card px-4 py-3 text-[13px]">
        <p className="min-w-0 flex-[1_1_16rem] text-muted-foreground [overflow-wrap:anywhere]" role="status">
          {message || t(remoteAddress ? 'system.geo.hint' : 'system.geo.downloadHint')}
        </p>
        <input ref={input} type="file" accept=".dat,.mmdb" hidden onChange={(event) => {
          const file = event.currentTarget.files?.[0]
          event.currentTarget.value = ''
          if (file) void importFile(file)
        }} />
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" disabled={!!action} onClick={() => input.current?.click()}>
            {t('system.geo.importButton')}
          </Button>
          {!remoteAddress && <Button size="sm" disabled={!!action} onClick={() => void download()}>
            {t(action === 'download' ? 'system.geo.downloading' : 'system.geo.downloadButton')}
          </Button>}
        </div>
      </div>
    </Section>
  )
}
