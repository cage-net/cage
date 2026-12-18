import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { QRCodeSVG } from 'qrcode.react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/common/Field'
import { gistStore, loadSyncOptions, pack, saveSyncOptions, syncSetupLink, unpack, type SyncOptions } from '@/lib/cloud-sync'

interface ConfigSyncDialogProps {
  config: unknown
  dirty: boolean
  onClose: () => void
  onDownload: (config: unknown) => void | Promise<void>
}

export function ConfigSyncDialog({ config, dirty, onClose, onDownload }: ConfigSyncDialogProps) {
  const { t } = useTranslation(['profiles', 'common'])
  const [options, setOptions] = useState<SyncOptions>(loadSyncOptions)
  const [working, setWorking] = useState<'upload' | 'download' | 'qr' | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [qr, setQr] = useState(false)
  const [includeToken, setIncludeToken] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)

  const update = (patch: Partial<SyncOptions>) => {
    setOptions((current) => ({
      ...current, ...patch, ...(patch.token === undefined ? {} : { gistId: undefined }),
    }))
    if (patch.token !== undefined) {
      setQr(false)
      setIncludeToken(false)
    }
    setError(null)
    setNotice(null)
  }

  const run = async (action: 'upload' | 'download' | 'qr') => {
    const token = options.token.trim()
    if (!token) {
      setError(t('sync.errors.tokenRequired'))
      return
    }
    // Re-discover the Gist when the token changes.
    let saved: SyncOptions = { ...options, token }
    if (token !== loadSyncOptions().token) delete saved.gistId
    saveSyncOptions(saved)
    const store = gistStore(token, saved.gistId, (gistId) => {
      saved = { ...saved, gistId }
      saveSyncOptions(saved)
      setOptions(saved)
    })
    setWorking(action)
    setError(null)
    setNotice(null)
    try {
      if (action === 'upload') {
        await store.write(await pack(config, options.password))
        setNotice(t('sync.uploadedNotice'))
      } else if (action === 'qr') {
        const gistId = await store.resolve()
        if (!gistId) {
          setError(t('sync.errors.uploadFirst'))
          return
        }
        setOptions(saved)
        setQr(true)
      } else {
        const content = await store.read()
        if (content === null) {
          setError(t('sync.errors.noUploadedConfig'))
          return
        }
        await onDownload(await unpack(content, options.password))
        onClose()
      }
    } catch (reason) {
      setError(
        typeof reason === 'string'
          ? reason
          : action === 'upload'
            ? t('sync.errors.uploadFailed')
            : action === 'download'
              ? t('sync.errors.downloadFailed')
              : t('sync.errors.readGistFailed'),
      )
    } finally {
      setWorking(null)
    }
  }

  return (
    <Dialog open onOpenChange={(open) => { if (!open && !working) onClose() }}>
      <DialogContent className="space-y-4 text-[13px]">
        <div>
          <DialogTitle className="text-[15px] font-semibold">{t('sync.title')}</DialogTitle>
          <DialogDescription className="mt-1 text-muted-foreground">{t('sync.configDialogDescription')}</DialogDescription>
        </div>
        <fieldset disabled={working !== null} className="space-y-3 disabled:opacity-60">
          <Field id="sync-token" label={t('sync.githubTokenLabel')} hint={t('sync.githubTokenHint')}>
            <Input id="sync-token" type="password" value={options.token} onChange={(event) => update({ token: event.target.value })} />
          </Field>
          <Field id="sync-password" label={t('sync.syncPasswordLabel')} hint={t('sync.syncPasswordHint')}>
            <Input id="sync-password" type="password" value={options.password} onChange={(event) => update({ password: event.target.value })} />
          </Field>
          {dirty && <p className="text-xs text-muted-foreground">{t('sync.dirtyUploadHint')}</p>}
          {error && <p role="alert" className="text-destructive">{error}</p>}
          {notice && <p role="status" className="text-muted-foreground">{notice}</p>}
          {qr && options.gistId && (
            <div className="space-y-2">
              <div className="mx-auto w-fit rounded bg-white">
                <QRCodeSVG
                  value={syncSetupLink(options.gistId, includeToken ? options.token : undefined)}
                  title={t('sync.qrTitle')}
                  size={192}
                  marginSize={4}
                />
              </div>
              <label className="flex items-center justify-center gap-2">
                <input type="checkbox" checked={includeToken} onChange={(event) => setIncludeToken(event.target.checked)} />
                {t('sync.includeToken')}
              </label>
              {includeToken && <p className="text-center text-xs text-muted-foreground">{t('sync.includeTokenWarning')}</p>}
            </div>
          )}
          <div className="flex flex-wrap justify-end gap-2">
            <Button size="sm" variant="ghost" onClick={() => {
              if (qr) {
                setQr(false)
                setIncludeToken(false)
              } else {
                void run('qr')
              }
            }}>{qr ? t('sync.hideQr') : working === 'qr' ? t('sync.loadingQr') : t('sync.showQr')}</Button>
            <Button size="sm" variant="ghost" onClick={onClose}>{t('common:actions.close')}</Button>
            <Button size="sm" variant="outline" onClick={() => void run('download')}>{working === 'download' ? t('sync.downloading') : t('sync.download')}</Button>
            <Button size="sm" onClick={() => void run('upload')}>{working === 'upload' ? t('sync.uploading') : t('sync.upload')}</Button>
          </div>
        </fieldset>
      </DialogContent>
    </Dialog>
  )
}
