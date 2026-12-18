import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { QRCodeSVG } from 'qrcode.react'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/common/Field'
import { loadSyncOptions, syncSetupLink } from '@/lib/cloud-sync'
import { profileCredentials, type SyncConflict, type SyncIntent, type SyncSetup, type SyncTarget, type LocalProfile } from '@/lib/profiles'

interface Props {
  profile: LocalProfile
  dirty: boolean
  onSync: (intent: SyncIntent, setup: SyncSetup, confirmedRemoteRevision?: string) => Promise<SyncConflict | void>
  onUnbind: () => Promise<void>
  onClose: () => void
}

export function ProfileSyncDialog({ profile, dirty, onSync, onUnbind, onClose }: Props) {
  const { t } = useTranslation(['profiles', 'common'])
  const [setup, setSetup] = useState<SyncSetup>({ address: '', token: '', password: '' })
  const [loading, setLoading] = useState(true)
  const [working, setWorking] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [showCode, setShowCode] = useState(false)
  const [conflict, setConflict] = useState<SyncConflict>()
  const binding = profile.sync
  const target = binding?.target ?? setup.target
  const provider = target?.provider ?? 'gist'
  const gistId = target?.provider === 'gist' ? target.gistId : undefined
  const remoteName = provider === 'gist' ? 'GitHub Gist' : provider === 'webDav' ? 'WebDAV' : 'S3'
  const hasAddress = provider === 'gist'
    ? !!(gistId || setup.address.trim())
    : target?.provider === 'webDav' ? !!target.fileUrl.trim()
      : target?.provider === 'objectStorage' && !!(target.endpoint.trim() && target.bucket.trim() && target.key && target.region.trim())
  const hasCredentials = provider === 'webDav' || (!!setup.token.trim() && (provider === 'gist' || !!setup.username?.trim()))

  useEffect(() => {
    let current = true
    void profileCredentials(profile.id).then((saved) => {
      if (!current) return
      const legacy = loadSyncOptions()
      setSetup({ address: legacy.gistId ?? '', token: legacy.token, password: legacy.password, ...saved })
    }).catch(() => {
      if (current) setError(t('sync.errors.readCredentialsFailed'))
    }).finally(() => {
      if (current) setLoading(false)
    })
    return () => { current = false }
  }, [profile.id, t])

  const selectProvider = (next: string) => {
    const target: SyncTarget | undefined = next === 'webDav' ? { provider: 'webDav', fileUrl: '' }
      : next === 'objectStorage' ? { provider: 'objectStorage', endpoint: '', bucket: '', key: '', region: 'us-east-1' }
        : undefined
    setSetup({ address: '', token: '', password: '', target })
    setShowCode(false)
    setConflict(undefined)
  }

  const run = async (action: () => Promise<SyncConflict | void>, success: string) => {
    setWorking(true)
    setError('')
    setMessage('')
    try {
      const next = await action()
      setConflict(next || undefined)
      if (!next) setMessage(success)
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : t('sync.errors.syncFailed'))
    } finally {
      setWorking(false)
    }
  }

  return (
    <Dialog open onOpenChange={(open) => { if (!open && !working) onClose() }}>
      <DialogContent className="space-y-3 text-[13px]">
        <DialogTitle>{t('sync.title')}</DialogTitle>
        <DialogDescription>{profile.name} · {remoteName}</DialogDescription>
        <fieldset disabled={loading || working} className="space-y-3">
          <Field id="profile-sync-provider" label={t('sync.serviceLabel')}>
            <select id="profile-sync-provider" className="w-full rounded-md border bg-background p-2" value={provider}
              disabled={!!binding} onChange={(event) => selectProvider(event.target.value)}>
              <option value="gist">GitHub Gist</option><option value="webDav">WebDAV</option><option value="objectStorage">S3</option>
            </select>
          </Field>
          {provider === 'gist' && (
            <Field id="profile-gist-address" label={t('sync.gistAddressLabel')} hint={gistId ? undefined : t('sync.gistAddressHint')}>
              <Input id="profile-gist-address" value={gistId ? `https://gist.github.com/${gistId}` : setup.address}
                readOnly={!!binding} onChange={(event) => setSetup({ ...setup, address: event.target.value })} />
            </Field>
          )}
          {target?.provider === 'webDav' && (
            <Field id="profile-webdav-url" label={t('sync.webDavUrlLabel')}>
              <Input id="profile-webdav-url" value={target.fileUrl} readOnly={!!binding} onChange={(event) => {
                setSetup({ ...setup, target: { ...target, fileUrl: event.target.value } })
              }} />
            </Field>
          )}
          {target?.provider === 'objectStorage' && (
            <div className="grid grid-cols-2 gap-2">
              {([
                ['endpoint', t('sync.s3EndpointLabel')],
                ['region', t('sync.s3RegionLabel')],
                ['bucket', t('sync.s3BucketLabel')],
                ['key', t('sync.s3KeyLabel')],
              ] as const).map(([key, label]) => (
                <Field key={key} id={`profile-s3-${key}`} label={label}>
                  <Input id={`profile-s3-${key}`} value={target[key]} readOnly={!!binding} onChange={(event) => {
                    setSetup({ ...setup, target: { ...target, [key]: event.target.value } })
                  }} />
                </Field>
              ))}
            </div>
          )}
          {provider !== 'gist' && (
            <Field id="profile-sync-user" label={provider === 'webDav' ? t('sync.usernameLabel') : t('sync.accessKeyIdLabel')}>
              <Input id="profile-sync-user" value={setup.username ?? ''} onChange={(event) => setSetup({ ...setup, username: event.target.value })} />
            </Field>
          )}
          <Field id="profile-gist-token" label={provider === 'gist' ? t('sync.githubTokenLabel') : provider === 'webDav' ? t('sync.webDavPasswordLabel') : t('sync.secretAccessKeyLabel')}>
            <Input id="profile-gist-token" type="password" value={setup.token} onChange={(event) => setSetup({ ...setup, token: event.target.value })} />
          </Field>
          {provider === 'objectStorage' && (
            <Field id="profile-session-token" label={t('sync.sessionTokenLabel')}>
              <Input id="profile-session-token" type="password" value={setup.sessionToken ?? ''} onChange={(event) => setSetup({ ...setup, sessionToken: event.target.value })} />
            </Field>
          )}
          <Field id="profile-gist-password" label={t('sync.syncPasswordLabel')} hint={t('sync.syncPasswordShortHint')}>
            <Input id="profile-gist-password" type="password" value={setup.password} onChange={(event) => setSetup({ ...setup, password: event.target.value })} />
          </Field>
          {binding?.access.mode === 'readOnly' && <p role="status">{t('sync.readOnlyNotice')}</p>}
          {binding?.access.pendingUploadRevision !== undefined && <p role="status">{t('sync.pendingUploadNotice')}</p>}
          {conflict && (
            <div className="space-y-2 rounded-md border p-2">
              <p role="alert">{t('sync.conflict.message')}</p>
              <details>
                <summary>{t('sync.conflict.inspect')}</summary>
                <div className="grid grid-cols-2 gap-2">
                  {([
                    { id: 'local', title: t('sync.conflict.localTitle'), config: profile.config },
                    { id: 'remote', title: t('sync.conflict.remoteTitle'), config: conflict.config },
                  ] as const).map((entry) => (
                    <section key={entry.id}>
                      <h3>{entry.title}</h3>
                      <pre className="max-h-44 overflow-auto text-xs">{JSON.stringify(entry.config, null, 2)}</pre>
                    </section>
                  ))}
                </div>
              </details>
              {conflict.writable && <Button size="sm" variant="outline" disabled={dirty} onClick={() => {
                if (window.confirm(t('sync.confirmOverwriteCloud'))) {
                  void run(() => onSync('upload', { ...setup, target: conflict.target }, conflict.remoteRevision), t('sync.uploadedLocalNotice'))
                }
              }}>{t('sync.conflict.keepLocalUpload')}</Button>}
            </div>
          )}
          {showCode && gistId && <QRCodeSVG value={syncSetupLink(gistId)} title={t('sync.qrTitle')} size={160} marginSize={4} />}
          <div className="flex flex-wrap justify-end gap-2">
            {gistId && <Button size="sm" variant="ghost" onClick={() => setShowCode(!showCode)}>{showCode ? t('sync.hideQr') : t('sync.showQr')}</Button>}
            {binding && <Button size="sm" variant="ghost" disabled={dirty} onClick={() => void run(onUnbind, t('sync.unboundNotice'))}>{t('sync.unbind')}</Button>}
            <Button size="sm" variant="outline" disabled={dirty || !hasCredentials || !hasAddress} onClick={() => {
              if (window.confirm(t('sync.confirmDownload'))) void run(() => onSync('download', setup), t('sync.downloadedNotice'))
            }}>{t('sync.download')}</Button>
            <Button size="sm" disabled={dirty || !hasCredentials || (provider !== 'gist' && !hasAddress) || binding?.access.mode === 'readOnly'}
              onClick={() => void run(() => onSync('upload', setup), t('sync.syncedNotice'))}>
              {provider === 'gist' && !hasAddress ? t('sync.createGist') : t('sync.upload')}
            </Button>
          </div>
        </fieldset>
        {dirty && <p role="status">{t('sync.dirtySaveFirst')}</p>}
        {message && <p role="status">{message}</p>}
        {error && <p role="alert" className="text-destructive">{error}</p>}
      </DialogContent>
    </Dialog>
  )
}
