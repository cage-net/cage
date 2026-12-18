import { useRef, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { ProxyUriImportDialog } from '@/components/proxies/ProxyUriImportDialog'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { backend } from '@/lib/backend'
import { assertConfigDocument } from '@/lib/config-document'
import { useDesktopApp } from '@/lib/desktop-context'
import { isMacDesktop } from '@/lib/platform'
import { activeProfile, isReadOnlyProfile, nextCopyProfileName, readProfileFile } from '@/lib/profiles'
import { refreshProviderSource, resourceRef, sourceId } from '@/lib/providers'
import { collectOutboundNames } from '@/lib/proxy-share'
import { remoteAddress } from '@/lib/remote-backends'
import { ruleSnapshot } from '@/lib/rules'
import { toEngineConfig } from '@/lib/settings'
import { ConfigSyncDialog } from '../../profiles/ConfigSyncDialog'
import { ProfileSyncDialog } from '../../profiles/ProfileSyncDialog'
import { getImportMethodLabel, type ImportMethodId } from './index'

type Method = Exclude<ImportMethodId, 'provider'>

export function ImportActions({ method, imported, onImported }: {
  method: Method
  imported: boolean
  onImported: (outbound?: string) => void
}) {
  const { t } = useTranslation(['settings', 'common'])
  const app = useDesktopApp()
  const profile = activeProfile(app.profiles)
  const fileInput = useRef<HTMLInputElement>(null)
  const [dialogOpen, setDialogOpen] = useState(false)
  const [address, setAddress] = useState('')
  const [working, setWorking] = useState(false)
  const [error, setError] = useState('')
  const supportsShare = isMacDesktop && !remoteAddress
  const busy = app.busy || app.unavailable || working
  const isNodeImport = method === 'subscription' || method === 'uri'
  const blocked = busy || (isNodeImport && isReadOnlyProfile(profile))

  const run = async (action: () => Promise<void>) => {
    if (blocked) return
    setError('')
    setWorking(true)
    try {
      await action()
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : reason instanceof Error ? reason.message : t('welcome.import.errors.importFailed'))
    } finally {
      setWorking(false)
    }
  }

  const addSubscription = (event: FormEvent) => {
    event.preventDefault()
    void run(async () => {
      if (!backend || !app.status?.capabilities?.includes('providers')) throw new Error(t('welcome.import.errors.subscriptionsUnsupported'))
      const value = address.trim()
      const url = URL.canParse(value) ? new URL(value) : null
      if (!url || (url.protocol !== 'https:' && url.protocol !== 'http:') || url.username || url.password || value.includes('#')) {
        throw new Error(t('welcome.import.errors.invalidSubscriptionUrl'))
      }
      const providers = app.settings.providers ?? []
      const existing = providers.find((provider) => provider.url === value)
      const id = existing?.id ?? sourceId(url.hostname, new Set(providers.map((provider) => provider.id)))
      if (!existing) {
        const problem = await app.handleUpdateProxies({ providers: [...providers, {
          id, name: url.hostname, url: value, updateIntervalHours: 24,
        }] })
        if (problem) throw new Error(problem)
      }
      const snapshot = await refreshProviderSource(id)
      const firstNode = snapshot.resources.proxies[0]
      onImported(firstNode ? resourceRef(id, firstNode) : undefined)
    })
  }

  return (
    <div className="mt-3.5 space-y-2 text-left">
      {method === 'subscription' ? (
        <form className="flex gap-2" onSubmit={addSubscription}>
          <Input aria-label={t('welcome.import.subscriptionUrlAria')} placeholder="https://" type="url" value={address} disabled={blocked}
            onChange={(event) => { setAddress(event.target.value); setError('') }} />
          <Button type="submit" size="sm" disabled={blocked || !address.trim()}>{working ? t('common:actions.importing') : t('welcome.import.addSubscription')}</Button>
        </form>
      ) : (
        <Button type="button" size="sm" variant="outline" disabled={blocked} onClick={() => {
          if (method === 'file') fileInput.current?.click()
          else setDialogOpen(true)
        }}>{working ? t('common:actions.importing') : getImportMethodLabel(method)}</Button>
      )}
      {isNodeImport && isReadOnlyProfile(profile) && <p className="text-xs text-muted-foreground">{t('welcome.import.readOnlyNotice')}</p>}
      {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
      {imported && !error && <p role="status" className="text-xs text-muted-foreground">{method === 'sync' ? t('welcome.import.synced') : t('welcome.import.imported')}</p>}
      {method === 'file' && <input ref={fileInput} type="file" className="hidden"
        accept={supportsShare ? '.json,application/json,.cageprofile' : '.json,application/json'}
        onChange={(event) => {
          const file = event.target.files?.[0]
          event.target.value = ''
          if (!file) return
          void run(async () => {
            const { name, config } = await readProfileFile(file, toEngineConfig(app.settings), supportsShare)
            if (app.profiles) {
              const profiles = app.profiles.profiles
              const uniqueName = profiles.some((item) => item.name.trim() === name) ? nextCopyProfileName(name, profiles) : name
              await app.manageProfile({ operation: 'create', name: uniqueName, config, activate: true })
            } else {
              const problem = await app.handleApplyConfig(config)
              if (problem) throw new Error(problem)
            }
            onImported()
          })
        }} />}
      {method === 'uri' && <ProxyUriImportDialog open={dialogOpen} busy={blocked}
        existingNames={collectOutboundNames(app.settings)}
        onClose={() => setDialogOpen(false)}
        onImport={async (proxies) => {
          const problem = await app.handleUpdateProxies({ proxies: [...app.settings.proxies, ...proxies] })
          if (!problem) onImported(proxies[0]?.name)
          return problem
        }} />}
      {method === 'sync' && dialogOpen && (profile ? (
        <ProfileSyncDialog key={profile.id} profile={profile}
          dirty={app.appliedRules !== undefined && app.appliedRules !== ruleSnapshot(app.settings)}
          onClose={() => setDialogOpen(false)}
          onUnbind={async () => { await app.manageProfile({ operation: 'unbind', id: profile.id }) }}
          onSync={async (intent, setup, revision) => {
            const conflict = await app.syncProfile(profile.id, intent, setup, revision)
            if (intent === 'download' && !conflict) onImported()
            return conflict
          }} />
      ) : (
        <ConfigSyncDialog config={toEngineConfig(app.settings)} dirty={false} onClose={() => setDialogOpen(false)}
          onDownload={async (config) => {
            assertConfigDocument(config)
            const problem = await app.handleApplyConfig(config)
            if (problem) throw problem
            onImported()
          }} />
      ))}
    </div>
  )
}
