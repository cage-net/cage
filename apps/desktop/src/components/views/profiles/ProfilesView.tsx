import { useEffect, useRef, useState, type ChangeEvent, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import {
  Check,
  Cloud,
  Copy,
  Download,
  FileCode,
  Loader2,
  MoreHorizontal,
  Pencil,
  Plus,
  Share,
  Trash2,
  Upload,
} from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/common/Field'
import { PageActions } from '@/components/layout/PageActions'
import { PageTabs } from '@/components/layout/PageTabs'
import { useRouteTab } from '@/hooks/use-route-tab'
import { ConfigView } from '../ConfigView'
import { ProfileShareDialog } from './ProfileShareDialog'
import { ProfileSyncDialog } from './ProfileSyncDialog'
import {
  activeProfile,
  isReadOnlyProfile,
  nextCopyProfileName,
  readProfileFile,
  type LocalProfile,
  type LocalProfiles,
  type ProfileCommand,
  type SyncConflict,
  type SyncIntent,
  type SyncSetup,
  type SyncTarget,
} from '@/lib/profiles'
import { isMacDesktop } from '@/lib/platform'
import { remoteAddress } from '@/lib/remote-backends'
import { initialSettings, toEngineConfig } from '@/lib/settings'
import type { Settings } from '@/types'
import type { ConfigDocument } from '@/lib/config-v1.generated'

interface ProfilesViewProps {
  config: Settings
  isProxyRunning: boolean
  hasPendingRuleDraft: boolean
  profiles?: LocalProfiles
  busy: boolean
  onApplyConfig: (nextConfig: ConfigDocument) => Promise<string | null>
  onProfileCommand: (command: ProfileCommand) => Promise<LocalProfiles | undefined>
  onDuplicateAndActivate: (profile: LocalProfile, name?: string) => Promise<void>
  onProfileSync: (
    id: string,
    intent: SyncIntent,
    setup: SyncSetup,
    confirmedRemoteRevision?: string,
  ) => Promise<SyncConflict | void>
}

type ProfilesTab = 'list' | 'json'

type ModalState =
  | { kind: 'create'; name: string; source: 'blank' | 'current'; activate: boolean }
  | { kind: 'rename'; profile: LocalProfile; name: string }
  | { kind: 'duplicate'; profile: LocalProfile; name: string }
  | { kind: 'delete'; profile: LocalProfile }

type ReceivedProfile = { id: number; content: { Ok: string } | { Err: string } }

const supportsProfileShare = isMacDesktop && !remoteAddress
const profileExtension = '.cageprofile'

function syncProviderLabel(target: SyncTarget): string {
  switch (target.provider) {
    case 'gist':
      return 'GitHub Gist'
    case 'webDav':
      return 'WebDAV'
    case 'objectStorage':
      return 'S3'
  }
}

export function ProfilesView({
  config,
  isProxyRunning,
  hasPendingRuleDraft,
  profiles,
  busy,
  onApplyConfig,
  onProfileCommand,
  onDuplicateAndActivate,
  onProfileSync,
}: ProfilesViewProps) {
  const { t } = useTranslation(['profiles', 'common'])
  const [tab, setTab] = useRouteTab<ProfilesTab>('list')
  const [modal, setModal] = useState<ModalState | null>(null)
  const [syncProfileId, setSyncProfileId] = useState<string | null>(null)
  const [workingId, setWorkingId] = useState<string | null>(null)
  const [submitting, setSubmitting] = useState(false)
  const [error, setError] = useState('')
  const [modalError, setModalError] = useState('')
  const [received, setReceived] = useState<ReceivedProfile | null>(null)
  const [incomingJson, setIncomingJson] = useState<string | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)

  const profileTabs: { value: ProfilesTab; label: string }[] = [
    { value: 'list', label: t('tabs.list') },
    { value: 'json', label: t('tabs.json') },
  ]

  const summarizeProfile = (profile: LocalProfile): string => {
    const { config: profileConfig } = profile
    const parts: string[] = []
    const proxies = profileConfig.proxies?.length ?? 0
    const groups = profileConfig.groups?.length ?? 0
    const providers = profileConfig.provider?.sources?.length ?? 0
    const rules = (profileConfig.rules ?? []).filter(rule => typeof rule === "string" ? !!rule.trim() && !rule.trimStart().startsWith("#") : rule.enabled !== false).length

    if (proxies > 0) parts.push(t('list.summary.proxies', { count: proxies }))
    if (groups > 0) parts.push(t('list.summary.groups', { count: groups }))
    if (providers > 0) parts.push(t('list.summary.providers', { count: providers }))
    if (rules > 0) parts.push(t('list.summary.rules', { count: rules }))

    return parts.length > 0 ? parts.join(' · ') : t('list.blankSummary')
  }

  const current = activeProfile(profiles)
  const syncTarget = syncProfileId
    ? profiles?.profiles.find((entry) => entry.id === syncProfileId) ?? null
    : null
  const disabled = busy || submitting || workingId !== null
  const effectiveTab: ProfilesTab = profiles ? tab : 'json'

  useEffect(() => {
    if (!supportsProfileShare) return
    let active = true
    const refresh = () => {
      void invoke<ReceivedProfile | null>('pending_profile_share').then((pending) => {
        if (active) setReceived(pending)
      }).catch(() => {})
    }
    const stop = listen('profile-share-received', refresh)
    void stop.then(refresh).catch(() => {})
    return () => {
      active = false
      void stop.then((unlisten) => unlisten()).catch(() => {})
    }
  }, [])

  const dismissReceived = async (id: number) => {
    await invoke('dismiss_profile_share', { id })
    setReceived(await invoke<ReceivedProfile | null>('pending_profile_share'))
  }

  useEffect(() => {
    if (!received || !('Err' in received.content)) return
    let active = true
    const message = received.content.Err
    void invoke('dismiss_profile_share', { id: received.id })
      .then(() => invoke<ReceivedProfile | null>('pending_profile_share'))
      .then((next) => {
        if (!active) return
        setReceived(next)
        setError(message)
      })
      .catch(() => {
        if (active) setError(message)
      })
    return () => { active = false }
  }, [received])

  const pendingShare = received && 'Ok' in received.content ? received.content.Ok : null

  const openCreate = () => {
    setError('')
    setModalError('')
    setModal({ kind: 'create', name: '', source: 'blank', activate: true })
  }

  const openRename = (profile: LocalProfile) => {
    setError('')
    setModalError('')
    setModal({ kind: 'rename', profile, name: profile.name })
  }

  const openDuplicate = (profile: LocalProfile) => {
    setError('')
    setModalError('')
    setModal({
      kind: 'duplicate',
      profile,
      name: nextCopyProfileName(profile.name, profiles?.profiles ?? []),
    })
  }

  const openDelete = (profile: LocalProfile) => {
    setError('')
    setModalError('')
    setModal({ kind: 'delete', profile })
  }

  const handleActivate = async (profile: LocalProfile) => {
    if (disabled || profile.id === current?.id) return
    setError('')
    setWorkingId(profile.id)
    try {
      await onProfileCommand({
        operation: 'activate',
        id: profile.id,
        expected: profile.revision,
      })
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : t('errors.switchFailed'))
    } finally {
      setWorkingId(null)
    }
  }

  const handleDuplicateLocal = async (profile: LocalProfile) => {
    if (disabled) return
    setError('')
    setWorkingId(profile.id)
    try {
      await onDuplicateAndActivate(profile)
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : t('errors.duplicateFailed'))
    } finally {
      setWorkingId(null)
    }
  }

  const handleShare = async (profile: LocalProfile) => {
    if (disabled) return
    setError('')
    setWorkingId(profile.id)
    try {
      await invoke('share_profile_airdrop', {
        config: profile.config,
      })
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : t('errors.shareFailed'))
    } finally {
      setWorkingId(null)
    }
  }

  const handleExport = (profile: LocalProfile) => {
    try {
      const content = JSON.stringify(profile.config, null, 2)
      const blob = new Blob([content], { type: 'application/json;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = `${profile.name.replace(/[\\/:*?"<>|]/g, '_') || 'config'}.json`
      anchor.click()
      URL.revokeObjectURL(url)
    } catch {
      setError(t('errors.exportFailed'))
    }
  }

  const handleImportFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    if (!file || !profiles) return
    event.target.value = ''
    setError('')
    setSubmitting(true)
    try {
      const { name: rawName, config: imported } = await readProfileFile(file, toEngineConfig(config), supportsProfileShare)
      const name = profiles.profiles.some((p) => p.name.trim() === rawName)
        ? nextCopyProfileName(rawName, profiles.profiles)
        : rawName
      await onProfileCommand({ operation: 'create', name, config: imported, activate: true })
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : reason instanceof Error ? reason.message : t('errors.importFailed'))
    } finally {
      setSubmitting(false)
    }
  }

  const handleModalSubmit = async (event: FormEvent) => {
    event.preventDefault()
    if (!modal || disabled) return

    setModalError('')
    setSubmitting(true)
    try {
      if (modal.kind === 'create') {
        const trimmed = modal.name.trim()
        if (!trimmed) return
        if (modal.source === 'current' && current) {
          if (modal.activate) {
            await onDuplicateAndActivate(current, trimmed)
          } else {
            await onProfileCommand({ operation: 'duplicate', id: current.id, name: trimmed })
          }
        } else {
          await onProfileCommand({
            operation: 'create',
            name: trimmed,
            config: toEngineConfig(initialSettings(false)),
            activate: modal.activate,
          })
        }
      } else if (modal.kind === 'rename') {
        const trimmed = modal.name.trim()
        if (!trimmed) return
        if (trimmed !== modal.profile.name) {
          await onProfileCommand({ operation: 'rename', id: modal.profile.id, name: trimmed })
        }
      } else if (modal.kind === 'duplicate') {
        const trimmed = modal.name.trim()
        if (!trimmed) return
        await onProfileCommand({ operation: 'duplicate', id: modal.profile.id, name: trimmed })
      } else if (modal.kind === 'delete') {
        await onProfileCommand({ operation: 'delete', id: modal.profile.id })
      }
      setModal(null)
    } catch (reason) {
      setModalError(typeof reason === 'string' ? reason : t('errors.updateFailed'))
    } finally {
      setSubmitting(false)
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      {profiles && (
        <PageTabs label={t('tabs.ariaLabel')} value={effectiveTab} options={profileTabs} onChange={setTab} />
      )}

      {!busy && pendingShare !== null && (
        <ProfileShareDialog
          key={received?.id}
          dirty={hasPendingRuleDraft}
          onClose={() => {
            if (received) void dismissReceived(received.id).catch(() => setError(t('errors.dismissPackageFailed')))
          }}
          onImportProfile={profiles ? async () => {
            const decoded = await invoke<ConfigDocument>('decode_profile_share', {
              file: pendingShare,
              current: toEngineConfig(config),
            })
            const name = nextCopyProfileName(t('share.defaultProfileName'), profiles.profiles, '')
            await onProfileCommand({
              operation: 'create',
              name,
              config: decoded,
              activate: true,
            })
          } : undefined}
          onPreview={async () => {
            const decoded = await invoke<ConfigDocument>('decode_profile_share', {
              file: pendingShare,
              current: toEngineConfig(config),
            })
            setIncomingJson(JSON.stringify(decoded, null, 2))
            if (profiles) setTab('json')
          }}
        />
      )}

      {effectiveTab === 'json' ? (
        <div className="flex min-h-0 flex-1 flex-col">
          <ConfigView
            config={config}
            isProxyRunning={isProxyRunning}
            busy={busy}
            onApply={onApplyConfig}
            profiles={profiles}
            onProfileCommand={onProfileCommand}
            onProfileSync={onProfileSync}
            incomingText={incomingJson}
            onConsumeIncomingText={() => setIncomingJson(null)}
            listenShareInbox={false}
          />
        </div>
      ) : (
        <div className="min-h-0 flex-1 overflow-y-auto px-6 pt-3 pb-6">
          <div className="space-y-5">
            <input
              ref={fileInputRef}
              type="file"
              accept={supportsProfileShare ? `.json,application/json,${profileExtension}` : '.json,application/json'}
              className="hidden"
              onChange={(event) => void handleImportFile(event)}
            />

            <PageActions>
              <div className="flex items-center gap-2">
                <Button size="sm" variant="outline" disabled={disabled} onClick={() => fileInputRef.current?.click()}>
                  <Upload data-icon="inline-start" />
                  {t('actions.importProfile')}
                </Button>
                <Button size="sm" disabled={disabled} onClick={openCreate}>
                  <Plus data-icon="inline-start" />
                  {t('actions.newProfile')}
                </Button>
              </div>
            </PageActions>

            <div className="space-y-1">
              <h3 className="text-[13px] font-semibold">
                {t('list.title')}
                <span className="ml-2 font-normal text-muted-foreground">
                  {profiles?.profiles.length ?? 0}
                </span>
              </h3>
              <p className="text-xs text-muted-foreground">
                {t('list.description')}
              </p>
            </div>

            {error && (
              <p
                role="alert"
                className="rounded-lg bg-destructive/10 px-3 py-2 text-[13px] text-destructive"
              >
                {error}
              </p>
            )}

            {!profiles || profiles.profiles.length === 0 ? (
              <div className="rounded-xl border border-border bg-card py-10 text-center text-[13px] text-muted-foreground">
                {t('list.empty')}
              </div>
            ) : (
              <ul className="space-y-2.5">
                {profiles.profiles.map((profile) => {
                  const isActive = profile.id === current?.id
                  const isSwitching = workingId === profile.id
                  const sync = profile.sync
                  const hasPendingUpload = sync?.access.pendingUploadRevision !== undefined
                  const isReadOnly = isReadOnlyProfile(profile)

                  return (
                    <li
                      key={profile.id}
                      className={`group flex items-center gap-3 rounded-xl border px-4 py-3 transition-colors ${
                        isActive
                          ? 'border-brand/40 bg-brand/[0.04]'
                          : 'border-border bg-card hover:border-foreground/15'
                      }`}
                    >
                      <button
                        type="button"
                        disabled={disabled || isActive}
                        aria-label={isActive ? t('list.activeAria', { name: profile.name }) : t('list.switchAria', { name: profile.name })}
                        onClick={() => void handleActivate(profile)}
                        className={`flex min-w-0 flex-1 items-center gap-3 rounded-md text-left outline-none focus-visible:ring-1 focus-visible:ring-brand ${
                          isActive ? 'cursor-default' : 'cursor-pointer disabled:cursor-not-allowed'
                        }`}
                      >
                        <span
                          className={`flex size-5 shrink-0 items-center justify-center rounded-full border transition-colors ${
                            isActive
                              ? 'border-brand bg-brand text-white'
                              : 'border-muted-foreground/35 bg-transparent text-transparent group-hover:border-muted-foreground/60'
                          }`}
                          aria-hidden="true"
                        >
                          {isSwitching ? (
                            <Loader2 className="size-3 animate-spin text-muted-foreground" />
                          ) : (
                            <Check className="size-3" strokeWidth={2.5} />
                          )}
                        </span>

                        <div className="min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <span className="truncate text-[14px] font-medium text-foreground">
                              {profile.name}
                            </span>
                            {isActive && (
                              <Badge
                                variant="secondary"
                                className="bg-brand/12 text-brand hover:bg-brand/12"
                              >
                                {t('list.active')}
                              </Badge>
                            )}
                            {sync && (
                              <Badge variant="outline" className="gap-1 font-normal text-muted-foreground">
                                <Cloud className="size-3" />
                                {syncProviderLabel(sync.target)}
                                {isReadOnly ? ` · ${t('common:labels.readOnly')}` : hasPendingUpload ? ` · ${t('list.pendingSync')}` : ''}
                              </Badge>
                            )}
                          </div>
                          <p className="mt-0.5 truncate text-xs text-muted-foreground">
                            {summarizeProfile(profile)}
                          </p>
                        </div>
                      </button>

                      <div className="flex shrink-0 items-center gap-1">
                        {isActive && isReadOnly && (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={disabled}
                            onClick={() => void handleDuplicateLocal(profile)}
                          >
                            {t('actions.duplicateLocal')}
                          </Button>
                        )}

                        {!isActive && (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            disabled={disabled}
                            onClick={() => void handleActivate(profile)}
                          >
                            {isSwitching ? t('actions.switching') : t('actions.switch')}
                          </Button>
                        )}

                        <Button
                          type="button"
                          size="icon-sm"
                          variant="ghost"
                          aria-label={t('list.syncAria', { name: profile.name })}
                          title={t('list.cloudSync')}
                          disabled={disabled}
                          onClick={() => setSyncProfileId(profile.id)}
                        >
                          <Cloud />
                        </Button>

                        <DropdownMenu>
                          <DropdownMenuTrigger
                            render={
                              <Button
                                type="button"
                                size="icon-sm"
                                variant="ghost"
                                aria-label={t('list.moreAria', { name: profile.name })}
                                title={t('list.moreTitle')}
                                disabled={disabled}
                              >
                                <MoreHorizontal />
                              </Button>
                            }
                          />
                          <DropdownMenuContent align="end" className="w-40">
                            {isActive && (
                              <DropdownMenuItem onClick={() => setTab('json')}>
                                <FileCode />
                                {t('actions.editJson')}
                              </DropdownMenuItem>
                            )}
                            <DropdownMenuItem onClick={() => openRename(profile)}>
                              <Pencil />
                              {t('actions.rename')}
                            </DropdownMenuItem>
                            <DropdownMenuItem onClick={() => openDuplicate(profile)}>
                              <Copy />
                              {t('actions.duplicate')}
                            </DropdownMenuItem>
                            <DropdownMenuItem onClick={() => handleExport(profile)}>
                              <Download />
                              {t('actions.exportJson')}
                            </DropdownMenuItem>
                            <DropdownMenuItem onClick={() => setSyncProfileId(profile.id)}>
                              <Cloud />
                              {t('list.cloudSync')}
                            </DropdownMenuItem>
                            {supportsProfileShare && (
                              <DropdownMenuItem onClick={() => void handleShare(profile)}>
                                <Share />
                                {t('actions.share')}
                              </DropdownMenuItem>
                            )}
                            <DropdownMenuSeparator />
                            <DropdownMenuItem
                              variant="destructive"
                              disabled={isActive}
                              onClick={() => openDelete(profile)}
                            >
                              <Trash2 />
                              {t('common:actions.delete')}
                            </DropdownMenuItem>
                          </DropdownMenuContent>
                        </DropdownMenu>
                      </div>
                    </li>
                  )
                })}
              </ul>
            )}
          </div>
        </div>
      )}

      {syncTarget && (
        <ProfileSyncDialog
          key={syncTarget.id}
          profile={syncTarget}
          dirty={syncTarget.id === current?.id && hasPendingRuleDraft}
          onSync={(intent, setup, revision) => onProfileSync(syncTarget.id, intent, setup, revision)}
          onUnbind={async () => { await onProfileCommand({ operation: 'unbind', id: syncTarget.id }) }}
          onClose={() => setSyncProfileId(null)}
        />
      )}

      <Dialog
        open={modal !== null}
        onOpenChange={(open) => {
          if (!open && !submitting) {
            setModal(null)
            setModalError('')
          }
        }}
      >
        {modal && (
          <DialogContent className="space-y-4 text-[13px]">
            {modal.kind === 'delete' ? (
              <form onSubmit={(event) => void handleModalSubmit(event)} className="space-y-4">
                <div>
                  <DialogTitle className="text-[15px] font-semibold">{t('modal.deleteTitle')}</DialogTitle>
                  <DialogDescription className="mt-1 text-muted-foreground">
                    {t('modal.deleteDescription', { name: modal.profile.name })}
                  </DialogDescription>
                </div>
                {modalError && (
                  <p role="alert" className="rounded-lg bg-destructive/10 px-3 py-2 text-destructive">
                    {modalError}
                  </p>
                )}
                <div className="flex justify-end gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={submitting}
                    onClick={() => setModal(null)}
                  >
                    {t('common:actions.cancel')}
                  </Button>
                  <Button type="submit" size="sm" variant="destructive" disabled={submitting}>
                    {submitting ? t('common:actions.deleting') : t('common:actions.delete')}
                  </Button>
                </div>
              </form>
            ) : (
              <form onSubmit={(event) => void handleModalSubmit(event)} className="space-y-4">
                <div>
                  <DialogTitle className="text-[15px] font-semibold">
                    {modal.kind === 'create'
                      ? t('modal.createTitle')
                      : modal.kind === 'rename'
                        ? t('modal.renameTitle')
                        : t('modal.duplicateTitle')}
                  </DialogTitle>
                  <DialogDescription className="mt-1 text-muted-foreground">
                    {modal.kind === 'create'
                      ? t('modal.createDescription')
                      : modal.kind === 'rename'
                        ? t('modal.renameDescription', { name: modal.profile.name })
                        : t('modal.duplicateDescription', { name: modal.profile.name })}
                  </DialogDescription>
                </div>

                <fieldset disabled={submitting} className="space-y-3 disabled:opacity-60">
                  <Field id="profile-name-input" label={t('modal.nameLabel')}>
                    <Input
                      id="profile-name-input"
                      autoFocus
                      maxLength={100}
                      placeholder={t('modal.namePlaceholder')}
                      value={modal.name}
                      onChange={(event) =>
                        setModal({ ...modal, name: event.target.value })
                      }
                    />
                  </Field>

                  {modal.kind === 'create' && current && (
                    <div className="space-y-1.5">
                      <span className="text-xs font-medium text-foreground">{t('modal.initialContent')}</span>
                      <div className="grid grid-cols-2 gap-2">
                        {(
                          [
                            ['blank', t('modal.blankOption'), t('modal.blankOptionDesc')],
                            ['current', t('modal.currentOption'), t('modal.currentOptionDesc', { name: current.name })],
                          ] as const
                        ).map(([value, title, desc]) => {
                          const selected = modal.source === value
                          return (
                            <button
                              key={value}
                              type="button"
                              onClick={() => setModal({ ...modal, source: value })}
                              className={`cursor-pointer rounded-lg border px-3 py-2 text-left transition-colors ${
                                selected
                                  ? 'border-brand bg-brand/[0.06]'
                                  : 'border-border bg-card hover:border-foreground/20'
                              }`}
                            >
                              <div className="text-[13px] font-medium text-foreground">{title}</div>
                              <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
                                {desc}
                              </div>
                            </button>
                          )
                        })}
                      </div>
                    </div>
                  )}

                  {modal.kind === 'create' && (
                    <label className="flex cursor-pointer items-center gap-2 pt-0.5 text-xs text-foreground">
                      <input
                        type="checkbox"
                        checked={modal.activate}
                        onChange={(event) => setModal({ ...modal, activate: event.target.checked })}
                      />
                      {t('modal.activateAfterCreate')}
                    </label>
                  )}
                </fieldset>

                {modalError && (
                  <p role="alert" className="rounded-lg bg-destructive/10 px-3 py-2 text-destructive">
                    {modalError}
                  </p>
                )}

                <div className="flex justify-end gap-2">
                  <Button
                    type="button"
                    size="sm"
                    variant="ghost"
                    disabled={submitting}
                    onClick={() => setModal(null)}
                  >
                    {t('common:actions.cancel')}
                  </Button>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={submitting || !modal.name.trim()}
                  >
                    {submitting
                      ? t('actions.processing')
                      : modal.kind === 'create'
                        ? t('actions.create')
                        : modal.kind === 'rename'
                          ? t('common:actions.save')
                          : t('actions.createCopy')}
                  </Button>
                </div>
              </form>
            )}
          </DialogContent>
        )}
      </Dialog>
    </div>
  )
}
