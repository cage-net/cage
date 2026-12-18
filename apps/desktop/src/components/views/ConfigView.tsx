import { useState, useRef, useEffect, type ChangeEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Cloud, Copy, Download, Share, Upload } from 'lucide-react'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import type { ConfigDocument } from '@/lib/config-v1.generated'
import type { Settings } from '@/types'
import { Button } from '@/components/ui/button'
import { PageActions } from '@/components/layout/PageActions'
import { useCopy } from '@/hooks/use-copy'
import { backend } from '@/lib/backend'
import { CodeEditor } from '@/components/common/CodeEditor'
import { ConfigSyncDialog } from './profiles/ConfigSyncDialog'
import { ProfileShareDialog } from './profiles/ProfileShareDialog'
import { ProfileSyncDialog } from './profiles/ProfileSyncDialog'
import { activeProfile, type LocalProfiles, type ProfileCommand, type SyncConflict, type SyncIntent, type SyncSetup } from '@/lib/profiles'
import { isMacDesktop } from '@/lib/platform'
import { remoteAddress } from '@/lib/remote-backends'
import { toEngineConfig } from '@/lib/settings'

interface ConfigViewProps {
  config: Settings
  isProxyRunning: boolean
  busy: boolean
  onApply: (nextConfig: ConfigDocument) => Promise<string | null>
  profiles?: LocalProfiles
  onProfileCommand: (command: ProfileCommand) => Promise<LocalProfiles | undefined>
  onProfileSync: (id: string, intent: SyncIntent, setup: SyncSetup, confirmedRemoteRevision?: string) => Promise<SyncConflict | void>
  incomingText?: string | null
  onConsumeIncomingText?: () => void
  listenShareInbox?: boolean
}

const formatJson = (value: unknown): string => JSON.stringify(value, null, 2)
const supportsProfileShare = isMacDesktop && !remoteAddress
const profileExtension = '.cageprofile'

type ReceivedProfile = { id: number; content: { Ok: string } | { Err: string } }

export function ConfigView({
  config,
  isProxyRunning,
  busy,
  onApply,
  profiles,
  onProfileCommand,
  onProfileSync,
  incomingText,
  onConsumeIncomingText,
  listenShareInbox = true,
}: ConfigViewProps) {
  const { t } = useTranslation(['profiles', 'common'])
  const [warningResult, setWarningResult] = useState<{ config: string; warnings: string[] } | null>(null)
  const canonicalConfig = formatJson(toEngineConfig(config))
  const [prevCanonical, setPrevCanonical] = useState(canonicalConfig)
  const [text, setText] = useState(canonicalConfig)
  const [error, setError] = useState<string | null>(null)
  const [successNotice, setSuccessNotice] = useState<string | null>(null)
  const { copied, copy } = useCopy()
  const [applying, setApplying] = useState(false)
  const [syncing, setSyncing] = useState(false)
  const [sharing, setSharing] = useState(false)
  const [openedFile, setOpenedFile] = useState<string | null>(null)
  const [received, setReceived] = useState<ReceivedProfile | null>(null)
  const fileInputRef = useRef<HTMLInputElement>(null)

  // Sync external config updates when the editor has no unsaved changes.
  if (canonicalConfig !== prevCanonical) {
    setPrevCanonical(canonicalConfig)
    if (text.trim() === prevCanonical.trim()) {
      setText(canonicalConfig)
    }
  }

  const isDirty = text.trim() !== canonicalConfig.trim()
  const currentProfile = activeProfile(profiles)
  const [prevIncomingText, setPrevIncomingText] = useState<string | null | undefined>(null)
  if (incomingText && incomingText !== prevIncomingText) {
    setPrevIncomingText(incomingText)
    setText(incomingText)
    setError(null)
    setSuccessNotice(isProxyRunning ? t('editor.loadedPackageApply') : t('editor.loadedPackageSave'))
  }

  useEffect(() => {
    if (incomingText) onConsumeIncomingText?.()
  }, [incomingText, onConsumeIncomingText])

  useEffect(() => {
    if (!supportsProfileShare || !listenShareInbox) return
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
  }, [listenShareInbox])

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

  const pendingFile = received && 'Ok' in received.content ? received.content.Ok : null
  const packageFile = openedFile ?? pendingFile

  // JSON parsing and basic schema validation
  let parsedConfig: ConfigDocument | null = null
  let parseError: string | null = null

  try {
    const parsed = JSON.parse(text)
    if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
      parseError = t('errors.mustBeJsonObject')
    } else {
      parsedConfig = parsed as ConfigDocument
    }
  } catch (err) {
    parseError = err instanceof Error ? err.message : t('errors.jsonSyntaxError')
  }

  const warningConfig = parsedConfig === null ? null : JSON.stringify(parsedConfig)
  const warnings = warningResult && warningResult.config === warningConfig ? warningResult.warnings : []
  useEffect(() => {
    const api = backend
    if (!api || warningConfig === null) return
    let active = true
    const timer = setTimeout(() => {
      api.configWarnings(JSON.parse(warningConfig))
        .then((next) => { if (active) setWarningResult({ config: warningConfig, warnings: next }) })
        .catch(() => { if (active) setWarningResult(null) })
    }, 300)
    return () => { active = false; clearTimeout(timer) }
  }, [warningConfig])

  const handleFormat = () => {
    if (!parsedConfig) return
    setText(formatJson(parsedConfig))
    setError(null)
  }

  const handleCopy = async () => {
    if (!(await copy(text))) setError(t('errors.copyClipboardFailed'))
  }

  const handleReset = () => {
    setText(canonicalConfig)
    setError(null)
  }

  const handleExport = () => {
    try {
      const blob = new Blob([text], { type: 'application/json;charset=utf-8' })
      const url = URL.createObjectURL(blob)
      const anchor = document.createElement('a')
      anchor.href = url
      anchor.download = 'config.json'
      anchor.click()
      URL.revokeObjectURL(url)
    } catch {
      setError(t('errors.exportFailed'))
    }
  }

  const handleShare = async () => {
    setSharing(true)
    setError(null)
    try {
      await invoke('share_profile_airdrop', { config: toEngineConfig(config) })
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : t('errors.shareFailed'))
    } finally {
      setSharing(false)
    }
  }

  const handleImportFile = async (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    if (!file) return
    event.target.value = ''
    if (supportsProfileShare && file.name.toLowerCase().endsWith(profileExtension)) {
      if (file.size > 2 * 1024 * 1024 + 1024) {
        setError(t('errors.packageTooLarge'))
        return
      }
      try {
        setOpenedFile(await file.text())
      } catch {
        setError(t('errors.readPackageFailed'))
      }
      return
    }
    const reader = new FileReader()
    reader.onload = (e) => {
      const content = e.target?.result
      if (typeof content === 'string') {
        setText(content)
        setError(null)
      }
    }
    reader.onerror = () => {
      setError(t('errors.readFileFailed'))
    }
    reader.readAsText(file)
  }

  const handleApply = async () => {
    if (parseError) {
      setError(parseError)
      return
    }
    if (!parsedConfig) return

    setApplying(true)
    setError(null)
    setSuccessNotice(null)
    try {
      const problem = await onApply(parsedConfig)
      if (problem) {
        setError(problem)
      } else {
        setSuccessNotice(isProxyRunning ? t('common:form.applied') : t('common:form.saved'))
        setTimeout(() => setSuccessNotice(null), 3000)
      }
    } catch (err) {
      setError(typeof err === 'string' ? err : t('errors.applyFailed'))
    } finally {
      setApplying(false)
    }
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <input
        ref={fileInputRef}
        type="file"
        accept={supportsProfileShare ? `.json,application/json,${profileExtension}` : '.json,application/json'}
        className="hidden"
        onChange={handleImportFile}
      />

      {!busy && !syncing && packageFile !== null && (
        <ProfileShareDialog
          key={openedFile !== null ? 'open-file' : received?.id}
          dirty={isDirty}
          onClose={() => {
            if (openedFile !== null) setOpenedFile(null)
            else if (received) void dismissReceived(received.id).catch(() => setError(t('errors.dismissPackageFailed')))
          }}
          onPreview={async () => {
            const next = await invoke('decode_profile_share', { file: packageFile, current: toEngineConfig(config) })
            setText(formatJson(next))
            setError(null)
            setSuccessNotice(isProxyRunning ? t('editor.loadedPackageApply') : t('editor.loadedPackageSave'))
          }}
        />
      )}

      {syncing && currentProfile && (
        <ProfileSyncDialog key={currentProfile.id} profile={currentProfile} dirty={isDirty}
          onSync={(intent, setup, revision) => onProfileSync(currentProfile.id, intent, setup, revision)}
          onUnbind={async () => { await onProfileCommand({ operation: 'unbind', id: currentProfile.id }) }}
          onClose={() => setSyncing(false)} />
      )}
      {syncing && !currentProfile && (
        <ConfigSyncDialog
          config={toEngineConfig(config)}
          dirty={isDirty}
          onClose={() => setSyncing(false)}
          onDownload={(next) => {
            setText(formatJson(next))
            setError(null)
            setSuccessNotice(isProxyRunning ? t('editor.loadedSyncApply') : t('editor.loadedSyncSave'))
          }}
        />
      )}

      {(error || parseError || successNotice) && (
        <div className="shrink-0 px-6 pt-2 text-xs">
          {error ? (
            <span role="alert" className="text-destructive">{error}</span>
          ) : parseError ? (
            <span role="alert" className="text-destructive">{t('editor.syntaxErrorBanner', { error: parseError })}</span>
          ) : successNotice ? (
            <span role="status" className="text-muted-foreground">{successNotice}</span>
          ) : null}
        </div>
      )}
      <PageActions>
        <div className="flex shrink-0 items-center gap-2">
          <Button size="sm" variant="ghost" disabled={applying || !!parseError} onClick={handleFormat}>
            {t('editor.format')}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => void handleCopy()}>
            {copied !== null ? <Check data-icon="inline-start" className="text-emerald-600" /> : <Copy data-icon="inline-start" />}
            {copied !== null ? t('common:actions.copied') : t('common:actions.copy')}
          </Button>
          <Button size="sm" variant="ghost" onClick={() => fileInputRef.current?.click()}>
            <Upload data-icon="inline-start" />
            {t('common:actions.import')}
          </Button>
          <Button size="sm" variant="ghost" onClick={handleExport}>
            <Download data-icon="inline-start" />
            {t('common:actions.export')}
          </Button>
          {supportsProfileShare && (
            <Button size="sm" variant="ghost" disabled={busy || applying || sharing} onClick={() => void handleShare()}>
              <Share data-icon="inline-start" />
              {t('editor.share')}
            </Button>
          )}
          <Button size="sm" variant="ghost" onClick={() => setSyncing(true)}>
            <Cloud data-icon="inline-start" />
            {t('editor.sync')}
          </Button>
          {isDirty && (
            <Button size="sm" variant="outline" onClick={handleReset} disabled={applying}>
              {t('common:actions.reset')}
            </Button>
          )}
          <Button
            size="sm"
            variant={isDirty ? 'default' : 'outline'}
            disabled={applying || busy || !!parseError}
            onClick={() => void handleApply()}
          >
            {applying
              ? (isProxyRunning ? t('editor.applying') : t('common:actions.saving'))
              : isProxyRunning ? t('editor.applyConfig') : t('editor.saveConfig')}
          </Button>
          </div>
      </PageActions>

      {warnings.length > 0 && (
        <div className="mx-6 mt-2 shrink-0 space-y-1 rounded-lg bg-amber-500/10 px-3 py-2 text-[13px] text-amber-700 dark:text-amber-400">
          {warnings.map((warning) => <p key={warning}>{warning}</p>)}
        </div>
      )}

      <CodeEditor
        label={t('editor.label')}
        language="json"
        variant="plain"
        value={text}
        onChange={(value) => {
          setText(value)
          if (error) setError(null)
        }}
        readOnly={applying}
        className="min-h-64 flex-1"
      />
    </div>
  )
}
