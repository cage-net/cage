import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { formatBackendMessage } from '@/lib/i18n'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { ArrowUpRight, Check, Download, ExternalLink, RefreshCw, Settings2 } from 'lucide-react'
import { Section } from '@/components/common/ConfigForm'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'

type UpdateStatus = {
  enabled: boolean
  disabledReason: string | null
  version: string
  phase: string
  releaseVersion: string | null
  notes: string
  progress: number
  message: string
  messageCode?: string | null
  messageParams?: Record<string, string>
  errorCode: string | null
  releaseUrl: string | null
  activeSourceLabel: string | null
}

type BuiltinSourceView = {
  id: string
  label: string
  kind: string
}

type UpdatePreferencesView = {
  mode: 'builtin' | 'custom'
  sourceId: string
  customMirrorUrl: string | null
  builtinSources: BuiltinSourceView[]
}

export function UpdateCard() {
  const { t } = useTranslation(['settings', 'common'])
  const [status, setStatus] = useState<UpdateStatus | null>(null)
  const [prefs, setPrefs] = useState<UpdatePreferencesView | null>(null)
  const [sourceSelection, setSourceSelection] = useState<string>('auto')
  const [customUrl, setCustomUrl] = useState('')
  const [showSourcePanel, setShowSourcePanel] = useState(false)
  const [savingSource, setSavingSource] = useState(false)
  const [savedNotice, setSavedNotice] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let disposed = false
    let stop: (() => void) | undefined
    void (async () => {
      const unlisten = await listen<UpdateStatus>('update-progress', ({ payload }) => {
        if (!disposed) setStatus(payload)
      })
      if (disposed) {
        unlisten()
        return
      }
      stop = unlisten
      const [state, currentPrefs] = await Promise.all([
        invoke<UpdateStatus>('update_status'),
        invoke<UpdatePreferencesView>('update_preferences').catch(() => null),
      ])
      if (!disposed) {
        setStatus(state)
        if (currentPrefs) {
          setPrefs(currentPrefs)
          setSourceSelection(currentPrefs.mode === 'custom' ? '__custom__' : currentPrefs.sourceId)
          setCustomUrl(currentPrefs.customMirrorUrl ?? '')
        }
      }
    })().catch(() => {
      if (!disposed) setError(t('updates.errors.loadFailed'))
    })
    return () => {
      disposed = true
      stop?.()
    }
  }, [t])

  const busy = Boolean(status && ['checking', 'downloading', 'applying', 'handoff'].includes(status.phase))
  const canConfigureSource = Boolean(prefs && status?.disabledReason !== 'unsupported_platform')

  async function action(command: string) {
    setError('')
    try {
      await invoke(command)
    } catch (failure) {
      setError(typeof failure === 'string' ? failure : t('updates.errors.actionFailed'))
    }
  }

  async function saveSource() {
    if (!prefs) return
    setError('')
    setSavedNotice(false)
    setSavingSource(true)
    try {
      const isCustom = sourceSelection === '__custom__'
      const saved = await invoke<UpdatePreferencesView>('set_update_preferences', {
        preferences: {
          mode: isCustom ? 'custom' : 'builtin',
          sourceId: isCustom ? prefs.sourceId || 'auto' : sourceSelection,
          customMirrorUrl: isCustom ? customUrl.trim() : (prefs.customMirrorUrl ?? null),
        },
      })
      setPrefs(saved)
      setSourceSelection(saved.mode === 'custom' ? '__custom__' : saved.sourceId)
      setCustomUrl(saved.customMirrorUrl ?? '')
      setSavedNotice(true)
    } catch (failure) {
      setError(typeof failure === 'string' ? failure : t('updates.errors.saveSourceFailed'))
    } finally {
      setSavingSource(false)
    }
  }

  const currentSourceLabel = prefs
    ? prefs.mode === 'custom'
      ? t('updates.sourceCustomCurrent', { url: prefs.customMirrorUrl ?? '' })
      : prefs.sourceId === 'auto'
        ? t('updates.sourceAuto')
        : (prefs.builtinSources.find(s => s.id === prefs.sourceId)?.label ?? prefs.sourceId)
    : null

  return (
    <Section title={t('updates.title')}>
      <div className="flex items-center justify-between gap-4">
        <div className="min-w-0 space-y-1">
          <p className="text-[13px]">
            Cage{status ? ` ${status.version}` : ''}
            {status?.releaseVersion && (
              <span className="ml-2 text-muted-foreground">→ {status.releaseVersion}</span>
            )}
          </p>
          <p className="text-xs text-muted-foreground" role="status">
            {status?.phase === 'downloading'
              ? t('updates.downloading', { progress: status.progress })
              : status?.phase === 'checking'
                ? t('updates.checking')
                : formatBackendMessage(status?.messageCode, status?.messageParams, status?.message ?? '') || error || t('updates.loading')}
          </p>
          {status?.activeSourceLabel && (
            <p className="text-[11px] text-muted-foreground">
              {t('updates.activeSource', { label: status.activeSourceLabel })}
            </p>
          )}
        </div>
        <div className="flex shrink-0 items-center gap-2">
          {canConfigureSource && (
            <Button
              size="sm"
              variant="ghost"
              disabled={busy}
              onClick={() => {
                setShowSourcePanel(v => !v)
                setSavedNotice(false)
              }}
              title={t('updates.sourceButtonTitle')}
            >
              <Settings2 className="size-3.5" />
              {t('updates.sourceButton')}
            </Button>
          )}
          {status?.enabled && (
            <Button
              size="sm"
              variant="outline"
              disabled={busy}
              onClick={() =>
                void action(
                  status.phase === 'ready'
                    ? 'apply_update'
                    : status.releaseVersion && !['current', 'handoff'].includes(status.phase)
                      ? 'download_update'
                      : 'check_update',
                )
              }
            >
              {status.phase === 'ready' ? (
                <ArrowUpRight className="size-3.5" />
              ) : status.releaseVersion && status.phase !== 'handoff' ? (
                <Download className="size-3.5" />
              ) : (
                <RefreshCw className={`size-3.5 ${busy ? 'animate-spin' : ''}`} />
              )}
              {status.phase === 'ready'
                ? t('updates.restartToUpdate')
                : status.releaseVersion && !['current', 'handoff'].includes(status.phase)
                  ? t('updates.downloadUpdate')
                  : t('updates.checkUpdates')}
            </Button>
          )}
        </div>
      </div>

      {status?.errorCode === 'manual_upgrade_required' && status.releaseUrl && (
        <div className="flex items-center justify-between gap-3 rounded-lg border border-border/70 bg-muted/40 px-3 py-2 text-xs">
          <span className="truncate text-muted-foreground">
            {t('updates.manualRequired', { url: status.releaseUrl })}
          </span>
          <Button
            size="sm"
            variant="outline"
            onClick={() => void action('open_update_release_url')}
          >
            <ExternalLink className="size-3.5" />
            {t('updates.openDownload')}
          </Button>
        </div>
      )}

      {showSourcePanel && prefs && (
        <div className="space-y-2.5 rounded-lg border border-border/70 bg-muted/30 p-3">
          <div className="flex items-center justify-between gap-2">
            <span className="text-xs font-medium">{t('updates.sourcePanelTitle')}</span>
            {currentSourceLabel && (
              <span className="truncate text-[11px] text-muted-foreground">
                {t('updates.currentSource', { label: currentSourceLabel })}
              </span>
            )}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <Select
              value={sourceSelection}
              onValueChange={(value) => {
                if (value) {
                  setSourceSelection(value)
                  setSavedNotice(false)
                }
              }}
              disabled={busy || savingSource}
            >
              <SelectTrigger size="sm" className="min-w-44">
                <SelectValue />
              </SelectTrigger>
              <SelectContent>
                <SelectItem value="auto">{t('updates.sourceAuto')}</SelectItem>
                {prefs.builtinSources.map(src => (
                  <SelectItem key={src.id} value={src.id}>
                    {src.label}
                  </SelectItem>
                ))}
                <SelectItem value="__custom__">{t('updates.sourceCustom')}</SelectItem>
              </SelectContent>
            </Select>
            <Button
              size="sm"
              variant="outline"
              disabled={busy || savingSource || (sourceSelection === '__custom__' && !customUrl.trim())}
              onClick={() => void saveSource()}
            >
              {savedNotice && <Check className="size-3.5" />}
              {savingSource ? t('common:actions.saving') : t('common:actions.save')}
            </Button>
          </div>
          {sourceSelection === '__custom__' && (
            <div className="space-y-1">
              <Input
                type="url"
                value={customUrl}
                disabled={busy || savingSource}
                onChange={(e) => {
                  setCustomUrl(e.target.value)
                  setSavedNotice(false)
                }}
                placeholder="https://mirror.example.com/cage"
              />
              <p className="text-[11px] text-muted-foreground">
                {t('updates.customMirrorHint')}
              </p>
            </div>
          )}
        </div>
      )}

      {status?.notes && (
        <p className="whitespace-pre-wrap text-xs leading-relaxed text-muted-foreground">
          {status.notes}
        </p>
      )}
      {error && (
        <p className="text-xs text-destructive" role="alert">
          {error}
        </p>
      )}
    </Section>
  )
}
