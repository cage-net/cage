import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { formatBackendMessage } from '@/lib/i18n'
import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { ArrowUpRight, Check, Download, ExternalLink, RefreshCw, Settings2 } from 'lucide-react'
import { Toggle } from '@/components/common/ConfigForm'
import { isMacDesktop } from '@/lib/platform'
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

const AUTO_CHECK = 'macos-auto-check-updates'
const NEXT_CHECK = 'macos-next-update-check'
const DAY = 24 * 60 * 60 * 1000

export function MacUpdateNotice({ inAbout, onOpen }: { inAbout: boolean; onOpen: () => void }) {
  const { t } = useTranslation('settings')
  const [version, setVersion] = useState<string | null>(null)
  const [dismissed, setDismissed] = useState<string | null>(null)

  useEffect(() => {
    let disposed = false
    const observe = (status: UpdateStatus) => {
      if (disposed) return
      if (status.phase === 'current' || status.phase === 'available') {
        localStorage.setItem(NEXT_CHECK, String(Date.now() + DAY))
      }
      setVersion(status.phase === 'available' ? status.releaseVersion : null)
    }
    const subscription = listen<UpdateStatus>('update-progress', ({ payload }) => observe(payload))
    async function check() {
      if (document.hidden || localStorage.getItem(AUTO_CHECK) === 'false') return
      const remaining = Number(localStorage.getItem(NEXT_CHECK)) - Date.now()
      if (remaining > 0 && remaining <= DAY) return
      const status = await invoke<UpdateStatus>('update_status')
      if (disposed || !status.enabled || !['idle', 'current', 'error'].includes(status.phase)) return
      if (status.releaseVersion || localStorage.getItem(AUTO_CHECK) === 'false') return
      // Limit retries after network failures without delaying a manual check.
      localStorage.setItem(NEXT_CHECK, String(Date.now() + 60 * 60 * 1000))
      await invoke('check_update')
    }
    const tick = () => { void check().catch(() => {}) }
    const start = window.setTimeout(tick, 10_000)
    const timer = window.setInterval(tick, 60 * 60 * 1000)
    document.addEventListener('visibilitychange', tick)
    return () => {
      disposed = true
      window.clearTimeout(start)
      window.clearInterval(timer)
      document.removeEventListener('visibilitychange', tick)
      void subscription.then(stop => stop())
    }
  }, [])

  if (inAbout || !version || version === dismissed) return null
  return (
    <div role="status" className="mx-6 mt-2 flex shrink-0 items-center gap-2 rounded-lg bg-muted px-3 py-2 text-xs">
      <span className="mr-auto">{t('updates.available', { version })}</span>
      <Button size="sm" variant="outline" onClick={onOpen}>{t('updates.view')}</Button>
      <Button size="sm" variant="ghost" onClick={() => setDismissed(version)}>{t('updates.later')}</Button>
    </div>
  )
}

export function UpdateCard() {
  const { t } = useTranslation(['settings', 'common'])
  const [automatic, setAutomatic] = useState(() => localStorage.getItem(AUTO_CHECK) !== 'false')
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
    <section className="space-y-2">
      <h3 className="font-semibold text-foreground">{t('updates.title')}</h3>
      <div className="space-y-3 rounded-xl border border-border bg-card px-4 py-3">
        <div className="flex items-center justify-between gap-4">
          <div className="min-w-0 space-y-1">
            <p className="text-[13px] font-medium text-foreground">
              Cage{status ? ` ${status.version}` : ''}
              {status?.releaseVersion && (
                <span className="ml-2 font-normal text-muted-foreground">→ {status.releaseVersion}</span>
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

        {isMacDesktop && status?.enabled && (
          <div className="border-t border-border pt-3">
            <Toggle
              label={t('updates.automatic')}
              checked={automatic}
              onChange={value => {
                localStorage.setItem(AUTO_CHECK, String(value))
                setAutomatic(value)
              }}
            />
          </div>
        )}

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
      </div>
    </section>
  )
}
