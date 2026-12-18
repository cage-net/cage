import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { invoke } from '@tauri-apps/api/core'
import { Button } from '@/components/ui/button'
import { Segmented } from '@/components/ui/segmented'
import { Section } from '@/components/common/ConfigForm'
import { PageActions } from '@/components/layout/PageActions'

type LogLevel = 'off' | 'error' | 'warn' | 'info' | 'debug' | 'trace'
type LogSettings = { level: LogLevel; maxBytes: number; droppedLines: number; writeError: string | null }

export function RuntimeLogSettings() {
  const { t } = useTranslation('observability')
  const [settings, setSettings] = useState<LogSettings | null>(null)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let closed = false
    void invoke<LogSettings>('runtime_log_settings')
      .then((value) => { if (!closed) setSettings(value) })
      .catch((error) => { if (!closed) setError(String(error)) })
    return () => { closed = true }
  }, [])

  const update = async (level: LogLevel) => {
    setBusy(true)
    setError('')
    try {
      setSettings(await invoke<LogSettings>('runtime_log_settings', { level }))
    } catch (error) {
      setError(String(error))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Section title={t('runtimeLogs.title')}>
      <div className="flex flex-wrap items-center justify-between gap-3 py-2.5">
        <span className="text-[13px]">{t('runtimeLogs.levelLabel')}</span>
        <Segmented<LogLevel>
          label={t('runtimeLogs.levelLabel')}
          value={settings?.level ?? 'error'}
          disabled={busy || !settings}
          onChange={(level) => void update(level)}
          options={[
            { value: 'off', label: t('runtimeLogs.levels.off') },
            { value: 'error', label: t('runtimeLogs.levels.error') },
            { value: 'warn', label: t('runtimeLogs.levels.warn') },
            { value: 'info', label: t('runtimeLogs.levels.info') },
            { value: 'debug', label: t('runtimeLogs.levels.debug') },
            { value: 'trace', label: t('runtimeLogs.levels.trace') },
          ]}
        />
      </div>
      <p className="text-xs text-muted-foreground">
        {t('runtimeLogs.settingsDescription', { maxMiB: settings ? Math.round(settings.maxBytes / 1024 / 1024) : 20 })}
      </p>
      {!!settings?.droppedLines && (
        <p role="status" className="text-xs text-muted-foreground">{t('runtimeLogs.droppedLines', { count: settings.droppedLines })}</p>
      )}
      {settings?.writeError && <p role="alert" className="text-xs text-destructive">{t('runtimeLogs.writeError', { error: settings.writeError })}</p>}
      {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
    </Section>
  )
}

export function RuntimeLogs() {
  const { t } = useTranslation(['observability', 'common'])
  const [content, setContent] = useState('')
  const [busy, setBusy] = useState(true)
  const [error, setError] = useState('')

  const load = () => invoke<string>('read_runtime_logs')
    .then(setContent, (error) => setError(String(error)))
    .finally(() => setBusy(false))

  const refresh = () => {
    setBusy(true)
    setError('')
    void load()
  }

  useEffect(() => { void load() }, [])

  const download = () => {
    const url = URL.createObjectURL(new Blob([content], { type: 'text/plain;charset=utf-8' }))
    const link = document.createElement('a')
    link.href = url
    link.download = `Cage-runtime-${new Date().toISOString().replaceAll(':', '-')}.log`
    link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }

  return (
    <div className="flex min-h-0 flex-1 flex-col gap-3">
      <PageActions>
        <Button size="sm" variant="outline" disabled={busy} onClick={refresh}>{t('common:actions.refresh')}</Button>
        <Button size="sm" variant="outline" disabled={!content} onClick={download}>{t('runtimeLogs.exportCurrent')}</Button>
      </PageActions>
      <p className="text-xs text-muted-foreground">{t('runtimeLogs.viewerDescription')}</p>
      {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
      <pre className="min-h-0 flex-1 overflow-auto rounded-lg bg-muted p-3 font-mono text-xs whitespace-pre-wrap break-all select-text">{content || (busy ? t('common:actions.loading') : t('runtimeLogs.empty'))}</pre>
    </div>
  )
}
