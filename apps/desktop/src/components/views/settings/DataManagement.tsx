import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RefreshCw } from 'lucide-react'
import { backend } from '@/lib/backend'
import { Section } from '@/components/common/ConfigForm'
import { Button } from '@/components/ui/button'
import { formatBytes, type DataUsage } from '@/types'

const statistics = ['ruleUsage', 'usage', 'quality', 'dnsQuality'] as const
const history = ['linkChecks', 'events', 'history', 'dnsRecords'] as const
const groups = [
  { id: 'statistics', size: 'statsBytes', entries: statistics },
  { id: 'history', size: 'historyBytes', entries: history },
] as const
type Target = (typeof statistics)[number] | (typeof history)[number]

export function DataManagement() {
  const { t } = useTranslation(['settings', 'common'])
  const [confirm, setConfirm] = useState<Target | null>(null)
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState('')
  const [error, setError] = useState('')
  const [refreshVersion, setRefreshVersion] = useState(0)
  const [read, setRead] = useState<{ version: number; sizes: DataUsage | null }>()
  const running = useRef(false)

  useEffect(() => {
    if (!backend?.dataUsage) return
    let active = true
    void backend.dataUsage().then(
      (sizes) => { if (active) setRead({ version: refreshVersion, sizes }) },
      () => { if (active) setRead({ version: refreshVersion, sizes: null }) },
    )
    return () => { active = false }
  }, [refreshVersion])

  if (!backend) return null

  const sizes = read?.sizes ?? null
  const loadingSizes = !!backend.dataUsage && read?.version !== refreshVersion

  const clear = async (target: Target) => {
    if (running.current) return
    running.current = true
    setBusy(true)
    setMessage('')
    setError('')
    try {
      if (target === 'ruleUsage') await backend!.ruleUsage({ operation: 'clear' })
      else if (target === 'usage') await backend!.applicationUsage({ operation: 'clear' })
      else if (target === 'quality') await backend!.resetQuality()
      else if (target === 'dnsQuality') await backend!.resetDnsQuality()
      else if (target === 'linkChecks') await backend!.linkCheck({ operation: 'clear' })
      else if (target === 'events') await backend!.runtimeEvents({ operation: 'clear' })
      else if (target === 'dnsRecords') await backend!.dnsRecords({ kind: 'clear' })
      else await backend!.history({ kind: 'clear' })
      setConfirm(null)
      setMessage(t('data.cleared', { label: t(`data.entries.${target}.label`) }))
      setRefreshVersion((version) => version + 1)
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : t('data.clearFailed'))
    } finally {
      running.current = false
      setBusy(false)
    }
  }

  return <Section title={t('data.title')}>
    <div className="mb-2 flex items-center justify-between gap-4">
      <p className="text-xs text-muted-foreground">{t('data.intro')}</p>
      {sizes && <div className="flex shrink-0 items-center gap-1.5 text-xs text-muted-foreground">
        <span className="tabular-nums">{t('data.total', { size: formatBytes(sizes.totalBytes) })}</span>
        <Button type="button" variant="ghost" size="icon-sm" aria-label={t('data.refreshSize')} title={t('data.refreshSize')}
          disabled={loadingSizes || busy} onClick={() => setRefreshVersion((version) => version + 1)}>
          <RefreshCw aria-hidden="true" className={`size-3.5 ${loadingSizes ? 'motion-safe:animate-spin' : ''}`} />
        </Button>
      </div>}
    </div>
    {groups.map((group) => {
      const bytes = sizes?.[group.size]
      return <section key={group.size} className="mt-4">
        <h3 className="flex items-center justify-between text-sm font-medium">
          {t(`data.groups.${group.id}`)}
          {bytes != null && <span className="text-xs font-normal tabular-nums text-muted-foreground">{formatBytes(bytes)}</span>}
        </h3>
        {group.entries.map((entryId) => {
          const label = t(`data.entries.${entryId}.label`)
          const description = t(`data.entries.${entryId}.description`)
          return <div key={entryId} className="space-y-2 border-b border-border py-3 last:border-0">
            <div className="flex items-center justify-between gap-4">
              <div><p className="text-[13px]">{label}</p><p className="mt-1 text-xs text-muted-foreground">{description}</p></div>
              <div className="flex shrink-0 items-center gap-3">
                {sizes && bytes == null && <span className="text-xs tabular-nums text-muted-foreground">{formatBytes(sizes[entryId])}</span>}
                <Button variant="outline" size="sm" disabled={busy} onClick={() => { setConfirm(entryId); setMessage(''); setError('') }}>{t('common:actions.clear')}</Button>
              </div>
            </div>
            {confirm === entryId && <div className="flex flex-wrap items-center gap-2 text-xs">
              <span>{t('data.confirmPrompt', { label })}</span>
              <Button variant="destructive" size="sm" disabled={busy} onClick={() => void clear(entryId)}>{busy ? t('data.clearing') : t('data.confirmClear')}</Button>
              <Button variant="ghost" size="sm" disabled={busy} onClick={() => setConfirm(null)}>{t('common:actions.cancel')}</Button>
            </div>}
          </div>
        })}
      </section>
    })}
    {message && <p role="status" className="mt-2 text-xs text-muted-foreground">{message}</p>}
    {error && <p role="alert" className="mt-2 text-xs text-destructive">{error}</p>}
  </Section>
}
