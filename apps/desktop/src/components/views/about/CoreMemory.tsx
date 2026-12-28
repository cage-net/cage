import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { RefreshCw } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { backend } from '@/lib/backend'
import { formatBytes, type CoreMemoryUsage } from '@/types'

type MemoryCategoryKey =
  | 'other'
  | 'routingRules'
  | 'geoRules'
  | 'connections'
  | 'forwardingBuffers'
  | 'dnsCache'
  | 'database'

const otherCategory: { key: MemoryCategoryKey; color: string } = { key: 'other', color: 'bg-muted-foreground/45' }
const categoryMeta = new Map<string, { key: MemoryCategoryKey; color: string }>([
  ['routingRules', { key: 'routingRules', color: 'bg-chart-1' }],
  ['geoRules', { key: 'geoRules', color: 'bg-chart-2' }],
  ['connections', { key: 'connections', color: 'bg-chart-3' }],
  ['forwardingBuffers', { key: 'forwardingBuffers', color: 'bg-chart-4' }],
  ['dnsCache', { key: 'dnsCache', color: 'bg-chart-5' }],
  ['database', { key: 'database', color: 'bg-cyan-600 dark:bg-cyan-400' }],
])

interface CoreMemoryProps {
  supported: boolean | undefined
  refreshVersion: number
  onRefresh: () => void
}

export function CoreMemory({ supported, refreshVersion, onRefresh }: CoreMemoryProps) {
  const { t } = useTranslation('settings')
  const [read, setRead] = useState<{ version: number; sample: CoreMemoryUsage | null }>()

  useEffect(() => {
    if (!supported || !backend) return
    let active = true
    void backend.memoryUsage().then(
      (sample) => { if (active) setRead({ version: refreshVersion, sample }) },
      () => { if (active) setRead({ version: refreshVersion, sample: null }) },
    )
    return () => { active = false }
  }, [supported, refreshVersion])

  const sample = supported ? read?.sample : undefined
  const busy = supported === true && read?.version !== refreshVersion
  const chartBytes = sample?.segments.reduce((total, segment) => total + segment.bytes, 0) ?? 0
  return (
    <section className="space-y-2">
      <h3 className="font-semibold text-foreground">{t('system.memory.title')}</h3>
      <div className="@container space-y-3 rounded-xl border border-border bg-card px-4 py-3">
        <div className="flex items-center justify-between gap-2">
          {sample ? (
            <div className="flex flex-1 items-baseline justify-between gap-4">
              <span className="text-muted-foreground">{t('system.memory.currentUsage')}</span>
              <span className="text-base font-semibold tabular-nums">{formatBytes(sample.totalBytes)}</span>
            </div>
          ) : (
            <p className="text-muted-foreground" role="status">
              {supported === false ? t('system.memory.unsupported') : !busy && sample === null ? t('system.memory.readFailed') : t('system.memory.loading')}
            </p>
          )}
          <Button type="button" variant="ghost" size="icon-sm" aria-label={t('system.memory.refreshAria')} title={t('system.memory.refreshAria')}
            disabled={!supported || busy} onClick={onRefresh}>
            <RefreshCw aria-hidden="true" className={busy ? 'motion-safe:animate-spin' : undefined} />
          </Button>
        </div>
        {sample && (
          <>
            <div className="flex h-3 overflow-hidden rounded-full bg-muted" aria-hidden="true">
              {sample.segments.filter(({ bytes }) => bytes > 0).map(({ kind, bytes }) => (
                <div key={kind} className={`shrink-0 ${(categoryMeta.get(kind) ?? otherCategory).color}`}
                  style={{ width: `${(bytes / chartBytes) * 100}%` }} />
              ))}
            </div>
            <ul className="grid auto-rows-fr grid-cols-1 gap-2 text-xs @xs:grid-cols-2 @lg:grid-cols-3 @2xl:grid-cols-4">
              {sample.segments.map(({ kind, bytes }) => {
                const { key, color } = categoryMeta.get(kind) ?? otherCategory
                return (
                  <li key={kind} className="min-w-0 rounded-lg bg-muted/45 px-3 py-2.5">
                    <div className="flex items-center gap-2 text-muted-foreground">
                      <span className={`size-2 shrink-0 rounded-full ${color}`} aria-hidden="true" />
                      <span>{t(`system.memory.categories.${key}`)}</span>
                    </div>
                    <div className="mt-1 pl-4 leading-5">
                      <span className="font-medium tabular-nums">{formatBytes(bytes)}</span>
                      {kind === 'connections' && <span className="ml-2 text-muted-foreground">{t('system.memory.activeConnections', { count: sample.activeConnections })}</span>}
                    </div>
                  </li>
                )
              })}
            </ul>
            <p className="text-xs text-muted-foreground">
              {chartBytes > sample.totalBytes
                ? t('system.memory.footnoteReserved')
                : t('system.memory.footnoteEstimated')}
            </p>
          </>
        )}
      </div>
    </section>
  )
}
