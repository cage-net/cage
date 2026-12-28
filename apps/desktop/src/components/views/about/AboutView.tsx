import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Copy, RefreshCw } from 'lucide-react'
import { formatBackendMessage } from '@/lib/i18n'
import { formatFeature, formatFeatures } from '@/lib/features'
import { isMacDesktop, isWindowsDesktop } from '@/lib/platform'
import { remoteAddress } from '@/lib/remote-backends'
import { useCopy } from '@/hooks/use-copy'
import { getPhaseConfig, type ProxyStatus } from '@/types'
import { PageActions } from '@/components/layout/PageActions'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { CoreMemory } from './CoreMemory'
import { UpdateCard } from './UpdateCard'

interface AboutViewProps {
  status: ProxyStatus | null
  busy: boolean
  unavailable: boolean
  onRefresh: () => void
}

function Row({ label, children, alignTop }: { label: string; children: ReactNode; alignTop?: boolean }) {
  return (
    <div className={`flex justify-between gap-6 px-4 py-3 ${alignTop ? 'items-start' : 'items-center'}`}>
      <dt className={`shrink-0 text-muted-foreground ${alignTop ? 'pt-0.5' : ''}`}>{label}</dt>
      <dd className="min-w-0 text-right">{children}</dd>
    </div>
  )
}

export function AboutView({ status, busy, unavailable, onRefresh }: AboutViewProps) {
  const { t } = useTranslation(['settings', 'common'])
  const [memoryRefresh, setMemoryRefresh] = useState(0)
  const { copied, copy } = useCopy()
  const refreshMemory = () => setMemoryRefresh((value) => value + 1)

  const phaseInfo = status ? getPhaseConfig(status.phase) : {
    label: t('common:status.checking'),
    color: 'text-muted-foreground',
    dotClass: 'bg-muted-foreground/30',
  }
  const features = formatFeatures(status?.features)
  const allocator = status?.allocator ? formatFeature(status.allocator) : null
  const memorySupported = unavailable ? false : status && !!status.capabilities?.includes('memoryUsage')

  const environmentSummary = [
    status?.backendVersion ? `Cage ${status.backendVersion}` : null,
    status?.backend ? `Backend: ${status.backend}` : null,
    status?.allocator ? `Allocator: ${status.allocator}` : null,
    status?.features?.length ? `Features: ${status.features.join(', ')}` : null,
  ].filter(Boolean).join('\n')

  return (
    <div className="mx-auto w-full max-w-3xl space-y-8 text-[13px]">
      <PageActions>
        <Button variant="ghost" size="sm" onClick={() => {
          refreshMemory()
          onRefresh()
        }} disabled={busy || unavailable} className="text-muted-foreground">
          <RefreshCw data-icon="inline-start" className={busy ? 'animate-spin' : undefined} />
          {t('common:actions.refresh')}
        </Button>
      </PageActions>

      <section className="space-y-2">
        <div className="flex items-center justify-between gap-3">
          <h3 className="font-semibold text-foreground">{t('about.build.title')}</h3>
          {environmentSummary && (
            <Button
              type="button"
              variant="ghost"
              size="sm"
              className="h-7 gap-1.5 px-2 text-xs text-muted-foreground"
              onClick={() => void copy(environmentSummary)}
            >
              {copied !== null ? (
                <Check className="size-3.5 text-emerald-600" />
              ) : (
                <Copy className="size-3.5" />
              )}
              {copied !== null ? t('common:actions.copied') : t('about.build.copyInfo')}
            </Button>
          )}
        </div>
        <dl className="divide-y divide-border rounded-xl border border-border bg-card">
          {status?.backendVersion && (
            <Row label={t('system.status.version')}>
              <span className="font-mono tabular-nums">{status.backendVersion}</span>
            </Row>
          )}
          <Row label={t('system.status.proxyStatus')}>
            <span className="inline-flex items-center gap-1.5">
              <span className={`size-1.5 rounded-full ${phaseInfo.dotClass}`} />
              {phaseInfo.label}
            </span>
          </Row>
          {status && ['error', 'approval_required', 'unavailable'].includes(status.phase) && (
            <Row label={t('system.status.details')}>
              {formatBackendMessage(status.messageCode, status.messageParams, status.message)}
            </Row>
          )}
          {status?.backend && (
            <Row label={t('system.status.captureMode')}>
              {t(`system.backends.${status.backend}`, { defaultValue: status.backend })}
            </Row>
          )}
          {allocator && (
            <Row label={t('system.status.allocator')}>
              <Badge variant="secondary" title={allocator.description} className="font-normal">
                {allocator.name}
              </Badge>
            </Row>
          )}
          {features.length > 0 && (
            <Row label={t('system.status.features')} alignTop>
              <div className="flex flex-wrap justify-end gap-1.5">
                {features.map((feature) => (
                  <Badge
                    key={feature.id}
                    variant="secondary"
                    title={feature.description}
                    className="font-normal"
                  >
                    {feature.name}
                  </Badge>
                ))}
              </div>
            </Row>
          )}
        </dl>
      </section>

      {!remoteAddress && (isWindowsDesktop || isMacDesktop) && <UpdateCard />}

      <CoreMemory
        key={memorySupported ? status?.instanceId ?? '' : 'unavailable'}
        supported={memorySupported ?? undefined}
        refreshVersion={memoryRefresh}
        onRefresh={refreshMemory}
      />
    </div>
  )
}
