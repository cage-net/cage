import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChartNoAxesCombined } from 'lucide-react'
import { useRouteTab } from '@/hooks/use-route-tab'
import type { ProxyNode, ProxyStatus } from '@/types'
import { PageActions } from '@/components/layout/PageActions'
import { PageTabs } from '@/components/layout/PageTabs'
import { Segmented } from '@/components/ui/segmented'
import { ProxyQuality } from '@/components/proxies/ProxyQuality'
import { LinkChecks } from './LinkChecks'
import { DnsQuality } from '../dns/DnsQuality'

type QualityReport = 'proxy' | 'dns' | 'links'

export function QualityView({ status, proxies, focus, onFocused }: { status: ProxyStatus | null; proxies: ProxyNode[]; focus?: string | null; onFocused?: () => void }) {
  const { t } = useTranslation(['observability', 'common'])
  const reports: { value: QualityReport; label: string }[] = [
    { value: 'proxy', label: t('quality.tabs.proxy') },
    { value: 'dns', label: t('quality.tabs.dns') },
    { value: 'links', label: t('quality.tabs.links') },
  ]
  const periods = [
    { value: '1', label: t('common:time.range1h') },
    { value: '24', label: t('common:time.range24h') },
    { value: '168', label: t('common:time.range7d') },
    { value: '720', label: t('common:time.range30d') },
    { value: '8760', label: t('common:time.range1y') },
  ]
  const [report, setReport] = useRouteTab<QualityReport>('proxy')
  const [reportHours, setReportHours] = useState<Record<string, string>>({ proxy: '24', dns: '24', links: '24' })
  const hours = reportHours[report]
  const capabilities = status?.capabilities ?? []
  const anySupported = capabilities.some((name) => name === 'qualityStatistics' || name === 'dnsQualityStatistics' || name === 'linkChecks')
  const supported = capabilities.includes(report === 'proxy' ? 'qualityStatistics' : report === 'dns' ? 'dnsQualityStatistics' : 'linkChecks')
  if (!supported) {
    return <>
      {anySupported && <PageTabs label={t('quality.reportTypeAria')} value={report} options={reports} onChange={setReport} />}
      <div className="flex flex-1 flex-col items-center justify-center gap-3 pb-10 text-center">
        <span className="grid size-10 place-items-center rounded-lg bg-muted text-muted-foreground"><ChartNoAxesCombined className="size-5" /></span>
        <p className="text-sm font-medium text-foreground">{t(anySupported ? 'quality.unsupported.reportTitle' : 'quality.unsupported.allTitle')}</p>
        <p className="max-w-sm text-xs leading-relaxed text-muted-foreground">
          {status ? t(anySupported ? 'quality.unsupported.reportOutdated' : 'quality.unsupported.allOutdated') : t('quality.unsupported.disconnected')}
        </p>
      </div>
    </>
  }
  return <div className="space-y-4">
    <PageTabs label={t('quality.reportTypeAria')} value={report} options={reports} onChange={setReport} />
    <PageActions>
      <div className="flex flex-wrap items-center justify-end gap-2 *:shrink-0">
        <Segmented label={t('quality.periodAria')} value={hours} options={report === 'links' ? periods.slice(0, 3) : periods} onChange={(hours) => setReportHours((current) => ({ ...current, [report]: hours }))} />
      </div>
    </PageActions>
    {report === 'proxy' ? <ProxyQuality hours={hours} proxies={proxies} focus={focus} onFocused={onFocused} /> : report === 'dns' ? <DnsQuality hours={hours} /> : <LinkChecks hours={hours} />}
  </div>
}
