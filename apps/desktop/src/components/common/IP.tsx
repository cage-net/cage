import { useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { PreviewCard } from '@base-ui/react/preview-card'
import { CountryFlag } from './CountryFlag'
import { countryFromCode } from '@/lib/countries'
import { canLoadIpInfo, isIpAddress, loadIpDomains, loadIpInfo, type IpInfo } from '@/lib/ip-info'
import { cn } from '@/lib/utils'

/** Displays an address; for IP addresses, hovering shows attribution info and domains resolved to that IP. */
export function IP({ value, children, className }: { value: string; children?: ReactNode; className?: string }) {
  const [info, setInfo] = useState<IpInfo | null | undefined>()
  const [domains, setDomains] = useState<string[]>([])
  const content = children ?? value
  if (!isIpAddress(value) || !canLoadIpInfo()) return <span className={className}>{content}</span>

  const load = () => {
    if (info === undefined) void loadIpInfo(value).then(setInfo)
  }
  // Resolution records accumulate over time; reload on each open.
  const loadDomains = (open: boolean) => {
    if (open) void loadIpDomains(value).then(setDomains)
  }

  return (
    <PreviewCard.Root onOpenChange={loadDomains}>
      <PreviewCard.Trigger
        delay={400}
        closeDelay={100}
        render={<span />}
        onPointerEnter={load}
        onFocus={load}
        className={cn('cursor-default', className)}
      >
        {content}
      </PreviewCard.Trigger>
      <PreviewCard.Portal>
        <PreviewCard.Positioner side="bottom" align="start" sideOffset={6} className="isolate z-50">
          <PreviewCard.Popup
            onClick={(event) => event.stopPropagation()}
            className="min-w-52 max-w-80 origin-(--transform-origin) rounded-lg bg-popover px-3 py-2.5 font-sans text-xs text-popover-foreground ring-1 ring-foreground/10 duration-100 data-open:animate-in data-open:fade-in-0 data-open:zoom-in-95 data-closed:animate-out data-closed:fade-out-0 data-closed:zoom-out-95"
          >
            <div className="mb-1.5 font-mono text-[12px] font-medium break-all select-text">{value}</div>
            <IpDetails info={info} domains={domains} />
          </PreviewCard.Popup>
        </PreviewCard.Positioner>
      </PreviewCard.Portal>
    </PreviewCard.Root>
  )
}

const SHOWN_DOMAINS = 5

function IpDetails({ info, domains }: { info: IpInfo | null | undefined; domains: string[] }) {
  const { t } = useTranslation('common')
  if (info === undefined) return <div className="text-muted-foreground">{t('ip.loading')}</div>
  if (info === null) return <div className="text-muted-foreground">{t('ip.unavailable')}</div>
  const country = countryFromCode(info.country ?? undefined)
  return (
    <dl className="grid grid-cols-[auto_minmax(0,1fr)] gap-x-3 gap-y-1">
      <dt className="text-muted-foreground">{t('ip.region')}</dt>
      <dd className="flex min-w-0 items-center gap-1.5">
        {info.lan ? t('labels.lan') : country ? <><CountryFlag code={country.code} decorative />{country.name}</> : t('ip.notListed')}
      </dd>
      {!info.lan && (
        <>
          <dt className="text-muted-foreground">{t('ip.asn')}</dt>
          <dd className="font-mono">{info.asn ? `AS${info.asn}` : t('ip.notListed')}</dd>
          <dt className="text-muted-foreground">{t('ip.organization')}</dt>
          <dd className="break-words">{info.organization || t('ip.notListed')}</dd>
          <dt className="text-muted-foreground">{t('ip.network')}</dt>
          <dd className="font-mono break-all">{info.network || t('ip.notListed')}</dd>
        </>
      )}
      {domains.length > 0 && (
        <>
          <dt className="text-muted-foreground">{t('ip.resolvedDomains')}</dt>
          <dd className="min-w-0">
            <ul className="space-y-0.5">
              {domains.slice(0, SHOWN_DOMAINS).map((domain) => (
                <li key={domain} className="truncate select-text" title={domain}>{domain}</li>
              ))}
            </ul>
            {domains.length > SHOWN_DOMAINS && <div className="text-muted-foreground">{t('ip.moreDomains', { count: domains.length - SHOWN_DOMAINS })}</div>}
          </dd>
        </>
      )}
    </dl>
  )
}
