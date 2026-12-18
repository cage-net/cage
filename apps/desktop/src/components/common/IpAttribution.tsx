import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { canLoadIpInfo, loadIpInfo, type IpInfo } from '@/lib/ip-info'
import { countryFromCode } from '@/lib/countries'
import { CountryFlag } from './CountryFlag'

/** Eagerly displays IP attribution info, sharing lookup and cache with the IP hover card. */
export function IpAttribution({ ip }: { ip: string }) {
  const { t } = useTranslation('common')
  const [result, setResult] = useState<{ ip: string; info: IpInfo | null }>()
  useEffect(() => {
    let active = true
    if (canLoadIpInfo()) void loadIpInfo(ip).then((info) => { if (active) setResult({ ip, info }) })
    return () => { active = false }
  }, [ip])
  if (!canLoadIpInfo()) return null
  if (result?.ip !== ip) return <div className="mt-1 text-muted-foreground">{t('ip.loading')}</div>
  const info = result.info
  if (!info) return <div className="mt-1 text-muted-foreground">{t('ip.unavailable')}</div>
  if (info.lan) return <div className="mt-1 text-muted-foreground">{t('labels.lan')}</div>
  const country = countryFromCode(info.country ?? undefined)
  return <dl className="mt-2 space-y-1 text-muted-foreground">
    <div className="flex items-center gap-1.5"><dt className="sr-only">{t('ip.region')}</dt><dd className="flex items-center gap-1.5"><CountryFlag code={info.country ?? undefined} decorative />{country?.name ?? t('ip.notListed')}</dd></div>
    <div><dt className="mr-2 inline">{t('ip.asn')}</dt><dd className="inline font-mono">{info.asn ? `AS${info.asn}` : t('ip.notListed')}</dd></div>
    <div><dt className="mr-2 inline">{t('ip.organization')}</dt><dd className="inline break-words">{info.organization || t('ip.notListed')}</dd></div>
    <div><dt className="mr-2 inline">{t('ip.network')}</dt><dd className="inline break-all font-mono">{info.network || t('ip.notListed')}</dd></div>
  </dl>
}
