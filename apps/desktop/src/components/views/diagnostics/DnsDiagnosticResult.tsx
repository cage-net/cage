import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowRight } from 'lucide-react'
import { Copyable } from '@/components/common/Copyable'
import { CountryFlag } from '@/components/common/CountryFlag'
import { Badge } from '@/components/ui/badge'
import { countryFromCode } from '@/lib/countries'
import { canLoadIpInfo, isIpAddress, loadIpInfo, type IpInfo } from '@/lib/ip-info'
import type { DnsAddress, DnsReport } from '@/lib/network-diagnostics'

function AddressCard({ address, geoIpAvailable }: { address: DnsAddress; geoIpAvailable: boolean }) {
  const { t } = useTranslation(['diagnostics', 'common'])
  const { ip, fakeIp, lan, country, geoIpNetwork, geoIpTags } = address
  const [localInfo, setLocalInfo] = useState<IpInfo | null>(null)
  const needsAsn = !fakeIp && !lan && address.asn === null
  useEffect(() => {
    if (!needsAsn || !canLoadIpInfo()) return
    let active = true
    void loadIpInfo(ip).then((info) => {
      if (active) setLocalInfo(info)
    })
    return () => {
      active = false
    }
  }, [ip, needsAsn])
  const asn = address.asn ?? localInfo?.asn
  const organization = address.organization ?? localInfo?.organization
  const asnNetwork =
    address.asn !== null ? address.network : localInfo?.asn != null ? localInfo.network : null
  const countryName = countryFromCode(country ?? undefined)?.name
  const region = lan ? t('common:labels.lanWithCode') : countryName ? `${countryName} (${country})` : country

  return (
    <article className="min-w-0 space-y-3 rounded-xl border border-border p-4 text-xs">
      <div className="flex items-start justify-between gap-2">
        <div className="flex min-w-0 flex-wrap items-center gap-2">
          {country && <CountryFlag code={country} decorative />}
          <Copyable
            value={ip}
            persistent
            className="min-w-0 break-all font-mono text-[13px] font-semibold text-foreground"
          />
        </div>
        <div className="flex shrink-0 items-center gap-1.5">
          <Badge variant="secondary" className="font-normal">
            {ip.includes(':') ? 'IPv6' : 'IPv4'}
          </Badge>
          {fakeIp && (
            <Badge
              variant="outline"
              className="border-brand/35 bg-brand/10 font-normal text-brand"
            >
              FakeIP
            </Badge>
          )}
        </div>
      </div>

      {fakeIp ? (
        <p className="leading-relaxed text-muted-foreground">
          {t('dns.fakeIpNote')}
        </p>
      ) : (
        <div className="space-y-2">
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="rounded-md bg-muted/60 px-2 py-0.75 text-foreground/90">
              {region ?? (geoIpAvailable ? t('dns.unlistedRegion') : t('dns.geoIpUnavailable'))}
            </span>
            {!lan && asn != null && (
              <span className="rounded-md bg-muted/60 px-2 py-0.75 font-mono text-foreground/85">
                AS{asn}
              </span>
            )}
            {!lan && organization && (
              <span className="rounded-md bg-muted/60 px-2 py-0.75 text-foreground/85">
                {organization}
              </span>
            )}
            {geoIpTags.map((tag) => (
              <span
                key={tag}
                className="rounded-md border border-brand/25 bg-brand/8 px-2 py-0.75 font-mono text-brand"
              >
                {tag}
              </span>
            ))}
          </div>

          {(geoIpNetwork || (!lan && asnNetwork && asnNetwork !== geoIpNetwork)) && (
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-muted-foreground">
              {geoIpNetwork && <span>GEOIP {geoIpNetwork}</span>}
              {!lan && asnNetwork && asnNetwork !== geoIpNetwork && (
                <span>ASN {asnNetwork}</span>
              )}
            </div>
          )}
        </div>
      )}
    </article>
  )
}

export function DnsDiagnosticResult({
  target,
  report,
  resolveMs,
}: {
  target: string
  report: DnsReport
  resolveMs?: number | null
}) {
  const { t } = useTranslation('diagnostics')
  const { siteCategories, addresses, geoIpBuildEpoch } = report
  const domain = !isIpAddress(target)
  const v4Count = addresses.filter((addr) => !addr.ip.includes(':')).length
  const v6Count = addresses.length - v4Count
  const fakeCount = addresses.filter((addr) => addr.fakeIp).length

  return (
    <div className="space-y-4">
      {/* Resolution overview card */}
      <div className="space-y-3 rounded-xl border border-border p-4 text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            <span className="break-all font-mono text-sm font-semibold text-foreground">
              {target}
            </span>
            <span className="inline-flex items-center gap-1 rounded-full border border-border bg-muted/40 px-2 py-0.5 font-mono text-[11px] tabular-nums text-muted-foreground">
              <ArrowRight className="size-3" aria-hidden="true" />
              {resolveMs != null ? `${resolveMs.toFixed(1)} ms` : t('dns.completed')}
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 text-[11px] tabular-nums text-muted-foreground">
            {v4Count > 0 && (
              <Badge variant="secondary" className="font-normal">
                IPv4 ×{v4Count}
              </Badge>
            )}
            {v6Count > 0 && (
              <Badge variant="secondary" className="font-normal">
                IPv6 ×{v6Count}
              </Badge>
            )}
            {fakeCount > 0 && (
              <Badge variant="outline" className="border-brand/35 bg-brand/10 font-normal text-brand">
                FakeIP ×{fakeCount}
              </Badge>
            )}
          </div>
        </div>

        {domain && (
          <div className="flex flex-wrap items-center gap-2 border-t border-border/60 pt-2.5">
            <span className="shrink-0 text-[11px] text-muted-foreground">GEOSITE</span>
            {siteCategories?.length ? (
              <ul className="flex flex-wrap gap-1.5">
                {siteCategories.map((code) => (
                  <li key={code}>
                    <Badge variant="secondary" className="font-mono text-[11px] font-normal">
                      {code}
                    </Badge>
                  </li>
                ))}
              </ul>
            ) : (
              <span className="text-[11px] text-muted-foreground">
                {siteCategories ? t('dns.geositeNoMatch') : t('dns.geositeUnavailable')}
              </span>
            )}
          </div>
        )}
      </div>

      {addresses.length > 0 && (
        <div className="grid gap-3 lg:grid-cols-2">
          {addresses.map((address) => (
            <AddressCard
              key={address.ip}
              address={address}
              geoIpAvailable={geoIpBuildEpoch !== null}
            />
          ))}
        </div>
      )}

      <p className="text-xs leading-relaxed text-muted-foreground">
        {t('dns.footnote')}
        {geoIpBuildEpoch !== null && (
          <>{t('dns.geoIpDate', { date: new Date(geoIpBuildEpoch * 1000).toISOString().slice(0, 10) })}</>
        )}
      </p>
    </div>
  )
}
