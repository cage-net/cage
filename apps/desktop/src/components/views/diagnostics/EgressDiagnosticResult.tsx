import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowRight, Globe, Network } from 'lucide-react'
import { Copyable } from '@/components/common/Copyable'
import { CountryFlag } from '@/components/common/CountryFlag'
import { Badge } from '@/components/ui/badge'
import { countryFromCode } from '@/lib/countries'
import { canLoadIpInfo, loadIpInfo, type IpInfo } from '@/lib/ip-info'
import type { EgressIpLookup, EgressReport, EgressStack } from '@/lib/network-diagnostics'
import { cn } from '@/lib/utils'

function countryName(code: string | null | undefined) {
  if (!code) return null
  return countryFromCode(code)?.name ?? code
}

function formatLocation(country?: string | null, region?: string | null, city?: string | null) {
  const parts = [countryName(country), region, city]
    .filter((item): item is string => !!item && item.trim() !== '')
    .filter((item, index, list) => list.indexOf(item) === index)
  return parts.join(' · ')
}

function formatInterfaceLabel(iface?: string | null, service?: string | null) {
  if (service && iface && service !== iface) return `${service} (${iface})`
  return service || iface || null
}

function useEnrichedIp(ip: string | null | undefined) {
  const [result, setResult] = useState<{ ip: string; info: IpInfo | null } | null>(null)
  useEffect(() => {
    if (!ip || !canLoadIpInfo()) return
    let active = true
    void loadIpInfo(ip).then((info) => {
      if (active) setResult({ ip, info })
    })
    return () => {
      active = false
    }
  }, [ip])
  return ip && result?.ip === ip ? result.info : null
}

function StackCard({ stack, title }: { stack: EgressStack; title: string }) {
  const { t } = useTranslation('diagnostics')
  const offline = useEnrichedIp(stack.publicIp)
  const country = stack.country ?? offline?.country ?? null
  const asn = stack.asn ?? offline?.asn ?? null
  const organization = stack.organization ?? offline?.organization ?? null
  const network = stack.network ?? offline?.network ?? null
  const location = formatLocation(country, stack.region, stack.city)
  const ifaceLabel = formatInterfaceLabel(stack.interface, stack.service)
  const isDirectPublic = Boolean(stack.localIp && stack.publicIp && stack.localIp === stack.publicIp)
  const probePoint = [stack.serverLocation, stack.provider].filter(Boolean).join(' · ')

  return (
    <article className="space-y-3.5 rounded-xl border border-border p-4 text-xs">
      <div className="flex items-start justify-between gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <h4 className="text-[13px] font-semibold text-foreground">{title}</h4>
          <Badge
            variant="outline"
            className={cn(
              'font-normal',
              stack.status === 'ok'
                ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                : stack.status === 'failed'
                  ? 'border-destructive/35 bg-destructive/10 text-destructive'
                  : 'border-border bg-muted/50 text-muted-foreground',
            )}
          >
            {t(`egress.stackStatus.${stack.status}`)}
          </Badge>
          {stack.status === 'ok' && stack.localIp && stack.publicIp && (
            <span
              className={cn(
                'rounded-full border px-2 py-0.25 text-[10px]',
                isDirectPublic
                  ? 'border-emerald-500/25 bg-emerald-500/8 text-emerald-700 dark:text-emerald-400'
                  : 'border-border bg-muted/40 text-muted-foreground',
              )}
            >
              {isDirectPublic ? t('egress.directPublicBadge') : t('egress.natBadge')}
            </span>
          )}
        </div>
        {stack.latencyMs !== null && (
          <span className="shrink-0 font-mono tabular-nums text-muted-foreground">
            {stack.latencyMs.toFixed(0)} ms
          </span>
        )}
      </div>

      {stack.status === 'ok' && stack.publicIp ? (
        <>
          {/* Egress path bar: local source → public egress → probe endpoint */}
          <div className="space-y-2.5 rounded-lg border border-border/70 bg-muted/15 p-3">
            <div className="flex flex-wrap items-center gap-2">
              {country && <CountryFlag code={country} decorative />}
              <Copyable
                value={stack.publicIp}
                persistent
                className="font-mono text-sm font-semibold text-foreground"
              />
            </div>

            {stack.localIp && (
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-muted-foreground">
                <span className="inline-flex items-center gap-1">
                  <Network className="size-3 shrink-0" aria-hidden="true" />
                  <Copyable value={stack.localIp} className="font-mono text-foreground/80" />
                  {ifaceLabel && <span>· {ifaceLabel}</span>}
                </span>
                <ArrowRight className="size-3 shrink-0 text-muted-foreground/60" aria-hidden="true" />
                <span>{isDirectPublic ? t('egress.directPublicFlow') : t('egress.natFlow')}</span>
                {probePoint && (
                  <>
                    <ArrowRight className="size-3 shrink-0 text-muted-foreground/60" aria-hidden="true" />
                    <span className="truncate">{probePoint}</span>
                  </>
                )}
              </div>
            )}
          </div>

          {/* Geolocation and network info chips */}
          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            {location && (
              <span className="rounded-md bg-muted/55 px-2 py-1 text-foreground/90">{location}</span>
            )}
            {asn !== null && (
              <span className="rounded-md bg-muted/55 px-2 py-1 font-mono text-foreground/85">
                AS{asn}
              </span>
            )}
            {organization && (
              <span className="rounded-md bg-muted/55 px-2 py-1 text-foreground/85">
                {organization}
              </span>
            )}
            {network && (
              <span className="rounded-md bg-muted/40 px-2 py-1 font-mono text-muted-foreground">
                {network}
              </span>
            )}
          </div>
        </>
      ) : (
        <div className="space-y-2">
          <p className={stack.status === 'failed' ? 'text-destructive' : 'text-muted-foreground'}>
            {stack.error || t('egress.noPublicIp')}
          </p>
          {(stack.localIp || ifaceLabel) && (
            <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-muted-foreground">
              <span>{t('egress.localSourceIp')}</span>
              {stack.localIp ? (
                <Copyable value={stack.localIp} className="font-mono text-foreground/80" />
              ) : (
                <span>—</span>
              )}
              {ifaceLabel && <span>· {ifaceLabel}</span>}
            </div>
          )}
        </div>
      )}
    </article>
  )
}

function LookupCard({ lookup }: { lookup: EgressIpLookup }) {
  const { t } = useTranslation(['diagnostics', 'common'])
  const offline = useEnrichedIp(lookup.ip)
  const lan = lookup.lan || (offline?.lan ?? false)
  const country = lan ? null : (lookup.country ?? offline?.country ?? null)
  const asn = lan ? null : (lookup.asn ?? offline?.asn ?? null)
  const organization = lan ? null : (lookup.organization ?? offline?.organization ?? null)
  const network = lan ? null : (lookup.network ?? offline?.network ?? null)
  const countryLabel = countryName(country)

  return (
    <div className="@container space-y-4">
      <div className="space-y-3.5 rounded-xl border border-border p-5 text-xs">
        <div className="flex items-start justify-between gap-3">
          <div className="flex min-w-0 flex-wrap items-center gap-2">
            {!lan && country && <CountryFlag code={country} decorative />}
            <Copyable
              value={lookup.ip}
              persistent
              className="font-mono text-base font-semibold text-foreground"
            />
          </div>
          <div className="flex shrink-0 items-center gap-1.5">
            <Badge variant="secondary" className="font-normal">
              {lookup.family === 'ipv6' ? 'IPv6' : 'IPv4'}
            </Badge>
            {lan && (
              <Badge variant="outline" className="font-normal">
                {t('egress.lanReservedBadge')}
              </Badge>
            )}
          </div>
        </div>
        <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
          <span className="rounded-md bg-muted/55 px-2.5 py-1 text-foreground">
            {lan ? t('common:labels.lan') : countryLabel || t('egress.unlistedRegion')}
          </span>
          {asn !== null && (
            <span className="rounded-md bg-muted/55 px-2.5 py-1 font-mono text-foreground/85">
              AS{asn}
            </span>
          )}
          {organization && (
            <span className="rounded-md bg-muted/55 px-2.5 py-1 text-foreground/85">
              {organization}
            </span>
          )}
          {network && (
            <span className="rounded-md bg-muted/40 px-2.5 py-1 font-mono text-muted-foreground">
              {network}
            </span>
          )}
        </div>
      </div>
      <p className="text-xs text-muted-foreground">{t('egress.lookupFootnote')}</p>
    </div>
  )
}

export function EgressDiagnosticResult({
  report,
  running = false,
}: {
  report: EgressReport | null
  running?: boolean
}) {
  const { t } = useTranslation('diagnostics')
  if (!report) {
    if (!running) return null
    return (
      <div className="space-y-4 rounded-xl border border-border p-5">
        <div className="flex items-start justify-between gap-3">
          <div className="flex items-center gap-2.5">
            <span className="relative flex size-4 items-center justify-center">
              <span className="absolute inline-flex size-full rounded-full bg-brand/35 animate-ping motion-reduce:animate-none" />
              <span className="relative size-2 rounded-full bg-brand" />
            </span>
            <div>
              <h3 className="text-base font-semibold text-foreground">{t('egress.probingTitle')}</h3>
              <p className="mt-0.5 text-xs text-muted-foreground">
                {t('egress.probingSubtitle')}
              </p>
            </div>
          </div>
          <Badge variant="outline" className="border-brand/35 bg-brand/10 font-normal text-brand">
            {t('egress.probingBadge')}
          </Badge>
        </div>
        <div className="grid gap-3 sm:grid-cols-2">
          {[t('egress.ipv4Title'), t('egress.ipv6Title')].map((label) => (
            <div key={label} className="space-y-2 rounded-lg border border-border/60 bg-muted/15 p-3.5">
              <div className="text-xs font-medium text-muted-foreground">{label}</div>
              <div className="h-2 w-2/3 rounded-full bg-muted animate-pulse motion-reduce:animate-none" />
              <div className="h-2 w-1/2 rounded-full bg-muted/70 animate-pulse motion-reduce:animate-none" />
            </div>
          ))}
        </div>
      </div>
    )
  }

  if (report.mode === 'lookup' && report.lookup) {
    return <LookupCard lookup={report.lookup} />
  }

  const local = report.local
  const primaryInterface = formatInterfaceLabel(local?.interface, local?.service)
  const stacks = [
    ...(report.ipv4 ? [{ key: 'ipv4', title: t('egress.ipv4Title'), stack: report.ipv4 }] : []),
    ...(report.ipv6 ? [{ key: 'ipv6', title: t('egress.ipv6Title'), stack: report.ipv6 }] : []),
  ]
  const v4Ok = report.ipv4?.status === 'ok'
  const v6Ok = report.ipv6?.status === 'ok'
  const stackSummary =
    v4Ok && v6Ok
      ? t('egress.dualStackOk')
      : v4Ok
        ? t('egress.ipv4OnlyOk')
        : v6Ok
          ? t('egress.ipv6OnlyOk')
          : t('egress.noEgress')

  return (
    <div className="@container space-y-4">
      {local && (
        <div className="space-y-3 rounded-xl border border-border bg-muted/15 p-4 text-xs">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-2">
              <Globe className="size-3.5 text-muted-foreground" aria-hidden="true" />
              <h4 className="font-semibold text-foreground">
                {primaryInterface || local.configuredInterface || t('egress.defaultInterface')}
              </h4>
              {local.configuredInterface && (
                <Badge variant="outline" className="font-normal">
                  {t('egress.bypassInterface', { name: local.configuredInterface })}
                </Badge>
              )}
            </div>
            <Badge
              variant="outline"
              className={cn(
                'font-normal',
                v4Ok || v6Ok
                  ? 'border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-400'
                  : 'border-border bg-muted/50 text-muted-foreground',
              )}
            >
              {stackSummary}
            </Badge>
          </div>
          <div className="flex flex-wrap items-center gap-x-5 gap-y-1.5 text-[11px] text-muted-foreground">
            <span className="inline-flex items-center gap-1.5">
              <span>{t('egress.localIpv4')}</span>
              <span className="font-mono text-foreground/85">
                {local.ipv4 ? <Copyable value={local.ipv4} /> : '—'}
              </span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span>{t('egress.localIpv6')}</span>
              <span className="font-mono text-foreground/85">
                {local.ipv6 ? <Copyable value={local.ipv6} /> : '—'}
              </span>
            </span>
          </div>
        </div>
      )}

      {stacks.length > 0 && (
        <div className={cn('grid gap-4', stacks.length > 1 && '@xl:grid-cols-2')}>
          {stacks.map(({ key, title, stack }) => (
            <StackCard key={key} title={title} stack={stack} />
          ))}
        </div>
      )}

      <p className="text-xs leading-relaxed text-muted-foreground">
        {t('egress.footnote')}
      </p>
    </div>
  )
}
