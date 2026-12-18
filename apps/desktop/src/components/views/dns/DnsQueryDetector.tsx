import { useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowRight, Info, LoaderCircle, ScanSearch } from 'lucide-react'
import { Copyable } from '@/components/common/Copyable'
import { backend, type DnsDetection } from '@/lib/backend'
import { cleanSettings } from '@/lib/config-form'
import { isDnsLookupStatusOk, parseDnsLookupAnswer, type ParsedDnsLookup } from '@/lib/dns-status-bars'
import { mockDnsDetection, mockDnsQuery } from '@/lib/mock/mock-connections'
import { toEngineConfig } from '@/lib/settings'
import type { RoutingMode, Settings } from '@/types'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'

const RECORD_TYPES = ['A', 'AAAA', 'HTTPS', 'CNAME', 'MX', 'TXT', 'PTR'] as const

const MATCH_KEY_MAP = {
  'domain.name': 'domain_name',
  'domain.suffix': 'domain_suffix',
  'domain.geo': 'domain_geo',
  'query.type': 'query_type',
  inline_script: 'inline_script',
  fallback: 'fallback',
  all: 'all',
  trafficRules: 'trafficRules',
} as const satisfies Record<DnsDetection['matchedBy'], string>

type DetectionState = {
  scope: 'common' | RoutingMode
  domain: string
  recordType: string
  strategy?: DnsDetection
  strategyError?: string
  lookup?: ParsedDnsLookup
  elapsedMs?: number
  lookupError?: string
  staleQuery?: boolean
}

export function DnsQueryDetector({
  settings,
  dnsScope,
  dirty,
  busy,
}: {
  settings: Settings
  dnsScope: 'common' | RoutingMode
  dirty: boolean
  busy: boolean
}) {
  const { t } = useTranslation(['dns', 'common'])
  const matchLabel = (by: DnsDetection['matchedBy']) => t(`detector.matchBy.${MATCH_KEY_MAP[by]}`)
  const [open, setOpen] = useState(false)
  const [domain, setDomain] = useState('')
  const [recordType, setRecordType] = useState<(typeof RECORD_TYPES)[number]>('A')
  const [running, setRunning] = useState(false)
  const [error, setError] = useState('')
  const [result, setResult] = useState<DetectionState | null>(null)
  const generation = useRef(0)

  const mockPreview = !backend && import.meta.env.DEV && new URLSearchParams(window.location.search).has('mock')

  const detect = async () => {
    const trimmed = domain.trim()
    if (!trimmed) {
      setError(t('detector.errors.domainRequired'))
      return
    }
    if (!backend && !mockPreview) {
      setError(t('detector.errors.noBackend'))
      return
    }
    const request = ++generation.current
    setRunning(true)
    setError('')

    if (mockPreview) {
      const strategy = mockDnsDetection(settings, dnsScope, trimmed, recordType)
      const lookup = parseDnsLookupAnswer(mockDnsQuery(trimmed, recordType, strategy.fakeIp))
      setResult({
        scope: dnsScope,
        domain: trimmed,
        recordType,
        staleQuery: false,
        strategy,
        lookup,
        elapsedMs: strategy.fakeIp ? 1 : 24,
      })
      setRunning(false)
      return
    }

    const cleaned = cleanSettings({
      ...settings,
      dns: settings.dns,
      routing: settings.routing,
    })
    const engineConfig = toEngineConfig({ ...settings, ...cleaned })
    const mode = dnsScope === 'common' ? null : dnsScope

    const strategyPromise = backend!.detectDns
      ? backend!.detectDns(engineConfig, mode, trimmed, recordType).then(
          (strategy) => ({ strategy }),
          (reason) => ({ strategyError: typeof reason === 'string' ? reason : t('detector.errors.strategyFailed') }),
        )
      : Promise.resolve({})

    const lookupPromise = backend!.dnsQuery
      ? (() => {
          const started = performance.now()
          return backend!.dnsQuery(trimmed, recordType).then(
            ({ answer }) => ({
              lookup: parseDnsLookupAnswer(answer),
              elapsedMs: Math.max(1, Math.round(performance.now() - started)),
            }),
            (reason) => ({ lookupError: typeof reason === 'string' ? reason : t('detector.errors.lookupFailed') }),
          )
        })()
      : Promise.resolve({})

    const [strategyPart, lookupPart] = await Promise.all([strategyPromise, lookupPromise])
    if (request !== generation.current) return
    setResult({
      scope: dnsScope,
      domain: trimmed,
      recordType,
      staleQuery: dirty || (dnsScope !== 'common' && dnsScope !== (settings.routing?.mode ?? 'rule')),
      ...strategyPart,
      ...lookupPart,
    })
    setRunning(false)
  }

  const visibleResult = result?.scope === dnsScope ? result : null
  const statusOk = isDnsLookupStatusOk(visibleResult?.lookup?.status)

  return (
    <>
      <Button type="button" variant="outline" size="sm" onClick={() => setOpen(true)}>
        <ScanSearch data-icon="inline-start" />{t('detector.button')}
      </Button>
      <Sheet open={open} onOpenChange={setOpen}>
        <SheetContent>
          <div className="border-b border-border p-5 pr-12">
            <div className="flex items-center gap-2">
              <SheetTitle className="text-[15px] font-semibold">{t('detector.title')}</SheetTitle>
              <TooltipProvider>
                <Tooltip>
                  <TooltipTrigger
                    render={
                      <button
                        type="button"
                        aria-label={t('detector.infoAria')}
                        className="inline-flex size-5 cursor-pointer items-center justify-center rounded text-muted-foreground outline-none transition-colors hover:text-foreground focus-visible:ring-1 focus-visible:ring-brand"
                      >
                        <Info className="size-3.5" />
                      </button>
                    }
                  />
                  <TooltipContent side="bottom" className="max-w-72 leading-relaxed">
                    {t('detector.infoTooltip')}
                  </TooltipContent>
                </Tooltip>
              </TooltipProvider>
            </div>
            <SheetDescription className="sr-only">
              {t('detector.infoTooltip')}
            </SheetDescription>
          </div>
          <div className="flex flex-wrap items-center gap-2 border-b border-border p-5">
            <Input
              aria-label={t('detector.domainAria')}
              value={domain}
              disabled={busy || running}
              placeholder={t('detector.domainPlaceholder')}
              className="min-w-44 flex-1 font-mono text-xs"
              onChange={(event) => {
                setDomain(event.target.value)
                if (error) setError('')
              }}
              onKeyDown={(event) => {
                if (event.key === 'Enter') {
                  event.preventDefault()
                  event.stopPropagation()
                  void detect()
                }
              }}
            />
            <Select
              value={recordType}
              items={RECORD_TYPES.map((type) => ({ value: type, label: type }))}
              onValueChange={(value) => {
                if (value) setRecordType(value as (typeof RECORD_TYPES)[number])
              }}
            >
              <SelectTrigger aria-label={t('detector.recordTypeAria')} className="w-24" disabled={busy || running}>
                <SelectValue />
              </SelectTrigger>
              <SelectContent alignItemWithTrigger={false}>
                {RECORD_TYPES.map((type) => (
                  <SelectItem key={type} value={type}>
                    {type}
                  </SelectItem>
                ))}
              </SelectContent>
            </Select>
            <Button
              type="button"
              size="sm"
              disabled={busy || running || !domain.trim()}
              onClick={() => void detect()}
            >
              {running ? <LoaderCircle data-icon="inline-start" className="animate-spin" /> : <ScanSearch data-icon="inline-start" />}
              {running ? t('detector.testing') : t('common:actions.test')}
            </Button>
          </div>
          <div className="min-h-0 flex-1 space-y-3 overflow-y-auto overscroll-contain p-5">
            {!error && !visibleResult && (
              <p className="py-10 text-center text-[13px] text-muted-foreground">{t('detector.emptyHint')}</p>
            )}
      {error && (
        <p role="alert" className="text-xs text-destructive">
          {error}
        </p>
      )}
      {visibleResult && (
        <div className="space-y-2.5 text-xs">
          {/* 1. Query request node */}
          <div className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-border bg-muted/20 px-3.5 py-2.5">
            <div className="flex min-w-0 items-center gap-2">
              <span className="size-2 shrink-0 rounded-full bg-brand" aria-hidden="true" />
              <span className="break-all font-mono font-medium text-foreground">
                {visibleResult.domain}
              </span>
            </div>
            <Badge variant="secondary" className="shrink-0 font-mono font-normal">
              {visibleResult.recordType}
            </Badge>
          </div>

          {/* 2. Routing decision and upstream pipeline */}
          {(visibleResult.strategy || visibleResult.strategyError) && (
            <>
              <div className="flex justify-center text-muted-foreground/50" aria-hidden="true">
                <ArrowDown className="size-3.5" />
              </div>
              <div className="space-y-2.5 rounded-xl border border-border bg-card p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-foreground">{t('detector.decisionTitle')}</span>
                  {visibleResult.strategy && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <Badge variant="secondary" className="font-normal">
                        {visibleResult.strategy.matchedIndex !== null
                          ? t('detector.matchedRuleBadge', { number: visibleResult.strategy.matchedIndex + 1, matchBy: matchLabel(visibleResult.strategy.matchedBy) })
                          : matchLabel(visibleResult.strategy.matchedBy)}
                      </Badge>
                      <Badge
                        variant="outline"
                        className={
                          visibleResult.strategy.fakeIp
                            ? 'border-brand/35 bg-brand/10 font-normal text-brand'
                            : 'font-normal text-muted-foreground'
                        }
                      >
                        {t(visibleResult.strategy.fakeIp ? 'detector.fakeIpBadge' : 'detector.realResolutionBadge')}
                      </Badge>
                    </div>
                  )}
                </div>

                {visibleResult.strategyError ? (
                  <p className="text-destructive">{visibleResult.strategyError}</p>
                ) : visibleResult.strategy!.upstream.length > 0 ? (
                  <div className="space-y-1.5">
                    <div className="text-[11px] text-muted-foreground">{t('detector.upstreamChain')}</div>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {visibleResult.strategy!.upstream.map((server, idx) => (
                        <div key={`${server}-${idx}`} className="inline-flex items-center gap-1.5">
                          {idx > 0 && (
                            <ArrowRight
                              className="size-3 shrink-0 text-muted-foreground/60"
                              aria-hidden="true"
                            />
                          )}
                          <span className="inline-flex items-center gap-1.5 rounded-lg border border-border/80 bg-muted/35 px-2.5 py-1 font-mono text-[11px] text-foreground">
                            <span className="text-[10px] text-muted-foreground">{idx + 1}</span>
                            <span>{server}</span>
                          </span>
                        </div>
                      ))}
                    </div>
                  </div>
                ) : (
                  <p className="text-muted-foreground">{t('detector.noUpstream')}</p>
                )}
              </div>
            </>
          )}

          {/* 3. Live resolution response */}
          {(visibleResult.lookup || visibleResult.lookupError) && (
            <>
              <div className="flex justify-center text-muted-foreground/50" aria-hidden="true">
                <ArrowDown className="size-3.5" />
              </div>
              <div className="space-y-2.5 rounded-xl border border-border bg-card p-3.5">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="font-medium text-foreground">
                    {t('detector.responseTitle')}
                    {visibleResult.staleQuery && (
                      <span className="ml-2 font-normal text-muted-foreground">{t('detector.staleConfigHint')}</span>
                    )}
                  </span>
                  <div className="flex items-center gap-2">
                    {visibleResult.lookup?.status && (
                      <Badge
                        variant="outline"
                        className={
                          statusOk
                            ? 'border-emerald-500/30 bg-emerald-500/10 font-normal text-emerald-700 dark:text-emerald-400'
                            : 'border-destructive/35 bg-destructive/10 font-normal text-destructive'
                        }
                      >
                        {visibleResult.lookup.status}
                      </Badge>
                    )}
                    {visibleResult.elapsedMs != null && (
                      <span className="rounded-md bg-muted/60 px-1.5 py-0.5 font-mono text-[11px] tabular-nums text-foreground/85">
                        {visibleResult.elapsedMs} ms
                      </span>
                    )}
                  </div>
                </div>
                {visibleResult.lookupError ? (
                  <p className="text-muted-foreground">{visibleResult.lookupError}</p>
                ) : visibleResult.lookup?.records.length ? (
                  <ul className="space-y-1.5">
                    {visibleResult.lookup.records.map((line, index) => (
                      <li
                        key={index}
                        className="rounded-lg border border-border/60 bg-muted/20 px-2.5 py-1.5 font-mono text-[11px] text-foreground/90"
                      >
                        <Copyable value={line} className="break-all" />
                      </li>
                    ))}
                  </ul>
                ) : (
                  <p className="text-muted-foreground">
                    {t(visibleResult.lookup?.truncated ? 'detector.responseTruncated' : 'detector.noRecords')}
                  </p>
                )}
              </div>
            </>
          )}
        </div>
      )}
          </div>
        </SheetContent>
      </Sheet>
    </>
  )
}
