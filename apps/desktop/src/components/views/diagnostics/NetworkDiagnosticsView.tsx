import { useEffect, useId, useRef, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown, ChevronUp, Download, SlidersHorizontal } from 'lucide-react'
import { useRouteTab } from '@/hooks/use-route-tab'
import type { ProxyNode, ProxyStatus } from '@/types'
import { usePageVisible } from '@/hooks/use-page-visible'
import { formatTime } from '@/lib/format'
import { diagnosticsCall, diagnosticsMocked, mockDiagnosticIpInfo } from '@/lib/mock/mock-diagnostics'
import { diagnosticExport, getDiagnosticStageLabel, getDiagnosticStateLabel, getDiagnosticToolLabel, getDiagnosticTools, getStunServers, mergeDiagnostic, STUN_SERVER_PRESETS, type DiagnosticFamily, type DiagnosticParams, type DiagnosticSnapshot, type DiagnosticTool } from '@/lib/network-diagnostics'
import { Iperf3DiagnosticResult } from './Iperf3DiagnosticResult'
import { DnsExitDiagnosticResult } from './DnsExitDiagnosticResult'
import { DnsDiagnosticResult } from './DnsDiagnosticResult'
import { EchDiagnosticResult } from './EchDiagnosticResult'
import { EgressDiagnosticResult } from './EgressDiagnosticResult'
import { HttpDiagnosticResult } from './HttpDiagnosticResult'
import { PathMtuDiagnosticResult } from './PathMtuDiagnosticResult'
import { PingDiagnosticResult } from './PingDiagnosticResult'
import { StunDiagnosticResult } from './StunDiagnosticResult'
import { TcpDiagnosticResult } from './TcpDiagnosticResult'
import { TracerouteHopList } from './TracerouteHopList'
import { TracerouteMap } from './TracerouteMap'
import { PageTabs } from '@/components/layout/PageTabs'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { OptionCombobox } from '@/components/common/OptionCombobox'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import type { RouteCanvasFocus } from '@/components/routes/RouteCanvas'
import { countryCenter, type LngLat } from '@/lib/route-map'
import { optimalCenter, useTracerouteMap } from '@/lib/traceroute-map'

const initial = (tool: DiagnosticTool): DiagnosticParams => ({ tool, ...(tool === 'iperf3' ? { iperf3: { direction: 'download' as const, durationSecs: 10, streams: 1 } } : {}), target: tool === 'dnsLeak' ? 'dnsleak.dev' : tool === 'stun' || tool === 'nat' ? STUN_SERVER_PRESETS[0].host : '', dnsScope: 'system', port: tool === 'iperf3' ? 5201 : tool === 'stun' || tool === 'nat' ? 3478 : undefined, family: tool === 'stun' || tool === 'nat' ? 'ipv4' : 'auto', maxHops: 30, maxMtu: 1500, timeoutMs: tool === 'http' ? 15000 : tool === 'traceroute' ? 1000 : tool === 'ping' ? 2000 : tool === 'pathMtu' ? 1500 : tool === 'stun' || tool === 'nat' ? 3000 : 5000, attempts: tool === 'ping' ? 10 : tool === 'nat' || tool === 'pathMtu' ? 1 : 3, method: 'GET' })
const ms = (value: number | null) => value === null ? '—' : `${value.toFixed(1)} ms`

export function NetworkDiagnosticsView({ status, proxies }: { status: ProxyStatus | null; proxies: ProxyNode[] }) {
  const { t } = useTranslation(['diagnostics', 'common'])
  const families = [{ value: 'auto', label: t('view.options.familyAuto') }, { value: 'ipv4', label: 'IPv4' }, { value: 'ipv6', label: 'IPv6' }]
  const stunServers = getStunServers()
  const diagnosticTools = getDiagnosticTools()
  const formId = useId()
  const [tool, setTool] = useRouteTab<DiagnosticTool>('traceroute')
  const [drafts, setDrafts] = useState<Record<DiagnosticTool, DiagnosticParams>>({ traceroute: initial('traceroute'), ping: initial('ping'), pathMtu: initial('pathMtu'), dns: initial('dns'), tcp: { ...initial('tcp'), port: 443 }, http: initial('http'), stun: initial('stun'), nat: initial('nat'), dnsLeak: initial('dnsLeak'), iperf3: initial('iperf3'), egress: { ...initial('egress'), attempts: 1 }, ech: { ...initial('ech'), target: 'defo.ie' } })
  const [records, setRecords] = useState<Partial<Record<DiagnosticTool, DiagnosticSnapshot>>>({})
  const [optionsOpen, setOptionsOpen] = useState(false)
  const [detailsOpen, setDetailsOpen] = useState(false)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [traceSelection, setTraceSelection] = useState<{ id: string; country: string | null; ttl: number | null } | null>(null)
  const [traceHoveredCountry, setTraceHoveredCountry] = useState<{ id: string; country: string } | null>(null)
  const [traceHoveredTtl, setTraceHoveredTtl] = useState<{ id: string; ttl: number } | null>(null)
  const [traceFocus, setTraceFocus] = useState<RouteCanvasFocus | null>(null)
  const generation = useRef(0)
  const mounted = useRef(true)
  const visible = usePageVisible()
  const stunTool = tool === 'stun' || tool === 'nat'
  const supported = (diagnosticsMocked || !!status?.capabilities?.includes('networkDiagnostics')) && (!stunTool || diagnosticsMocked || !!status?.capabilities?.includes(tool === 'stun' ? 'stunDiagnostics' : 'natDiagnostics')) && (tool !== 'pathMtu' || diagnosticsMocked || !!status?.capabilities?.includes('pathMtuDiagnostics')) && (tool !== 'iperf3' || diagnosticsMocked || !!status?.capabilities?.includes('iperf3Diagnostics')) && (tool !== 'dnsLeak' || diagnosticsMocked || !!status?.capabilities?.includes('dnsLeakDiagnostics')) && (tool !== 'egress' || diagnosticsMocked || !!status?.capabilities?.includes('egressDiagnostics')) && (tool !== 'ech' || diagnosticsMocked || !!status?.capabilities?.includes('echDiagnostics'))
  const draft = drafts[tool], record = records[tool]?.instanceId === status?.instanceId ? records[tool] : undefined
  const running = record?.state === 'running'
  const update = (patch: Partial<DiagnosticParams>) => setDrafts((current) => ({ ...current, [tool]: { ...current[tool], ...patch } }))
  const accept = (snapshot: DiagnosticSnapshot) => setRecords((current) => ({ ...current, [snapshot.params.tool]: mergeDiagnostic(current[snapshot.params.tool], snapshot) }))

  useEffect(() => { const lifetime = mounted, epoch = generation; lifetime.current = true; return () => { lifetime.current = false; epoch.current++ } }, [])
  useEffect(() => {
    if (!diagnosticsCall || !supported || !visible) return
    let active = true
    let timer: ReturnType<typeof setTimeout>
    const poll = async () => {
      const observed = generation.current
      try {
        const snapshots = await diagnosticsCall!({ operation: 'list' }) as DiagnosticSnapshot[]
        if (active && observed === generation.current) {
          setRecords((current) => {
            const next = { ...current }
            for (const snapshot of snapshots) if (snapshot.instanceId === status?.instanceId) next[snapshot.params.tool] = mergeDiagnostic(next[snapshot.params.tool], snapshot)
            return next
          })
        }
      } catch (reason) { if (active && observed === generation.current) setError(String(reason)) }
      if (active) timer = setTimeout(() => void poll(), 1000)
    }
    void poll()
    return () => { active = false; clearTimeout(timer) }
  }, [supported, visible, status?.instanceId])

  async function start(event: FormEvent) {
    event.preventDefault()
    if (!diagnosticsCall || status?.revision === undefined || !status.instanceId) return
    generation.current++; setBusy(true); setError('')
    try {
      const params = { ...draft, target: draft.target.trim(), proxyId: tool === 'http' || tool === 'iperf3' ? draft.proxyId : undefined }
      const result = await diagnosticsCall({ operation: 'start', params, expectedRevision: status.revision, expectedInstance: status.instanceId }) as DiagnosticSnapshot
      if (mounted.current) accept(result)
    } catch (reason) { if (mounted.current) setError(String(reason)) }
    finally { if (mounted.current) setBusy(false) }
  }
  async function stop() {
    if (!diagnosticsCall || !record) return
    generation.current++; setBusy(true); setError('')
    try { const result = await diagnosticsCall({ operation: 'cancel', id: record.id }) as DiagnosticSnapshot; if (mounted.current) accept(result) }
    catch (reason) { if (mounted.current) setError(String(reason)) }
    finally { if (mounted.current) setBusy(false) }
  }
  function download() {
    if (!record) return
    const blob = new Blob([diagnosticExport(record)], { type: 'application/json' })
    const url = URL.createObjectURL(blob), link = document.createElement('a')
    link.href = url; link.download = `cage-diagnostic-${record.params.tool}-${record.startedAt}.json`; link.click()
    setTimeout(() => URL.revokeObjectURL(url), 1000)
  }
  const currentRecord = record?.instanceId === status?.instanceId ? record : undefined
  const traceRecord = currentRecord?.params.tool === 'traceroute' ? currentRecord : undefined
  const { map: traceMap, geoSupported: traceGeoSupported } = useTracerouteMap(
    traceRecord?.report.hops ?? [],
    traceRecord?.report.selectedIp,
    mockDiagnosticIpInfo,
  )
  const activeTraceSelection = traceSelection && traceSelection.id === traceRecord?.id ? traceSelection : null
  const selectedTraceCountry = activeTraceSelection?.country ?? null
  const selectedTraceTtl = activeTraceSelection?.ttl ?? null
  const hoveredTraceCountry = traceHoveredCountry && traceHoveredCountry.id === traceRecord?.id ? traceHoveredCountry.country : null
  const hoveredTraceTtl = traceHoveredTtl && traceHoveredTtl.id === traceRecord?.id ? traceHoveredTtl.ttl : null
  const activeTraceCountry = hoveredTraceCountry ?? selectedTraceCountry
  const flyTraceTo = (at?: LngLat) => {
    if (!at) return
    setTraceFocus((current) => ({ at, id: (current?.id ?? 0) + 1 }))
  }

  const startDisabled = busy || (tool !== 'egress' && !draft.target.trim()) || ((tool === 'tcp' || tool === 'iperf3' || stunTool) && !draft.port) || status?.revision === undefined || !status?.instanceId
  const startLabel = busy ? t('view.actions.working') : tool === 'egress' ? (draft.target.trim() ? t('view.actions.lookupIp') : currentRecord ? t('view.actions.retest') : t('view.actions.start')) : t('view.actions.start')
  const probeMethod = currentRecord?.params.tool === 'traceroute'
    ? (currentRecord.report.traceMethod === 'icmp' ? 'ICMP' : currentRecord.report.traceMethod === 'udp' ? 'UDP' : null)
    : currentRecord?.params.tool === 'ping' && currentRecord.report.ping
      ? `ICMP · ${currentRecord.report.selectedIp?.includes(':') ? 'IPv6' : 'IPv4'}`
      : currentRecord?.params.tool === 'pathMtu' && currentRecord.report.pathMtu
        ? `ICMP DF · ${currentRecord.report.selectedIp?.includes(':') ? 'IPv6' : 'IPv4'}`
        : null
  const summaryItems = currentRecord ? [
    currentRecord.report.selectedIp ? { key: 'ip', text: currentRecord.report.selectedIp, mono: true } : null,
    currentRecord.pathName ? { key: 'path', text: currentRecord.pathName, mono: false } : null,
    probeMethod ? { key: 'method', text: probeMethod, mono: false } : null,
    currentRecord.report.resolveMs !== null ? { key: 'resolve', text: t('view.summary.resolve', { ms: ms(currentRecord.report.resolveMs) }), mono: false } : null,
  ].filter((item): item is { key: string; text: string; mono: boolean } => item !== null) : []
  const statusDotClass = currentRecord?.state === 'running'
    ? 'bg-brand animate-pulse'
    : currentRecord?.state === 'failed' || currentRecord?.error
      ? 'bg-destructive'
      : currentRecord?.state === 'cancelled'
        ? 'bg-muted-foreground'
        : 'bg-emerald-500'
  const joinedActionButton = running ? (
    <Button
      size="sm"
      type="button"
      variant="ghost"
      disabled={busy}
      onClick={() => void stop()}
      className="h-full shrink-0 rounded-none border-l border-border px-3.5 text-destructive hover:bg-destructive/10 hover:text-destructive"
    >
      {busy ? t('view.actions.working') : t('common:actions.stop')}
    </Button>
  ) : (
    <Button
      size="sm"
      type="submit"
      disabled={startDisabled}
      className="h-full shrink-0 rounded-none px-4"
    >
      {startLabel}
    </Button>
  )

  return <div className="space-y-4 text-[13px]">
    <PageTabs wrap label={t('view.tabsAria')} value={tool} options={diagnosticTools} onChange={(next) => { setTool(next); setError(''); setOptionsOpen(false); setDetailsOpen(false) }} />
    {!supported ? <p className="text-muted-foreground">{status ? (tool === 'iperf3' || tool === 'pathMtu' || tool === 'ech' ? t('view.unsupported.tool', { tool: getDiagnosticToolLabel(tool) }) : t('view.unsupported.general')) : t('view.unsupported.disconnected')}</p> : <>
      <form id={formId} onSubmit={(event) => void start(event)} className={`mx-auto flex w-full max-w-2xl items-center gap-2 ${tool === 'dnsLeak' ? 'justify-center' : ''}`}>
        {tool === 'dnsLeak' ? (
          <div className="flex min-w-0 items-center gap-2">
            <div role="radiogroup" aria-label={t('view.inputs.dnsScopeAria')} className="inline-flex h-9 items-center rounded-lg border border-input bg-transparent p-0.5 dark:bg-input/30">
              {([{ value: 'system', label: t('view.inputs.dnsScopeSystem') }, { value: 'cage', label: t('view.inputs.dnsScopeCage') }] as const).map((option) => {
                const active = (draft.dnsScope ?? 'system') === option.value
                return (
                  <button
                    key={option.value}
                    type="button"
                    role="radio"
                    aria-checked={active}
                    disabled={busy || running}
                    onClick={() => update({ dnsScope: option.value })}
                    className={`h-full cursor-pointer rounded-md px-3 text-xs font-medium transition-colors disabled:pointer-events-none disabled:opacity-50 ${active ? 'bg-secondary text-foreground shadow-xs' : 'text-muted-foreground hover:text-foreground'}`}
                  >
                    {option.label}
                  </button>
                )
              })}
            </div>
            {running ? (
              <Button size="sm" type="button" variant="outline" disabled={busy} onClick={() => void stop()} className="h-9 px-4 text-destructive hover:text-destructive">
                {busy ? t('view.actions.working') : t('common:actions.stop')}
              </Button>
            ) : (
              <Button size="sm" type="submit" disabled={startDisabled} className="h-9 px-4">
                {startLabel}
              </Button>
            )}
          </div>
        ) : (
          <div className="flex h-9 flex-1 min-w-0 items-center overflow-hidden rounded-lg border border-input bg-transparent transition-colors focus-within:border-brand dark:bg-input/30">
            {stunTool && (
              <OptionCombobox
                label={t('view.inputs.serverSelectLabel')}
                value={stunServers.find((server) => server.host === draft.target && server.port === draft.port)?.host ?? 'custom'}
                options={[...stunServers.map((server) => ({ value: server.host, label: server.label })), { value: 'custom', label: t('view.inputs.customServer') }]}
                placeholder={t('view.inputs.serverSelectPlaceholder')}
                disabled={busy || running}
                triggerClassName="h-full w-auto max-w-36 shrink-0 rounded-none border-0 border-r border-border bg-muted/40 px-2.5 text-xs focus-visible:border-border dark:bg-muted/30"
                onChange={(value) => { const server = stunServers.find((entry) => entry.host === value); update({ target: server?.host ?? '', port: server?.port ?? 3478 }) }}
              />
            )}
            <Input
              aria-label={stunTool ? t('view.inputs.serverAddressAria') : tool === 'http' ? t('view.inputs.httpUrlAria') : tool === 'egress' ? t('view.inputs.egressIpAria') : t('view.inputs.targetAddressAria')}
              value={draft.target}
              onChange={(event) => update({ target: event.target.value })}
              required={tool !== 'egress'}
              maxLength={tool === 'http' ? 2048 : 253}
              placeholder={tool === 'http' ? 'https://example.com' : tool === 'egress' ? t('view.inputs.egressPlaceholder') : tool === 'ech' ? t('view.inputs.echPlaceholder') : t('view.inputs.targetPlaceholder')}
              disabled={busy || running}
              className="h-full flex-1 min-w-0 rounded-none border-0 bg-transparent px-3 shadow-none focus-visible:border-transparent dark:bg-transparent"
            />
            {(tool === 'tcp' || tool === 'iperf3' || stunTool) && <>
              <span aria-hidden="true" className="select-none text-muted-foreground">:</span>
              <Input
                aria-label={t('view.inputs.port')}
                type="number"
                min={1}
                max={65535}
                required
                value={draft.port ?? ''}
                onChange={(event) => update({ port: event.target.value ? Number(event.target.value) : undefined })}
                placeholder={t('view.inputs.port')}
                disabled={busy || running}
                className="h-full w-20 shrink-0 rounded-none border-0 bg-transparent px-2 text-center font-mono tabular-nums shadow-none focus-visible:border-transparent dark:bg-transparent [appearance:textfield] [&::-webkit-inner-spin-button]:appearance-none [&::-webkit-outer-spin-button]:appearance-none"
              />
            </>}
            {joinedActionButton}
          </div>
        )}
        <div className="flex shrink-0 items-center gap-1.5">
          {tool !== 'ech' && <Button size="sm" variant="outline" type="button" title={t('view.actions.optionsTitle')} aria-label={t('view.actions.optionsTitle')} disabled={busy || running} onClick={() => setOptionsOpen(true)} className="h-9 px-2.5">
            <SlidersHorizontal className="size-3.5" />
            <span className="hidden sm:inline">{t('view.actions.options')}</span>
          </Button>}
          {currentRecord && (
            <Button size="sm" variant="outline" type="button" title={t('common:actions.export')} aria-label={t('common:actions.export')} disabled={currentRecord.state === 'running'} onClick={download} className="h-9 px-2.5">
              <Download className="size-3.5" />
              <span className="hidden sm:inline">{t('common:actions.export')}</span>
            </Button>
          )}
        </div>
      </form>
      {error && <p role="alert" className="text-destructive">{error}</p>}
      <Dialog open={optionsOpen} onOpenChange={setOptionsOpen}>
        <DialogContent className="space-y-4 text-[13px]">
          <div>
            <DialogTitle className="text-[15px] font-semibold">{t('view.options.title')}</DialogTitle>
            <DialogDescription className="mt-1 text-xs text-muted-foreground">{t('view.options.description')}</DialogDescription>
          </div>
          <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2">
            {tool === 'egress' && <>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.family')}</span><OptionCombobox label={t('view.options.family')} value={draft.family} options={families} placeholder={t('view.options.familyPlaceholder')} onChange={(family) => update({ family: family as DiagnosticFamily })} disabled={busy || running} /></label>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.attemptTimeout')}</span><Input type="number" min={200} max={15000} step={100} required value={draft.timeoutMs} onChange={(event) => update({ timeoutMs: Number(event.target.value) })} disabled={busy || running} /></label>
            </>}
            {tool === 'dnsLeak' && <label className="space-y-1.5 sm:col-span-2"><span className="text-xs font-medium">{t('view.options.stepTimeout')}</span><Input type="number" min={200} max={15000} step={100} required value={draft.timeoutMs} onChange={(event) => update({ timeoutMs: Number(event.target.value) })} disabled={busy || running} /></label>}
            {stunTool && <>
              {tool === 'stun' && <>
                <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.family')}</span><OptionCombobox label={t('view.options.family')} value={draft.family} options={families} placeholder={t('view.options.familyPlaceholder')} onChange={(family) => update({ family: family as DiagnosticFamily })} disabled={busy || running} /></label>
                <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.attempts')}</span><Input type="number" min={1} max={10} required value={draft.attempts} onChange={(event) => update({ attempts: Number(event.target.value) })} disabled={busy || running} /></label>
              </>}
              <label className="space-y-1.5 sm:col-span-2"><span className="text-xs font-medium">{t('view.options.stepTimeout')}</span><Input type="number" min={200} max={15000} step={100} required value={draft.timeoutMs} onChange={(event) => update({ timeoutMs: Number(event.target.value) })} disabled={busy || running} /></label>
            </>}
            {tool === 'traceroute' && <>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.maxHops')}</span><Input type="number" min={1} max={64} required value={draft.maxHops ?? 30} onChange={(event) => update({ maxHops: Number(event.target.value) })} disabled={busy || running} /></label>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.family')}</span><OptionCombobox label={t('view.options.family')} value={draft.family} options={families} placeholder={t('view.options.familyPlaceholder')} onChange={(family) => update({ family: family as DiagnosticFamily })} disabled={busy || running} /></label>
              <label className="space-y-1.5 sm:col-span-2"><span className="text-xs font-medium">{t('view.options.attemptTimeout')}</span><Input type="number" min={1000} max={3000} step={1000} required value={draft.timeoutMs} onChange={(event) => update({ timeoutMs: Number(event.target.value) })} disabled={busy || running} /></label>
            </>}
            {tool === 'ping' && <>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.family')}</span><OptionCombobox label={t('view.options.family')} value={draft.family} options={families} placeholder={t('view.options.familyPlaceholder')} onChange={(family) => update({ family: family as DiagnosticFamily })} disabled={busy || running} /></label>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.attempts')}</span><Input type="number" min={1} max={10} required value={draft.attempts} onChange={(event) => update({ attempts: Number(event.target.value) })} disabled={busy || running} /></label>
              <label className="space-y-1.5 sm:col-span-2"><span className="text-xs font-medium">{t('view.options.attemptTimeout')}</span><Input type="number" min={200} max={10000} step={100} required value={draft.timeoutMs} onChange={(event) => update({ timeoutMs: Number(event.target.value) })} disabled={busy || running} /></label>
            </>}
            {tool === 'pathMtu' && <>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.family')}</span><OptionCombobox label={t('view.options.family')} value={draft.family} options={families} placeholder={t('view.options.familyPlaceholder')} onChange={(family) => { const next = family as DiagnosticFamily; update({ family: next, ...(next === 'ipv6' && (draft.maxMtu ?? 1500) < 1280 ? { maxMtu: 1280 } : {}) }) }} disabled={busy || running} /></label>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.maxMtu')}</span><Input type="number" min={draft.family === 'ipv6' ? 1280 : 68} max={9000} step={1} required value={draft.maxMtu ?? 1500} onChange={(event) => update({ maxMtu: Number(event.target.value) })} disabled={busy || running} /></label>
              <label className="space-y-1.5 sm:col-span-2"><span className="text-xs font-medium">{t('view.options.attemptTimeout')}</span><Input type="number" min={200} max={10000} step={100} required value={draft.timeoutMs} onChange={(event) => update({ timeoutMs: Number(event.target.value) })} disabled={busy || running} /></label>
            </>}
            {tool === 'dns' && <>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.family')}</span><OptionCombobox label={t('view.options.family')} value={draft.family} options={families} placeholder={t('view.options.familyPlaceholder')} onChange={(family) => update({ family: family as DiagnosticFamily })} disabled={busy || running} /></label>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.queryTimeout')}</span><Input type="number" min={200} max={15000} step={100} required value={draft.timeoutMs} onChange={(event) => update({ timeoutMs: Number(event.target.value) })} disabled={busy || running} /></label>
            </>}
            {tool === 'tcp' && <>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.family')}</span><OptionCombobox label={t('view.options.family')} value={draft.family} options={families} placeholder={t('view.options.familyPlaceholder')} onChange={(family) => update({ family: family as DiagnosticFamily })} disabled={busy || running} /></label>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.attempts')}</span><Input type="number" min={1} max={10} required value={draft.attempts} onChange={(event) => update({ attempts: Number(event.target.value) })} disabled={busy || running} /></label>
              <label className="space-y-1.5 sm:col-span-2"><span className="text-xs font-medium">{t('view.options.attemptTimeout')}</span><Input type="number" min={200} max={15000} step={100} required value={draft.timeoutMs} onChange={(event) => update({ timeoutMs: Number(event.target.value) })} disabled={busy || running} /></label>
            </>}
            {tool === 'iperf3' && <>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.speedDirection')}</span><OptionCombobox label={t('view.options.speedDirection')} value={draft.iperf3?.direction ?? 'download'} options={[{ value: 'download', label: t('view.options.directionDownload') }, { value: 'upload', label: t('view.options.directionUpload') }, { value: 'bidirectional', label: t('view.options.directionBidirectional') }]} placeholder={t('view.options.speedDirectionPlaceholder')} onChange={(direction) => update({ iperf3: { ...draft.iperf3!, direction: direction as 'download' | 'upload' | 'bidirectional' } })} disabled={busy || running} /></label>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.speedDuration')}</span><Input type="number" min={1} max={30} required value={draft.iperf3?.durationSecs ?? 10} onChange={(event) => update({ iperf3: { ...draft.iperf3!, durationSecs: Number(event.target.value) } })} disabled={busy || running} /></label>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.streamsPerDirection')}</span><Input type="number" min={1} max={8} required value={draft.iperf3?.streams ?? 1} onChange={(event) => update({ iperf3: { ...draft.iperf3!, streams: Number(event.target.value) } })} disabled={busy || running} /></label>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.family')}</span><OptionCombobox label={t('view.options.family')} value={draft.family} options={families} placeholder={t('view.options.familyPlaceholder')} onChange={(family) => update({ family: family as DiagnosticFamily })} disabled={busy || running} /></label>
              <label className="space-y-1.5 sm:col-span-2"><span className="text-xs font-medium">{t('view.options.path')}</span><OptionCombobox label={t('view.options.path')} value={draft.proxyId ?? 'direct'} options={[{ value: 'direct', label: t('common:route.direct') }, ...proxies.filter((p) => p.id).map((p) => ({ value: p.id!, label: p.name }))]} placeholder={t('view.options.pathPlaceholder')} onChange={(path) => update({ proxyId: path === 'direct' ? undefined : path })} disabled={busy || running} /></label>
              <label className="space-y-1.5 sm:col-span-2"><span className="text-xs font-medium">{t('view.options.connectTimeout')}</span><Input type="number" min={200} max={15000} step={100} required value={draft.timeoutMs} onChange={(event) => update({ timeoutMs: Number(event.target.value) })} disabled={busy || running} /></label>
            </>}
            {tool === 'http' && <>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.method')}</span><OptionCombobox label={t('view.options.method')} value={draft.method} options={[{ value: 'GET', label: 'GET' }, { value: 'HEAD', label: 'HEAD' }]} placeholder={t('view.options.methodPlaceholder')} onChange={(method) => update({ method: method as 'GET' | 'HEAD' })} disabled={busy || running} /></label>
              <label className="space-y-1.5"><span className="text-xs font-medium">{t('view.options.family')}</span><OptionCombobox label={t('view.options.family')} value={draft.family} options={families} placeholder={t('view.options.familyPlaceholder')} onChange={(family) => update({ family: family as DiagnosticFamily })} disabled={busy || running} /></label>
              <label className="space-y-1.5 sm:col-span-2"><span className="text-xs font-medium">{t('view.options.path')}</span><OptionCombobox label={t('view.options.path')} value={draft.proxyId ?? 'direct'} options={[{ value: 'direct', label: t('common:route.direct') }, ...proxies.filter((p) => p.id).map((p) => ({ value: p.id!, label: p.name }))]} placeholder={t('view.options.pathPlaceholder')} onChange={(path) => update({ proxyId: path === 'direct' ? undefined : path })} disabled={busy || running} /></label>
              <label className="space-y-1.5 sm:col-span-2"><span className="text-xs font-medium">{t('view.options.attemptTimeout')}</span><Input type="number" min={200} max={15000} step={100} required value={draft.timeoutMs} onChange={(event) => update({ timeoutMs: Number(event.target.value) })} disabled={busy || running} /></label>
            </>}
          </div>
          <div className="flex justify-end pt-2">
            <Button size="sm" type="button" onClick={() => setOptionsOpen(false)}>{t('common:actions.done')}</Button>
          </div>
        </DialogContent>
      </Dialog>
      {currentRecord && <section className="space-y-4 border-t border-border pt-4">
        <div className="space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex flex-wrap items-center gap-x-2 gap-y-1 min-w-0">
              <span role="status" className="inline-flex items-center gap-1.5 font-medium text-foreground">
                <span aria-hidden="true" className={`size-1.5 shrink-0 rounded-full ${statusDotClass}`} />
                {currentRecord.state === 'running' ? getDiagnosticStageLabel(currentRecord.report.stage) ?? t('state.running') : getDiagnosticStateLabel(currentRecord.state)}
              </span>
              {summaryItems.map((item) => (
                <span key={item.key} className="inline-flex items-center gap-2 text-muted-foreground">
                  <span aria-hidden="true">·</span>
                  <span className={item.mono ? 'font-mono tabular-nums break-all' : 'tabular-nums break-all'}>{item.text}</span>
                </span>
              ))}
            </div>
            <div className="flex shrink-0 items-center gap-2.5 text-muted-foreground">
              <span className="tabular-nums">{formatTime(currentRecord.startedAt)}</span>
              <button
                type="button"
                aria-expanded={detailsOpen}
                onClick={() => setDetailsOpen((open) => !open)}
                className="inline-flex cursor-pointer items-center gap-0.5 text-muted-foreground transition-colors hover:text-foreground"
              >
                <span>{detailsOpen ? t('view.actions.collapse') : t('view.actions.details')}</span>
                {detailsOpen ? <ChevronUp className="size-3.5" /> : <ChevronDown className="size-3.5" />}
              </button>
            </div>
          </div>
          {detailsOpen && (
            <dl className="grid grid-cols-2 gap-x-6 gap-y-2.5 rounded-lg border border-border bg-card/50 px-3 py-2.5 text-xs sm:grid-cols-4">
              {currentRecord.pathName && <div><dt className="text-muted-foreground">{t('view.summary.path')}</dt><dd className="mt-0.5 break-all">{currentRecord.pathName}</dd></div>}
              {currentRecord.report.selectedIp && <div><dt className="text-muted-foreground">{t('view.summary.resolvedTarget')}</dt><dd className="mt-0.5 break-all font-mono">{currentRecord.report.selectedIp}</dd></div>}
              {currentRecord.report.resolveMs !== null && <div><dt className="text-muted-foreground">{t('view.summary.resolveDuration')}</dt><dd className="mt-0.5 tabular-nums">{ms(currentRecord.report.resolveMs)}</dd></div>}
              {probeMethod && <div><dt className="text-muted-foreground">{t('view.summary.probeMethod')}</dt><dd className="mt-0.5">{probeMethod}</dd></div>}
              <div><dt className="text-muted-foreground">{t('view.summary.startedAt')}</dt><dd className="mt-0.5 tabular-nums">{formatTime(currentRecord.startedAt)}</dd></div>
            </dl>
          )}
        </div>
        {(currentRecord.params.tool === 'egress' && (currentRecord.report.egress || running)) && (
          <EgressDiagnosticResult report={currentRecord.report.egress ?? null} running={running} />
        )}
        {currentRecord.params.tool === 'ech' && <EchDiagnosticResult key={currentRecord.id} snapshot={currentRecord} />}
        {currentRecord.report.iperf3 && <Iperf3DiagnosticResult key={currentRecord.id} snapshot={currentRecord} />}
        {currentRecord.report.dnsExit && <DnsExitDiagnosticResult key={currentRecord.id} report={currentRecord.report.dnsExit} running={currentRecord.state === 'running'} stage={currentRecord.report.stage} />}
        {(currentRecord.params.tool === 'stun' || currentRecord.params.tool === 'nat') && <StunDiagnosticResult key={currentRecord.id} snapshot={currentRecord} />}
        {currentRecord.error && <p role="alert" className="text-destructive">{currentRecord.error}</p>}
        {currentRecord.params.tool === 'dns' && (currentRecord.report.dns
          ? <DnsDiagnosticResult key={currentRecord.id} target={currentRecord.params.target} report={currentRecord.report.dns} resolveMs={currentRecord.report.resolveMs} />
          : currentRecord.report.addresses.length > 0 && <div className="divide-y divide-border rounded-lg border border-border">{currentRecord.report.addresses.map((ip) => <div key={ip} className="flex justify-between gap-4 px-4 py-2.5"><span className="break-all font-mono">{ip}</span><span className="text-xs text-muted-foreground">{ip.includes(':') ? 'IPv6' : 'IPv4'}</span></div>)}</div>)}
        {currentRecord.params.tool === 'traceroute' && <>
          {(running || (currentRecord.report.hops?.length ?? 0) > 0) && (
            <TracerouteMap
              key={currentRecord.id}
              map={traceMap}
              geoSupported={traceGeoSupported}
              running={running}
              selectedCountry={selectedTraceCountry}
              selectedTtl={selectedTraceTtl}
              hoveredTtl={hoveredTraceTtl}
              focus={traceFocus}
              onSelectCountry={(country, at) => {
                if (!country) return setTraceSelection(null)
                setTraceSelection((current) => {
                  if (current?.id === currentRecord.id && current.country === country) return null
                  flyTraceTo(at)
                  return { id: currentRecord.id, country, ttl: null }
                })
              }}
              onHoverCountry={(country) => {
                setTraceHoveredCountry(country ? { id: currentRecord.id, country } : null)
              }}
              onClearSelection={() => setTraceSelection(null)}
              onResetView={(at) => {
                setTraceSelection(null)
                flyTraceTo(at)
              }}
            />
          )}
          <TracerouteHopList
            hops={currentRecord.report.hops ?? []}
            traceOutcome={currentRecord.report.traceOutcome}
            running={running}
            traceMap={traceMap}
            selectedCountry={selectedTraceCountry}
            selectedTtl={selectedTraceTtl}
            hoveredTtl={hoveredTraceTtl}
            activeCountry={activeTraceCountry}
            onHoverTtl={(ttl) => setTraceHoveredTtl(ttl === null ? null : { id: currentRecord.id, ttl })}
            onSelectHop={(ttl, hopRegions) => {
              if (hopRegions.length === 1) {
                const code = hopRegions[0]
                setTraceSelection((current) => {
                  if (current?.id === currentRecord.id && current.country === code) return null
                  flyTraceTo(countryCenter(code))
                  return { id: currentRecord.id, country: code, ttl: null }
                })
                return
              }
              const targetCenter = optimalCenter(hopRegions.flatMap((code) => {
                const at = countryCenter(code)
                return at ? [at] : []
              }))
              setTraceSelection((current) => {
                if (current?.id === currentRecord.id && current.ttl === ttl) return null
                if (targetCenter) flyTraceTo(targetCenter)
                return { id: currentRecord.id, country: null, ttl }
              })
            }}
          />
          <p className="text-xs leading-relaxed text-muted-foreground">{t('view.tracerouteFootnote')}</p>
        </>}
        {currentRecord.params.tool === 'ping' && <PingDiagnosticResult key={currentRecord.id} snapshot={currentRecord} />}
        {currentRecord.params.tool === 'tcp' && <TcpDiagnosticResult key={currentRecord.id} snapshot={currentRecord} />}
        {currentRecord.params.tool === 'http' && <HttpDiagnosticResult key={currentRecord.id} snapshot={currentRecord} />}
        {currentRecord.params.tool === 'pathMtu' && currentRecord.report.pathMtu && <PathMtuDiagnosticResult key={currentRecord.id} report={currentRecord.report.pathMtu} running={running} />}
        {!['iperf3', 'ping', 'tcp', 'http', 'ech', 'stun', 'nat'].includes(currentRecord.params.tool) && currentRecord.report.samples.length > 0 && <div className="overflow-x-auto"><table className="w-full whitespace-nowrap text-left text-xs tabular-nums"><thead className="text-muted-foreground"><tr>{[t('view.samplesTable.attempt'), t('view.samplesTable.result'), t('view.samplesTable.totalDuration')].map((label) => <th key={label} className="px-3 py-2 font-normal">{label}</th>)}</tr></thead><tbody>{currentRecord.report.samples.map((sample) => <tr key={sample.sequence} className="border-t border-border"><td className="px-3 py-3">{sample.sequence}</td><td className="max-w-64 whitespace-normal px-3 py-3">{sample.error ?? t('view.samplesTable.connected')}</td><td className="px-3 py-3">{ms(sample.elapsedMs)}</td></tr>)}</tbody></table></div>}
      </section>}
    </>}
    {tool === 'egress' && (!supported || (!currentRecord && !draft.target.trim())) && status?.directEgress && (
      <section className="space-y-4 border-t border-border pt-5">
        <div className="flex items-center justify-between gap-4">
          <h3 className="font-semibold">{t('view.currentEgressTitle')}</h3>
          <span role="status" className="text-xs text-muted-foreground">{t('view.currentEgressAuto')}</span>
        </div>
        <EgressDiagnosticResult report={status.directEgress} />
      </section>
    )}
  </div>
}
