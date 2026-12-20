import { deletionReason, renamedOutbound } from '@/lib/outbound-edit'
import { useEffect, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { useRouteTab } from '@/hooks/use-route-tab'
import { Copy, Eye, GripVertical, Link2, Pencil, Plus, Trash2, Gauge, LoaderCircle, Activity, FileCode, MoreHorizontal, QrCode } from 'lucide-react'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { ProxyEditorSheet, type ProxyEditing } from '@/components/proxies/ProxyEditorSheet'
import { ProxyQrCode } from '@/components/proxies/ProxyQrCode'
import { ProxySpeedTest } from '@/components/proxies/ProxySpeedTest'
import { ProxyStatusBars } from '@/components/proxies/ProxyStatusBars'
import { ProxyUriImportDialog } from '@/components/proxies/ProxyUriImportDialog'
import { backend, type ProxyLatencyResult } from '@/lib/backend'
import type { LinkCheckSnapshot } from '@/lib/link-check'
import type { QualitySnapshot } from '@/lib/quality'
import { buildProxyStatusBars } from '@/lib/proxy-status-bars'
import { usePageVisible } from '@/hooks/use-page-visible'
import { collectOutboundNames } from '@/lib/proxy-share'
import { randomUuid } from '@/lib/uuid'
import { fillProxyCountries, latencyProxies } from '@/lib/latency'
import { SESSION_START, currentRecord, loadMeasurements, measuredAgo, outboundFingerprint, saveMeasurements } from '@/lib/measurements'
import { mockLinkCheckSnapshot, mockMeasurements } from '@/lib/mock/mock-connections'
import type { ProxyNode, ProxyStatus, Settings, TabKey } from '@/types'
import {
  RESERVED_NAMES,
  draftFrom,
  draftToProxy,
  emptyDraft,
  proxyBadges,
} from '@/lib/proxies'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { PageTabs } from '@/components/layout/PageTabs'
import { PageActions } from '@/components/layout/PageActions'
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet'
import { EndpointsSection } from '@/components/proxies/EndpointsSection'
import { ProvidersSection } from '@/components/proxies/ProvidersSection'
import { ProxyGroupsSection } from '@/components/proxies/ProxyGroupsSection'
import { useProviders, resourceName, nodeName } from '@/lib/providers'
import { SourceFilterBar, SourceSectionCard } from '@/components/common/SourceSection'
import { moveItem, useDragSort } from '@/hooks/use-drag-sort'
import { cn } from '@/lib/utils'
import { CountryFlag } from '@/components/common/CountryFlag'
import { Copyable } from '@/components/common/Copyable'

interface ProxiesViewProps {
  status?: ProxyStatus | null
  settings: Settings
  busy: boolean
  onUpdate: (patch: Partial<Settings>) => Promise<string | null>
  onNavigateTab?: (tab: TabKey) => void
}

function latencyColor(result?: ProxyLatencyResult) {
  if (result?.error) return 'text-destructive'
  if (result?.latencyMs == null) return 'text-muted-foreground'
  if (result.latencyMs < 300) return 'text-success'
  if (result.latencyMs < 600) return 'text-amber-700 dark:text-amber-400'
  return 'text-destructive'
}

export function ProxiesView({ status, settings, busy, onUpdate, onNavigateTab }: ProxiesViewProps) {
  const { t } = useTranslation(['proxies', 'common'])
  const { proxies } = settings
  const remote = useProviders(settings.providers)
  const allSettings = { ...settings, proxies: [...proxies, ...remote.proxies] }
  const [inspecting, setInspecting] = useState<ProxyNode | null>(null)
  const endpoints = settings.endpoints ?? []
  const visible = usePageVisible()
  const [view, setView] = useRouteTab<'proxies' | 'groups' | 'providers' | 'endpoints'>('proxies')
  const [sourceFilter, setSourceFilter] = useState('all')
  const [searchQuery, setSearchQuery] = useState('')
  const [editing, setEditing] = useState<ProxyEditing | null>(null)
  const [qrProxy, setQrProxy] = useState<ProxyNode | null>(null)
  const [fetchedStatus, setFetchedStatus] = useState<ProxyStatus | null>(null)
  useEffect(() => {
    if (status !== undefined) return
    let active = true
    backend?.status().then((current) => {
      if (active) setFetchedStatus(current)
    }).catch(() => {})
    return () => { active = false }
  }, [status])
  const effectiveStatus = status !== undefined ? status : fetchedStatus
  const tlsFingerprintSupported = effectiveStatus?.capabilities?.includes('tlsFingerprint') ?? false
  const tlsFingerprintProfiles = effectiveStatus?.capabilities?.includes('tlsFingerprintProfiles') ?? false
  const echSupported = effectiveStatus?.capabilities?.includes('ech') ?? false
  const linkChecksSupported = effectiveStatus?.capabilities?.includes('linkChecks') ?? false
  const qualitySupported = effectiveStatus?.capabilities?.includes('qualityStatistics') ?? false
  const mockPreview = !backend && import.meta.env.DEV && new URLSearchParams(window.location.search).has('mock')
  const [linkCheck, setLinkCheck] = useState<LinkCheckSnapshot | null>(() => (mockPreview ? mockLinkCheckSnapshot(proxies) : null))
  const [quality, setQuality] = useState<QualitySnapshot | null>(null)
  useEffect(() => {
    if (!backend || !visible || view !== 'proxies' || (!linkChecksSupported && !qualitySupported)) return
    let active = true
    let timer: ReturnType<typeof setTimeout>
    const load = async () => {
      await Promise.all([
        linkChecksSupported
          ? backend!.linkCheck({ operation: 'read', hours: 24 }).then((value) => {
              if (active) setLinkCheck(value)
            }).catch(() => {})
          : Promise.resolve(),
        qualitySupported
          ? backend!.quality({ hours: 24, includeBuckets: true }).then((value) => {
              if (active) setQuality(value)
            }).catch(() => {})
          : Promise.resolve(),
      ])
      if (active) timer = setTimeout(load, 5000)
    }
    void load()
    return () => { active = false; clearTimeout(timer) }
  }, [visible, view, linkChecksSupported, qualitySupported, effectiveStatus?.revision, effectiveStatus?.enabled])
  const [error, setError] = useState('')
  const [saving, setSaving] = useState(false)
  const [deleting, setDeleting] = useState<string | null>(null)
  const [confirming, setConfirming] = useState<string | null>(null)
  const [notice, setNotice] = useState('')
  const [speedTestOpen, setSpeedTestOpen] = useState(false)
  const [speedTestName, setSpeedTestName] = useState<string | null>(null)
  const [speedTesting, setSpeedTesting] = useState(false)
  const [importOpen, setImportOpen] = useState(false)
  const [importPrefill, setImportPrefill] = useState('')
  const [detectionSnapshot, setDetectionSnapshot] = useState<string | null>(null)
  const [detected, setDetected] = useState<ReadonlySet<string>>(new Set())
  const detecting = detectionSnapshot !== null
  const [measurements, setMeasurements] = useState(() => (mockPreview ? mockMeasurements(settings) : loadMeasurements()))
  const snapshot = JSON.stringify({ proxies: latencyProxies(allSettings.proxies), endpoints, bypassDscp: settings.bypassDscp, inbounds: settings.inbounds })
  const currentSnapshot = useRef(snapshot)
  const detectionInFlight = useRef(false)
  const latest = useRef({ settings, onUpdate })
  useLayoutEffect(() => {
    currentSnapshot.current = snapshot
    latest.current = { settings, onUpdate }
  }, [snapshot, settings, onUpdate])
  useLayoutEffect(() => () => { currentSnapshot.current = '' }, [])

  const detectLatency = async () => {
    if (!backend || detectionInFlight.current || allSettings.proxies.length + endpoints.length === 0) return
    detectionInFlight.current = true
    setDetectionSnapshot(snapshot)
    setDetected(new Set())
    setNotice('')
    // Key results by the connection parameters at test time so edited outbounds do not reuse stale measurements.
    const outbounds = [...allSettings.proxies, ...endpoints]
    const record = (results: ProxyLatencyResult[]) => {
      const testedAt = Date.now()
      const { settings: current } = latest.current
      setMeasurements(saveMeasurements((saved) => ({ ...saved, latency: { ...saved.latency, ...Object.fromEntries(results.map((result) =>
        [result.name, { fingerprint: outboundFingerprint(outbounds, result.name), testedAt, result }])) } }),
      [...current.proxies, ...remote.proxies, ...current.endpoints ?? []].map((outbound) => outbound.name)))
      setDetected((names) => new Set([...names, ...results.map((result) => result.name)]))
    }
    try {
      const results = await backend.detectProxyLatency({
        providers: settings.providers, proxies, endpoints, rules: [], bypassDscp: settings.bypassDscp, inbounds: settings.inbounds,
      }, (result) => record([result]))
      record(results)
      if (currentSnapshot.current === snapshot) {
        const nextProxies = fillProxyCountries(latest.current.settings.proxies, results)
        if (nextProxies) {
          const problem = await latest.current.onUpdate({ proxies: nextProxies })
          if (problem) setNotice(t('view.countryFillFailed', { error: problem }))
        }
      }
    } catch (reason) {
      if (currentSnapshot.current === snapshot) setNotice(typeof reason === 'string' ? reason : t('view.latencyTestFailed'))
    } finally {
      detectionInFlight.current = false
      setDetectionSnapshot(null)
    }
  }
  const latencyLabel = (name: string, className?: string): ReactNode => {
    const record = currentRecord(measurements.latency, [...allSettings.proxies, ...endpoints], name)
    const result = record?.result
    const text = detectionSnapshot === snapshot && !detected.has(name)
      ? t('view.testingLatency')
      : result?.latencyMs != null
        ? `${result.latencyMs} ms`
        : result?.error ?? ''
    const detail = record
      ? result?.error
        ? t('view.lastCheckedWithError', { error: result.error, ago: measuredAgo(record.testedAt) })
        : t('view.lastChecked', { ago: measuredAgo(record.testedAt) })
      : undefined
    return (
      <span role="status" title={detail}
        className={cn('mr-2 text-right text-xs tabular-nums', className ?? 'min-w-16', latencyColor(result), record && record.testedAt < SESSION_START && 'opacity-60')}>
        {text}
      </span>
    )
  }

  const trimmedQuery = searchQuery.trim().toLowerCase()
  const filteredProxies = proxies
    .map((proxy, index) => ({ proxy, index }))
    .filter(({ proxy }) => !trimmedQuery
      || proxy.name.toLowerCase().includes(trimmedQuery)
      || proxy.server.toLowerCase().includes(trimmedQuery)
      || String(proxy.port).includes(trimmedQuery))
  // Disable drag-reordering while editing or filtering, since proxies are addressed by original index.
  const sortDisabled = busy || saving || deleting !== null || editing !== null || trimmedQuery !== '' || proxies.length < 2
  const { listRef, handleProps, rowClass } = useDragSort<HTMLUListElement>({
    disabled: sortDisabled,
    onMove: async (from, to) => {
      setNotice('')
      setConfirming(null)
      const problem = await onUpdate({ proxies: moveItem(proxies, from, to) })
      if (problem) setNotice(problem)
    },
  })

  const open = (next: ProxyEditing) => {
    setEditing(next)
    setError('')
    setNotice('')
    setConfirming(null)
  }

  const outboundNames = collectOutboundNames(settings)

  const clone = (proxy: ProxyNode) => {
    const names = new Set([...proxies, ...endpoints].map((item) => item.name.toLowerCase()))
    const base = t('view.cloneName', { name: proxy.name })
    let name = base
    for (let suffix = 2; names.has(name.toLowerCase()); suffix++) {
      name = `${base} ${suffix}`
    }
    open({ index: null, draft: { ...draftFrom(proxy), name }, clonedFrom: proxy.name })
  }

  const save = async () => {
    if (!editing || saving) return
    const proxy = draftToProxy(editing.draft)
    if (typeof proxy === 'string') {
      setError(proxy)
      return
    }
    const previous = editing.index === null ? null : proxies[editing.index]
    proxy.id = previous ? previous.id : randomUuid()
    if (RESERVED_NAMES.includes(proxy.name.toUpperCase())) {
      setError(t('view.reservedNameError', { name: proxy.name }))
      return
    }
    if (proxies.some((item, index) => index !== editing.index && item.name.toLowerCase() === proxy.name.toLowerCase())
      || endpoints.some((item) => item.name.toLowerCase() === proxy.name.toLowerCase())
      || settings.proxyGroups?.some((item) => item.name.toLowerCase() === proxy.name.toLowerCase())) {
      setError(t('view.duplicateNameError', { name: proxy.name }))
      return
    }
    setSaving(true)
    setError('')
    try {
      const patch = previous && previous.name !== proxy.name
        ? await renamedOutbound(settings, 'proxy', previous.name, proxy)
        : { proxies: editing.index === null ? [...proxies, proxy] : proxies.map((item, i) => i === editing.index ? proxy : item) }
      const problem = await onUpdate(patch)
      if (problem) { setError(problem); return }
    } catch (error) {
      setError(String(error))
      return
    } finally {
      setSaving(false)
    }
    setEditing(null)
    setNotice(t('view.savedNotice', { name: proxy.name }))
    setTimeout(() => setNotice(''), 3000)
  }

  const remove = async (proxy: ProxyNode) => {
    try {
      const reason = await deletionReason(settings, 'proxy', proxy.name)
      if (reason) { setConfirming(null); setNotice(reason); return }
    } catch (error) {
      setNotice(String(error))
      return
    }
    setNotice('')
    if (confirming !== proxy.name) {
      setConfirming(proxy.name)
      return
    }
    setConfirming(null)
    setDeleting(proxy.name)
    const problem = await onUpdate({ proxies: proxies.filter((item) => item.name !== proxy.name) })
    setDeleting(null)
    if (problem) {
      setNotice(problem)
      return
    }
    setNotice(t('view.deletedNotice', { name: proxy.name }))
    setTimeout(() => setNotice(''), 3000)
  }

  const renderProxyRow = (
    proxy: ProxyNode,
    options: {
      rowKey: string
      sortPosition?: number
      localIndex?: number
      readOnly?: boolean
    },
  ) => {
    const isLocal = options.localIndex !== undefined && !options.readOnly
    const displayName = nodeName(proxy)
    const dialerProxy = proxy.dialer
      ? allSettings.proxies.find((item) => item.name.toLowerCase() === proxy.dialer!.toLowerCase())
      : undefined
    const dialerLabel = dialerProxy ? resourceName(dialerProxy) : proxy.dialer
    const isConfirming = isLocal && confirming === proxy.name
    return (
      <li
        key={options.rowKey}
        data-sort-row={isLocal ? true : undefined}
        className={cn(
          'group/row relative flex items-center gap-2 py-2.5 pr-3 pl-1.5',
          options.sortPosition !== undefined ? rowClass(options.sortPosition) : undefined,
        )}
      >
        {isLocal && options.sortPosition !== undefined ? (
          <Button
            size="icon-sm"
            variant="ghost"
            aria-label={t('view.dragToSortAria', { name: displayName })}
            title={t('view.dragToSort')}
            disabled={sortDisabled}
            className={cn('h-8 w-5 touch-none cursor-grab active:cursor-grabbing', sortDisabled ? 'invisible' : 'opacity-0 group-hover/row:opacity-100 focus-visible:opacity-100')}
            {...handleProps(options.sortPosition)}
          >
            <GripVertical />
          </Button>
        ) : (
          <span aria-hidden className="w-5 shrink-0" />
        )}
        <div className="min-w-0 flex-1 space-y-0.5">
          <div className="flex flex-wrap items-center gap-1.5">
            <CountryFlag name={proxy.displayName ?? proxy.name} code={proxy.country} />
            <span className="truncate text-[13px] font-medium text-foreground">{displayName}</span>
            {dialerLabel && dialerLabel.toUpperCase() !== 'DIRECT' && (
              <Badge variant="outline" className="font-normal">{t('badges.viaDialer', { name: dialerLabel })}</Badge>
            )}
            {proxyBadges(proxy).map((badge) => (
              <Badge key={badge} variant="secondary" className="font-normal">
                {badge}
              </Badge>
            ))}
          </div>
          <div className="flex flex-wrap items-center gap-1.5">
            <Copyable value={`${proxy.server}:${proxy.port}`} className="text-xs text-muted-foreground" />
            {proxy.tags.map((tag) => (
              <Badge key={tag} variant="outline" className="font-normal text-muted-foreground">
                {tag}
              </Badge>
            ))}
          </div>
        </div>
        {!isConfirming && (
          <ProxyStatusBars
            bars={buildProxyStatusBars(proxy, linkCheck, quality)}
            className="mr-2 hidden sm:flex"
          />
        )}
        <div className="flex shrink-0 items-center gap-1">
          {latencyLabel(proxy.name, 'w-24 shrink-0 truncate')}
          {isConfirming ? (
            <>
              <span className="mr-1 text-[13px] text-muted-foreground">{t('view.confirmDeletePrompt')}</span>
              <Button variant="destructive" size="sm" disabled={deleting !== null} onClick={() => void remove(proxy)}>
                {t(deleting === proxy.name ? 'common:actions.deleting' : 'common:actions.delete')}
              </Button>
              <Button variant="outline" size="sm" disabled={deleting !== null} onClick={() => setConfirming(null)}>
                {t('common:actions.cancel')}
              </Button>
            </>
          ) : (
            <span className="flex items-center gap-0.5 opacity-0 transition-opacity group-hover/row:opacity-100 group-focus-within/row:opacity-100 [&_svg]:size-3.5">
              <Button
                variant="ghost"
                size="icon-xs"
                aria-label={t('view.speedTestAria', { name: displayName })}
                title={t('view.speedTest')}
                disabled={!backend || detecting || speedTesting || busy || saving || deleting !== null}
                onClick={() => { setSpeedTestName(proxy.name); setSpeedTestOpen(true) }}
              >
                <Activity className="size-4" />
              </Button>
              {isLocal ? (
                <Button
                  variant="ghost"
                  size="icon-xs"
                  aria-label={t('view.editAria', { name: displayName })}
                  title={t('common:actions.edit')}
                  disabled={busy || saving || deleting !== null}
                  onClick={() => open({ index: options.localIndex!, draft: draftFrom(proxy) })}
                >
                  <Pencil className="size-4" />
                </Button>
              ) : (
                <Button
                  variant="ghost"
                  size="icon-xs"
                  aria-label={t('view.viewAria', { name: displayName })}
                  title={t('view.view')}
                  onClick={() => setInspecting(proxy)}
                >
                  <Eye className="size-4" />
                </Button>
              )}
              <DropdownMenu>
                <DropdownMenuTrigger render={<Button variant="ghost" size="icon-xs" aria-label={t('view.moreAria', { name: displayName })} title={t('view.more')} disabled={busy || saving || deleting !== null} />}>
                  <MoreHorizontal className="size-4" />
                </DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="min-w-36">
                  {isLocal ? (
                    <>
                      <DropdownMenuItem disabled={editing !== null} onClick={() => clone(proxy)}><Copy />{t('view.clone')}</DropdownMenuItem>
                      <DropdownMenuItem onClick={() => setQrProxy(proxy)}><QrCode />{t('view.showQr')}</DropdownMenuItem>
                      <DropdownMenuSeparator />
                      <DropdownMenuItem variant="destructive" onClick={() => void remove(proxy)}><Trash2 />{t('common:actions.delete')}</DropdownMenuItem>
                    </>
                  ) : (
                    <>
                      <DropdownMenuItem
                        disabled={editing !== null}
                        onClick={() => {
                          const draft = draftFrom(proxy)
                          draft.name = t('view.copyToLocalName', { name: displayName })
                          open({ index: null, draft })
                        }}
                      >
                        <Copy />{t('view.copyToLocal')}
                      </DropdownMenuItem>
                      <DropdownMenuItem onClick={() => setQrProxy(proxy)}><QrCode />{t('view.showQr')}</DropdownMenuItem>
                    </>
                  )}
                </DropdownMenuContent>
              </DropdownMenu>
            </span>
          )}
        </div>
      </li>
    )
  }

  return (
    <div className="space-y-5">
      <PageTabs label={t('tabs.ariaLabel')} value={view} onChange={setView} options={[
        { value: 'proxies', label: t('tabs.proxies') },
        { value: 'groups', label: t('tabs.groups') },
        { value: 'providers', label: t('tabs.providers') },
        { value: 'endpoints', label: t('tabs.endpoints') },
      ]} />
      <ProxySpeedTest open={speedTestOpen} name={speedTestName} settings={allSettings} onClose={() => setSpeedTestOpen(false)} onRunningChange={setSpeedTesting} />
      <ProxyQrCode proxy={qrProxy} onClose={() => setQrProxy(null)} />
      <ProxyUriImportDialog
        open={importOpen}
        initialText={importPrefill}
        existingNames={outboundNames}
        busy={busy || saving}
        onClose={() => setImportOpen(false)}
        onImport={async (imported) => {
          setSaving(true)
          const problem = await onUpdate({ proxies: [...proxies, ...imported] })
          setSaving(false)
          if (problem) return problem
          setNotice(t('view.importedNotice', { count: imported.length }))
          setTimeout(() => setNotice(''), 3000)
          return null
        }}
      />

      <ProxyEditorSheet
        editing={editing}
        proxies={proxies}
        endpoints={endpoints}
        settings={settings}
        outboundNames={outboundNames}
        effectiveStatus={effectiveStatus}
        tlsFingerprintSupported={tlsFingerprintSupported}
        tlsFingerprintProfiles={tlsFingerprintProfiles}
        echSupported={echSupported}
        saving={saving}
        busy={busy}
        error={error}
        onErrorChange={setError}
        onDraftChange={(updater) =>
          setEditing((current) => (current ? { ...current, draft: updater(current.draft) } : current))
        }
        onClose={() => setEditing(null)}
        onSave={save}
        onBatchImport={(raw) => {
          setImportPrefill(raw)
          setImportOpen(true)
        }}
      />

      {view === 'proxies' && <section className="space-y-3">
        <PageActions>
          <div className="flex flex-wrap items-center justify-end gap-2">
            {onNavigateTab && (
              <Button variant="outline" size="sm" onClick={() => onNavigateTab('config')}>
                <FileCode data-icon="inline-start" />{t('view.editAsConfig')}
              </Button>
            )}
            <Button
              variant="outline"
              size="sm"
              disabled={!backend || detecting || speedTesting || busy || saving || deleting !== null || allSettings.proxies.length + endpoints.length === 0}
              onClick={() => void detectLatency()}
            >
              {detecting ? <LoaderCircle data-icon="inline-start" className="animate-spin" /> : <Gauge data-icon="inline-start" />}
              {t(detecting ? 'view.testingLatency' : 'view.latencyTest')}
            </Button>
            <Button variant="outline" size="sm" onClick={() => { if (!speedTesting) setSpeedTestName(null); setSpeedTestOpen(true) }} disabled={!backend || detecting || busy || saving || deleting !== null || allSettings.proxies.length + endpoints.length === 0}>
              {speedTesting ? <LoaderCircle data-icon="inline-start" className="animate-spin" /> : <Activity data-icon="inline-start" />}
              {t('view.speedTest')}
            </Button>
            <Button
              variant="outline"
              size="sm"
              disabled={!backend || busy || saving || deleting !== null || editing !== null}
              onClick={() => { setImportPrefill(''); setImportOpen(true) }}
            >
              <Link2 data-icon="inline-start" />
              {t('view.importUri')}
            </Button>
            <Button
              size="sm"
              disabled={busy || saving || deleting !== null || editing !== null}
              onClick={() => open({ index: null, draft: emptyDraft() })}
            >
              <Plus data-icon="inline-start" />
              {t('view.addProxy')}
            </Button>
          </div>
        </PageActions>

        <SourceFilterBar
          label={t('view.sourceFilterAria')}
          options={[
            { id: 'all', label: t('common:labels.all'), count: proxies.length + remote.proxies.length },
            { id: 'local', label: t('common:labels.local'), count: proxies.length },
            ...(settings.providers ?? []).flatMap((p) => { const count = remote.proxies.filter((n) => n.providerId === p.id).length; return count ? [{ id: p.id, label: p.name, count, warn: !!remote.snapshots.find((s) => s.id === p.id)?.error }] : [] }),
          ]}
          value={sourceFilter}
          onChange={setSourceFilter}
          trailing={
            <button type="button" onClick={() => setView('providers')} className="cursor-pointer px-2 py-1 text-xs text-muted-foreground transition-colors hover:text-foreground">
              {t('view.manageSources')}
            </button>
          }
          search={{
            value: searchQuery,
            onChange: setSearchQuery,
            placeholder: t('view.searchPlaceholder'),
          }}
        />

        {notice && (
          <p role="status" className="text-[13px] text-muted-foreground">
            {notice}
          </p>
        )}

        {(sourceFilter === 'all' || sourceFilter === 'local') && <SourceSectionCard
          title={t('common:labels.local')}
          badge={t('common:labels.editable')}
        >
          {proxies.length === 0 ? (
            <div className="py-12 text-center text-[13px] text-muted-foreground">
              {t('view.empty')}
            </div>
          ) : filteredProxies.length === 0 ? (
            <div className="py-12 text-center text-[13px] text-muted-foreground">
              {t('view.noMatch')}
            </div>
          ) : (
            <ul ref={listRef} className="divide-y divide-border">
              {filteredProxies.map(({ proxy, index }, position) => renderProxyRow(proxy, {
                rowKey: proxy.name,
                sortPosition: position,
                localIndex: index,
              }))}
            </ul>
          )}
        </SourceSectionCard>}
        {remote.error && <p role="alert" className="text-sm text-destructive">{remote.error}</p>}
        {(settings.providers ?? []).filter((p) => (sourceFilter === 'all' || sourceFilter === p.id) && remote.proxies.some((n) => n.providerId === p.id)).map((provider) => {
          const snapshot = remote.snapshots.find((s) => s.id === provider.id)
          const nodes = remote.proxies.filter((n) => n.providerId === provider.id && (!trimmedQuery || resourceName(n).toLowerCase().includes(trimmedQuery) || n.server.toLowerCase().includes(trimmedQuery)))
          return <SourceSectionCard key={provider.id} title={provider.name} badge={t('badges.remoteReadOnly')} tone={snapshot?.error ? 'warning' : 'default'} status={snapshot?.error ? <span className="text-xs text-amber-600">{t('view.remoteUpdateFailed')}</span> : undefined} action={<Button size="sm" variant="outline" disabled={!!remote.updating || busy} onClick={() => void remote.update(provider.id)}>{t(remote.updating === provider.id ? 'view.updating' : 'view.updateNow')}</Button>}>
            {nodes.length ? <ul className="divide-y divide-border">{nodes.map((node) => renderProxyRow(node, { rowKey: node.name, readOnly: true }))}</ul> : <p className="px-4 py-6 text-center text-xs text-muted-foreground">{t('view.noMatch')}</p>}
          </SourceSectionCard>
        })}
      </section>}

      <Sheet open={inspecting !== null} onOpenChange={(open) => { if (!open) setInspecting(null) }}><SheetContent>{inspecting && <div className="space-y-4 p-5"><SheetTitle>{resourceName(inspecting)}</SheetTitle><p className="text-xs text-muted-foreground">{t('view.inspectHint')}</p><pre className="overflow-auto whitespace-pre-wrap text-xs">{JSON.stringify(inspecting, null, 2)}</pre></div>}</SheetContent></Sheet>
      {view === 'groups' && <ProxyGroupsSection settings={allSettings} busy={busy || saving || deleting !== null || editing !== null} onUpdate={onUpdate} />}

      {view === 'providers' && (
        <ProvidersSection
          settings={settings}
          busy={busy || saving || deleting !== null || editing !== null}
          supported={!!effectiveStatus?.capabilities?.includes('providers')}
          updateSupported={!!effectiveStatus?.capabilities?.includes('providerUpdate')}
          onUpdate={onUpdate}
        />
      )}

      {view === 'endpoints' && <EndpointsSection
        settings={settings}
        busy={busy || saving || deleting !== null || editing !== null}
        testing={!backend || detecting || speedTesting}
        onUpdate={onUpdate}
        latencyLabel={latencyLabel}
        onSpeedTest={(name) => { setSpeedTestName(name); setSpeedTestOpen(true) }}
      />}
    </div>
  )
}
