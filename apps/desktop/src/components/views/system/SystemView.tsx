import { useEffect, useId, useRef, useState, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { formatBackendMessage } from '@/lib/i18n'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { Check, Cable, Globe, Network, RefreshCw, Waypoints } from 'lucide-react'
import type { ProxyStatus } from '@/types'
import { getPhaseConfig } from '@/types'
import { Button } from '@/components/ui/button'
import { PageActions } from '@/components/layout/PageActions'
import { Badge } from '@/components/ui/badge'
import { Switch } from '@/components/ui/switch'
import { NetFilterComponentPanel } from '@/components/shared/NetFilterComponentPanel'
import { isWindowsDesktop } from '@/lib/platform'
import { remoteAddress } from '@/lib/remote-backends'
import { getNetFilterComponentStatus, type NetFilterComponentStatus } from '@/lib/netfilter-component'
import { clearSiteCategories } from '@/lib/geo'
import { clearIpInfo } from '@/lib/ip-info'
import { formatFeature, formatFeatures } from '@/lib/features'
import { activeCaptureMode, type CaptureSettings, type CaptureStatus, type ProxyEndpoint } from '@/lib/capture-settings'
import { CoreMemory } from './CoreMemory'

interface SystemViewProps {
  status: ProxyStatus | null
  dnsEnabled: boolean
  dnsBusy: boolean
  dnsError?: string
  unavailable: boolean
  busy: boolean
  onToggleDns: (enabled: boolean) => void
  onRefresh: () => void
  capture?: CaptureStatus | null
  captureError?: string
  onCaptureSettings?: (settings: CaptureSettings) => Promise<void>
}

function Row({ label, children, alignTop }: { label: string; children: ReactNode; alignTop?: boolean }) {
  return (
    <div className={`flex justify-between gap-6 px-4 py-3 ${alignTop ? 'items-start' : 'items-center'}`}>
      <dt className={`text-muted-foreground ${alignTop ? 'pt-0.5' : ''}`}>{label}</dt>
      <dd className="min-w-0 text-right">{children}</dd>
    </div>
  )
}

const CAPTURE_MODES = [
  { value: 'transparent', icon: Network },
  { value: 'vpn', icon: Globe },
  { value: 'tun', icon: Cable },
  { value: 'systemProxy', icon: Waypoints },
] as const

function endpointKey(endpoint: ProxyEndpoint) {
  return JSON.stringify([endpoint.inbound, endpoint.listen, endpoint.protocol])
}

function splitLines(value: string) {
  return value.split(/\r?\n/).map((line) => line.trim()).filter(Boolean)
}

function GeoData({ usesExtension }: { usesExtension: boolean }) {
  const { t } = useTranslation('settings')
  const input = useRef<HTMLInputElement>(null)
  const [action, setAction] = useState<'import' | 'download' | null>(null)
  const [message, setMessage] = useState('')

  async function download() {
    setAction('download')
    setMessage('')
    try {
      const changed = await invoke<boolean>('providers', { request: { operation: 'updateGeo' } })
      clearSiteCategories()
      clearIpInfo()
      window.dispatchEvent(new Event('cage-providers-updated'))
      setMessage(t(changed ? 'system.geo.downloaded' : 'system.geo.unchanged'))
    } catch (error) {
      setMessage(typeof error === 'string' ? error : t('system.geo.downloadFailed'))
    } finally {
      setAction(null)
    }
  }

  async function importFile(file: File) {
    if (file.size > 64 * 1024 * 1024) {
      setMessage(t('system.geo.fileTooLarge'))
      return
    }
    setAction('import')
    setMessage('')
    try {
      const extensionError = await invoke<string | null>('import_geo_data', await file.arrayBuffer(), {
        headers: { 'x-cage-geo-file': file.name.toLowerCase() },
      })
      clearSiteCategories()
      clearIpInfo()
      setMessage(extensionError && usesExtension
        ? t('system.geo.importedNeedsExtension', { error: extensionError })
        : t('system.geo.imported'))
    } catch (error) {
      setMessage(typeof error === 'string' ? error : t('system.geo.importFailed'))
    } finally {
      setAction(null)
    }
  }

  return (
    <section className="space-y-2">
      <h3 className="font-semibold text-foreground">{t('system.geo.title')}</h3>
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-border bg-card px-4 py-3">
        <p className="min-w-0 flex-[1_1_16rem] text-muted-foreground [overflow-wrap:anywhere]" role="status">
          {message || t(remoteAddress ? 'system.geo.hint' : 'system.geo.downloadHint')}
        </p>
        <input ref={input} type="file" accept=".dat,.mmdb" hidden onChange={(event) => {
          const file = event.currentTarget.files?.[0]
          event.currentTarget.value = ''
          if (file) void importFile(file)
        }} />
        <div className="flex flex-wrap gap-2">
          <Button variant="outline" size="sm" disabled={!!action} onClick={() => input.current?.click()}>
            {t('system.geo.importButton')}
          </Button>
          {!remoteAddress && <Button size="sm" disabled={!!action} onClick={() => void download()}>
            {t(action === 'download' ? 'system.geo.downloading' : 'system.geo.downloadButton')}
          </Button>}
        </div>
      </div>
    </section>
  )
}

function CaptureOptions({ capture, mode, onSave }: {
  capture: CaptureStatus
  mode: 'tun' | 'systemProxy'
  onSave: (next: CaptureSettings) => Promise<void>
}) {
  const { t } = useTranslation(['settings', 'common'])
  const { settings, choices } = capture
  const [routes, setRoutes] = useState(settings.tun.routes.join('\n'))
  const [excludedRoutes, setExcludedRoutes] = useState(settings.tun.exclude.join('\n'))
  const [excludedHosts, setExcludedHosts] = useState(settings.systemProxy.exclude.join('\n'))
  const selectClass = 'w-full rounded-md border border-border bg-background px-2.5 py-2 text-foreground'
  const inputClass = selectClass + ' min-h-16'
  const routeChanges = routes !== settings.tun.routes.join('\n') || excludedRoutes !== settings.tun.exclude.join('\n')
  const proxyChanges = excludedHosts !== settings.systemProxy.exclude.join('\n')
  if (mode === 'tun') {
    const selected = choices.tun.includes(settings.tun.inbound ?? '') ? settings.tun.inbound! : ''
    return (
      <div className="space-y-3 border-t border-border pt-3">
        {choices.tun.length > 0 && <label className="block space-y-1">
          <span>{t('system.captureOptions.tunInbound')}</span>
          <select className={selectClass} value={selected} onChange={(event) => {
            void onSave({ ...settings, mode, tun: { ...settings.tun, inbound: event.target.value || null } })
          }}>
            <option value="">{t('system.captureOptions.autoOption', { name: choices.tun[0] })}</option>
            {choices.tun.map((name) => <option key={name} value={name}>{name}</option>)}
          </select>
        </label>}
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={settings.tun.configureRoutes} onChange={(event) => {
            void onSave({ ...settings, mode, tun: { ...settings.tun, configureRoutes: event.target.checked } })
          }} />
          {t('system.captureOptions.configureRoutes')}
        </label>
        {settings.tun.configureRoutes && <>
          <label className="block space-y-1"><span>{t('system.captureOptions.capturedCidrs')}</span>
            <textarea className={inputClass} value={routes} onChange={(event) => setRoutes(event.target.value)}
              placeholder={t('system.captureOptions.capturedCidrsPlaceholder')} />
          </label>
          <label className="block space-y-1"><span>{t('system.captureOptions.excludedCidrs')}</span>
            <textarea className={inputClass} value={excludedRoutes} onChange={(event) => setExcludedRoutes(event.target.value)}
              placeholder={t('system.captureOptions.excludedCidrsPlaceholder')} />
          </label>
          {routeChanges && <Button size="sm" onClick={() => void onSave({
            ...settings, mode, tun: { ...settings.tun, routes: splitLines(routes), exclude: splitLines(excludedRoutes) },
          })}>{t('common:actions.save')}</Button>}
        </>}
      </div>
    )
  }
  const target = settings.systemProxy.target
  const selected = target && choices.systemProxy.some((item) => endpointKey(item) === endpointKey(target))
    ? endpointKey(target) : ''
  const automatic = choices.systemProxy[0]
  const describe = (endpoint: ProxyEndpoint) => `${endpoint.inbound} · ${endpoint.listen}`
  return (
    <div className="space-y-3 border-t border-border pt-3">
      {automatic && <label className="block space-y-1">
        <span>{t('system.captureOptions.proxyInbound')}</span>
        <select className={selectClass} value={selected} onChange={(event) => {
          const target = choices.systemProxy.find((item) => endpointKey(item) === event.target.value) ?? null
          void onSave({ ...settings, mode, systemProxy: { ...settings.systemProxy, target } })
        }}>
          <option value="">{t('system.captureOptions.autoOption', { name: describe(automatic) })}</option>
          {choices.systemProxy.map((item) => <option key={endpointKey(item)} value={endpointKey(item)}>{describe(item)}</option>)}
        </select>
      </label>}
      <label className="block space-y-1"><span>{t('system.captureOptions.proxyBypass')}</span>
        <textarea className={inputClass} value={excludedHosts} onChange={(event) => setExcludedHosts(event.target.value)}
          placeholder={t('system.captureOptions.proxyBypassPlaceholder')} />
      </label>
      {proxyChanges && <Button size="sm" onClick={() => void onSave({
        ...settings, mode, systemProxy: { ...settings.systemProxy, exclude: splitLines(excludedHosts) },
      })}>{t('common:actions.save')}</Button>}
    </div>
  )
}

export function SystemView({
  status,
  dnsEnabled,
  dnsBusy,
  dnsError,
  unavailable,
  busy,
  onToggleDns,
  onRefresh,
  capture,
  captureError,
  onCaptureSettings,
}: SystemViewProps) {
  const { t } = useTranslation(['settings', 'common'])
  const modeId = useId()
  const [memoryRefresh, setMemoryRefresh] = useState(0)
  const [netfilterStatus, setNetfilterStatus] = useState<NetFilterComponentStatus | null>(null)
  const [pendingTransparent, setPendingTransparent] = useState(false)
  const refreshMemory = () => setMemoryRefresh((value) => value + 1)
  const captureMode = capture?.settings.mode ?? activeCaptureMode(status?.backend)
  const localWindows = isWindowsDesktop && !remoteAddress

  useEffect(() => {
    if (!localWindows) return
    let current = true
    void getNetFilterComponentStatus().then((next) => {
      if (current) setNetfilterStatus(next)
    }).catch(() => {})
    return () => { current = false }
  }, [localWindows])
  const phaseInfo = status ? getPhaseConfig(status.phase) : {
    label: t('common:status.checking'),
    color: 'text-muted-foreground',
    dotClass: 'bg-muted-foreground/30',
  }
  const isMac = (!status?.backend && !isWindowsDesktop) || status?.backend === 'macos' || status?.backend === 'macos-packet'
  const features = formatFeatures(status?.features)
  const allocator = status?.allocator ? formatFeature(status.allocator) : null
  const memorySupported = unavailable ? false : status && !!status.capabilities?.includes('memoryUsage')

  return (
    <div className="mx-auto w-full max-w-3xl space-y-8 text-[13px]">
      <section className="space-y-2">
        <h3 className="font-semibold text-foreground">{t('system.status.title')}</h3>
        <PageActions>
          <Button variant="ghost" size="sm" onClick={() => {
            refreshMemory()
            onRefresh()
          }} disabled={busy || unavailable} className="text-muted-foreground">
            <RefreshCw data-icon="inline-start" className={busy ? 'animate-spin' : undefined} />
            {t('common:actions.refresh')}
          </Button>
        </PageActions>
        <dl className="divide-y divide-border rounded-xl border border-border bg-card">
          <Row label={t('system.status.proxyStatus')}>
            <span className="inline-flex items-center gap-1.5">
              <span className={`size-1.5 rounded-full ${phaseInfo.dotClass}`} />
              {phaseInfo.label}
            </span>
          </Row>
          {status && ['error', 'approval_required', 'unavailable'].includes(status.phase) && <Row label={t('system.status.details')}>{formatBackendMessage(status.messageCode, status.messageParams, status.message)}</Row>}
          {status?.backend && <Row label={t('system.status.captureMode')}>{t(`system.backends.${status.backend}`, { defaultValue: status.backend })}</Row>}
          {status?.backendVersion && <Row label={t('system.status.version')}>{status.backendVersion}</Row>}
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

      <CoreMemory key={memorySupported ? status?.instanceId ?? '' : 'unavailable'}
        supported={memorySupported ?? undefined} refreshVersion={memoryRefresh} onRefresh={refreshMemory} />

      {onCaptureSettings && (
        <section className="space-y-2">
          <h3 className="font-semibold text-foreground">{t('capture.title')}</h3>
          {captureError && <p role="alert" className="text-xs text-destructive">{captureError}</p>}
          <fieldset disabled={busy || dnsBusy || unavailable || !capture} className="space-y-3 rounded-xl border border-border bg-card px-4 py-3">
            <legend className="sr-only">{t('capture.title')}</legend>
            <div className="grid gap-3 sm:grid-cols-2">
              {CAPTURE_MODES.map(({ value, icon: Icon }) => {
                const title = t(`capture.modes.${value}.title`)
                const description = t(`capture.modes.${value}.description`)
                const selected = (pendingTransparent && value === 'transparent') || (!pendingTransparent && captureMode === value)
                const missingNetfilter = localWindows && value === 'transparent' && netfilterStatus && !netfilterStatus.installed
                return (
                <label key={value} className="relative min-w-0">
                  <input
                    type="radio"
                    name={modeId}
                    value={value}
                    checked={selected}
                    disabled={!capture?.supported.includes(value)}
                    onChange={() => {
                      if (!capture) return
                      if (missingNetfilter) {
                        setPendingTransparent(true)
                        return
                      }
                      setPendingTransparent(false)
                      void onCaptureSettings({ ...capture.settings, mode: value })
                    }}
                    aria-labelledby={`${modeId}-${value}-title`}
                    aria-describedby={`${modeId}-${value}-description`}
                    className="peer sr-only"
                  />
                  <span className="flex h-full cursor-pointer items-center gap-3 rounded-xl border border-border bg-background p-4 transition-colors hover:border-primary/40 peer-checked:border-primary peer-checked:bg-primary/5 peer-focus-visible:ring-1 peer-focus-visible:ring-brand peer-disabled:cursor-not-allowed peer-disabled:opacity-50">
                    <Icon aria-hidden="true" className={`size-8 shrink-0 ${selected ? 'text-primary' : 'text-muted-foreground'}`} strokeWidth={1.5} />
                    <span className="min-w-0 space-y-1 pr-5">
                      <span id={`${modeId}-${value}-title`} className="flex flex-wrap items-center gap-1.5 text-[13px] font-medium">
                        <span>{title}</span>
                        {localWindows && value === 'transparent' && netfilterStatus && (
                          netfilterStatus.installed ? (
                            netfilterStatus.version && (
                              <Badge variant="secondary" className="h-4.5 px-1.5 font-mono text-[11px] font-normal text-muted-foreground">
                                DLL v{netfilterStatus.version}
                              </Badge>
                            )
                          ) : (
                            <Badge variant="outline" className="h-4.5 border-amber-500/40 bg-amber-500/10 px-1.5 text-[11px] font-normal text-amber-600 dark:text-amber-400">
                              {t('capture.missingComponent')}
                            </Badge>
                          )
                        )}
                      </span>
                      <span id={`${modeId}-${value}-description`} className="block text-xs leading-relaxed text-muted-foreground">{description}</span>
                    </span>
                    <Check aria-hidden="true" className={`absolute top-3 right-3 size-4 text-primary ${selected ? '' : 'invisible'}`} />
                  </span>
                </label>
                )
              })}
            </div>
            {localWindows && netfilterStatus && (pendingTransparent || captureMode === 'transparent') && (
              <NetFilterComponentPanel
                status={netfilterStatus}
                allowManageInstalled
                onStatusChange={(next) => {
                  setNetfilterStatus(next)
                  if (next.installed && pendingTransparent && capture) {
                    setPendingTransparent(false)
                    void onCaptureSettings({ ...capture.settings, mode: 'transparent' })
                  } else if (!next.installed && captureMode === 'transparent') {
                    setPendingTransparent(true)
                  }
                }}
              />
            )}
            {capture && !pendingTransparent && (captureMode === 'tun' || captureMode === 'systemProxy') && (
              <CaptureOptions key={captureMode} capture={capture} mode={captureMode} onSave={onCaptureSettings} />
            )}
            {status?.enabled && <p className="text-xs text-muted-foreground">{t('system.captureOptions.switchInterrupts')}</p>}
            {captureMode === 'vpn' && <p className="text-xs text-muted-foreground">{t('system.captureOptions.vpnLimitations')}{isWindowsDesktop && t('system.captureOptions.vpnNoIpv6')}</p>}
          </fieldset>
        </section>
      )}

      {isTauri() && <GeoData usesExtension={isMac && captureMode !== 'systemProxy' && captureMode !== 'tun'} />}

      {isMac && status?.backend !== 'macos-packet' && (
        <section className="space-y-2">
          <h3 className="font-semibold text-foreground">{t('system.dnsLog.title')}</h3>
          <div className="rounded-xl border border-border bg-card">
            <div className="flex items-center justify-between gap-6 px-4 py-3">
              <div className="min-w-0">
                <div className="text-foreground">{t('system.dnsLog.toggle')}</div>
                <p className="mt-0.5 text-xs text-muted-foreground">{t('system.dnsLog.hint')}</p>
              </div>
              <Switch
                aria-label={t('system.dnsLog.toggle')}
                checked={dnsEnabled}
                disabled={dnsBusy || unavailable}
                onCheckedChange={(checked) => onToggleDns(checked)}
              />
            </div>
            {dnsError && (
              <p role="alert" className="border-t border-border px-4 py-2.5 text-destructive">{dnsError}</p>
            )}
          </div>
        </section>
      )}

      {isMac && (
        <section className="space-y-2">
          <h3 className="font-semibold text-foreground">{t('system.permissions.title')}</h3>
          <div className="space-y-1.5 rounded-xl border border-border bg-card px-4 py-3 leading-relaxed">
            <p>{t('system.permissions.body')}</p>
            <p className="text-muted-foreground">{t('system.permissions.path')}</p>
          </div>
        </section>
      )}
    </div>
  )
}
