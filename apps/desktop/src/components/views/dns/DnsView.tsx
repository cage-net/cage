import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { GripVertical, Pencil, Plus, Trash2 } from 'lucide-react'
import { backend } from '@/lib/backend'
import type { DnsQualitySnapshot } from '@/lib/dns-quality'
import { buildDnsStatus } from '@/lib/dns-status-bars'
import { mockDnsQualitySnapshot } from '@/lib/mock/mock-connections'
import { policyNames } from '@/lib/proxy-groups'
import { modeDns, dnsOverride, getRoutingModes } from '@/lib/routing'
import { usePageVisible } from '@/hooks/use-page-visible'
import { useRouteTab } from '@/hooks/use-route-tab'
import { moveItem, useDragSort } from '@/hooks/use-drag-sort'
import { cn } from '@/lib/utils'
import type { DnsConfig, ModeDnsConfig, ProxyStatus, RoutingMode, Settings } from '@/types'
import { PageActions } from '@/components/layout/PageActions'
import { PageTabs } from '@/components/layout/PageTabs'
import { ProxyStatusBars } from '@/components/proxies/ProxyStatusBars'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Switch } from '@/components/ui/switch'
import { Sheet, SheetContent, SheetTitle, SheetDescription } from '@/components/ui/sheet'
import {
  Choice,
  ConfigForm,
  NumberField,
  TextField,
  Toggle,
} from '@/components/common/ConfigForm'
import { ListField } from '@/components/common/ConfigForm'
import { DnsRouting } from './DnsRouting'
import { DnsQueryDetector } from './DnsQueryDetector'
import { DnsFakeIp } from './DnsFakeIp'
import {
  changeDnsType,
  cleanDnsServer,
  cleanSettings,
  dnsListeners,
  dnsServerError,
  settingsError,
} from '@/lib/config-form'

type Props = {
  settings: Settings
  busy: boolean
  status: ProxyStatus | null
  onUpdate: (patch: Partial<Settings>) => Promise<string | null>
}

type DnsScope = 'common' | RoutingMode
type DnsProtocol = DnsConfig['upstream'][number]['type']
const PROTOCOL_VALUES: readonly DnsProtocol[] = ['system', 'udp', 'tcp', 'dot', 'doq', 'doh']

const toneClasses = {
  ok: 'text-success',
  degraded: 'text-amber-700 dark:text-amber-400',
  failed: 'text-destructive',
  none: 'text-muted-foreground',
} as const

type ServerEditor = { index: number | null; draft: DnsConfig['upstream'][number] }

type DnsServersSectionProps = {
  dns: DnsConfig
  disabled: boolean
  dnsQualitySupported: boolean
  quality: DnsQualitySnapshot | null
  onAdd: () => void
  onEdit: (index: number) => void
  onDelete: (index: number) => void
  onReorder: (from: number, to: number) => void
}

function DnsServersSection({
  dns,
  disabled,
  dnsQualitySupported,
  quality,
  onAdd,
  onEdit,
  onDelete,
  onReorder,
}: DnsServersSectionProps) {
  const { t } = useTranslation(['dns', 'common'])
  const formatServerEndpoint = (upstream: DnsConfig['upstream'][number]): string => {
    if (upstream.type === 'system') return t('servers.systemEndpoint')
    const endpoint =
      upstream.type === 'doh'
        ? upstream.url || t('servers.noAddress')
        : `${upstream.server || t('servers.noAddress')}:${upstream.port ?? (upstream.type === 'dot' || upstream.type === 'doq' ? 853 : 53)}`
    return upstream.bootstrap?.length ? t('servers.withBootstrap', { endpoint, servers: upstream.bootstrap.join(', ') }) : endpoint
  }
  const sortDisabled = disabled || dns.upstream.length < 2
  const { listRef, handleProps, rowClass } = useDragSort<HTMLUListElement>({
    disabled: sortDisabled,
    onMove: onReorder,
  })

  return (
    <section className="space-y-3 border-t border-border pt-6">
      <div className="flex min-h-8 items-center justify-between gap-3">
        <div className="flex items-baseline gap-2.5">
          <h3 className="text-sm font-semibold">
            {t('servers.title')}
            <span className="ml-2 font-normal text-muted-foreground">{dns.upstream.length}</span>
          </h3>
          {dnsQualitySupported && (
            <span className="hidden text-xs text-muted-foreground sm:inline">
              {t('servers.passiveHint')}
            </span>
          )}
        </div>
        <div className="flex items-center gap-2">
          <Button
            type="button"
            variant="outline"
            size="sm"
            disabled={disabled}
            onClick={onAdd}
          >
            <Plus data-icon="inline-start" />{t('servers.add')}
          </Button>
        </div>
      </div>
      {!dns.upstream.length ? (
        <p className="py-4 text-xs text-muted-foreground">{t('servers.empty')}</p>
      ) : (
        <ul ref={listRef} className="divide-y divide-border">
          {dns.upstream.map((upstream, index) => {
            const name = upstream.name || t('servers.defaultName', { number: index + 1 })
            const protocolLabel = t(`protocols.${upstream.type}`)
            const endpoint = formatServerEndpoint(upstream)
            const outboundLabel =
              upstream.type === 'system'
                ? null
                : dns.routing?.mode === 'trafficRules'
                  ? t('servers.followsRules')
                  : upstream.outbound && upstream.outbound !== 'DIRECT'
                    ? upstream.outbound
                    : t('common:route.direct')
            const referenced = [
              dns.routing?.fallback ?? [],
              ...(dns.routing?.rules ?? []).map((rule) => rule.upstream),
            ].some((names) =>
              names.some((item) => item.toLowerCase() === upstream.name.toLowerCase()),
            )
            const serverStatus = dnsQualitySupported ? buildDnsStatus(upstream, quality) : null
            return (
              <li
                key={index}
                data-sort-row
                className={cn('group/row relative flex items-center gap-2.5 py-2.5', rowClass(index))}
              >
                <Button
                  type="button"
                  size="icon-sm"
                  variant="ghost"
                  aria-label={t('servers.dragAria', { name })}
                  title={t('servers.dragTitle')}
                  disabled={sortDisabled}
                  className={cn(
                    'h-7 w-5 shrink-0 touch-none cursor-grab active:cursor-grabbing',
                    sortDisabled ? 'invisible' : 'opacity-0 group-hover/row:opacity-100 focus-visible:opacity-100',
                  )}
                  {...handleProps(index)}
                >
                  <GripVertical />
                </Button>
                <button
                  type="button"
                  disabled={disabled}
                  aria-label={t('servers.editServerAria', { name })}
                  className="min-w-0 flex-1 cursor-pointer rounded-md text-left outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:opacity-50"
                  onClick={() => onEdit(index)}
                >
                  <span className="flex flex-wrap items-center gap-1.5">
                    <span className="truncate text-[13px] font-medium">{name}</span>
                    <Badge variant="secondary">{protocolLabel}</Badge>
                    {outboundLabel && <Badge variant="outline">{outboundLabel}</Badge>}
                  </span>
                  <span className="mt-0.5 block truncate text-xs text-muted-foreground" title={endpoint}>
                    {endpoint}
                  </span>
                </button>
                {serverStatus && (
                  <ProxyStatusBars
                    bars={serverStatus.bars}
                    className="mr-1 hidden sm:flex"
                  />
                )}
                <div className="flex shrink-0 items-center gap-1">
                  {serverStatus && (
                    <span
                      role="status"
                      title={serverStatus.tooltip}
                      className={cn(
                        'mr-1 w-20 shrink-0 truncate text-right text-xs tabular-nums',
                        toneClasses[serverStatus.tone],
                      )}
                    >
                      {serverStatus.label}
                    </span>
                  )}
                  <Button
                    type="button"
                    size="icon-sm"
                    variant="ghost"
                    aria-label={t('servers.editAria', { name })}
                    title={t('common:actions.edit')}
                    disabled={disabled}
                    onClick={() => onEdit(index)}
                  >
                    <Pencil />
                  </Button>
                  <Button
                    type="button"
                    size="icon-sm"
                    variant="ghost"
                    aria-label={t('servers.deleteAria', { name })}
                    title={referenced ? t('servers.inUseHint') : t('common:actions.delete')}
                    disabled={disabled || referenced}
                    onClick={() => onDelete(index)}
                  >
                    <Trash2 />
                  </Button>
                </div>
              </li>
            )
          })}
        </ul>
      )}
      {!dns.upstream.length && (
        <p className="text-[13px] text-destructive">{t('servers.requiredNotice')}</p>
      )}
    </section>
  )
}

export function DnsView({ settings, busy, status, onUpdate }: Props) {
  const { t } = useTranslation(['dns', 'common'])
  const scopeOptions: { value: DnsScope; label: string }[] = [
    { value: 'common', label: t('scope.common') },
    ...getRoutingModes().map((mode) => ({ value: mode.value, label: t('scope.mode', { mode: mode.label }) })),
  ]
  const protocols: { value: DnsProtocol; label: string }[] = PROTOCOL_VALUES.map((value) => ({
    value,
    label: t(`protocols.${value}`),
  }))
  const [dnsScope, setDnsScope] = useRouteTab<DnsScope>('common')
  const [editingServer, setEditingServer] = useState<ServerEditor | null>(null)
  const [serverError, setServerError] = useState<string | null>(null)
  const mockPreview = !backend && import.meta.env.DEV && new URLSearchParams(window.location.search).has('mock')
  const [quality, setQuality] = useState<DnsQualitySnapshot | null>(() =>
    mockPreview ? mockDnsQualitySnapshot(settings.dns?.upstream ?? []) : null,
  )
  const visible = usePageVisible()
  const dnsQualitySupported = mockPreview || !!status?.capabilities?.includes('dnsQualityStatistics')
  const isProxyRunning = !!status?.enabled

  useEffect(() => {
    if (!backend || !visible || !dnsQualitySupported) return
    let active = true
    let timer: ReturnType<typeof setTimeout>
    const load = async () => {
      try {
        const snapshot = await backend!.dnsQuality({ hours: 24, includeBuckets: true })
        if (active) setQuality(snapshot)
      } catch {
        /* Do not block config editing when passive stats are unavailable */
      } finally {
        if (active) timer = setTimeout(() => void load(), 5000)
      }
    }
    void load()
    return () => {
      active = false
      clearTimeout(timer)
    }
  }, [visible, dnsQualitySupported, status?.instanceId])

  const saved = {
    dns: settings.dns,
    routing: settings.routing,
  }
  const canonical = JSON.stringify(saved)

  return (
    <>
      <PageTabs
        label={t('scope.ariaLabel')}
        value={dnsScope}
        options={scopeOptions}
        onChange={(value) => {
          setDnsScope(value)
          setEditingServer(null)
          setServerError(null)
        }}
      />
      <ConfigForm
        saved={saved}
        busy={busy}
        isProxyRunning={isProxyRunning}
        onSave={async (draft) => {
          const next = cleanSettings({ ...draft, controller: settings.controller })
          const error = settingsError(cleanSettings({ ...next, dns: modeDns(next, next.routing?.mode ?? 'rule') }))
          return error ?? (await onUpdate({ dns: next.dns, routing: next.routing }))
        }}
      >
        {(draft, update, disabled) => {
          const patch = (next: Partial<typeof draft>) => update({ ...draft, ...next })
          const customDns = dnsScope === 'common' ? draft.dns : draft.routing?.[dnsScope]?.dns
          const dns = customDns ? (dnsScope === 'common' ? draft.dns : modeDns(draft, dnsScope)) : undefined
          const dirty = JSON.stringify(draft) !== canonical

          const patchModeDns = (next: ModeDnsConfig | undefined) => {
            if (dnsScope === 'common') return
            patch({ routing: { ...draft.routing, [dnsScope]: { ...draft.routing?.[dnsScope], dns: next } } })
          }

          const patchDns = (next: Partial<DnsConfig>) => {
            if (!dns) return
            if (dnsScope === 'common') patch({ dns: { ...dns, ...next } })
            else patchModeDns({ ...customDns, ...next } as ModeDnsConfig)
          }

          const listenAddresses = dnsListeners(dns?.listen)

          // Hit counts correspond to the active backend rules; hide them when edits are unsaved or differ from the running config to avoid mismatches.
          const ruleHits = (unsaved: boolean) => {
            const running = modeDns(saved, settings.routing?.mode ?? 'rule')
            if (unsaved || !dnsQualitySupported || !quality?.ruleHits) return null
            return JSON.stringify(running?.routing) === JSON.stringify(dns?.routing) ? quality.ruleHits : null
          }

          const openServer = (index: number | null) => {
            setServerError(null)
            if (index !== null) {
              setEditingServer({ index, draft: structuredClone(dns!.upstream[index]) })
              return
            }
            let number = 1
            while (dns?.upstream.some((item) => item.name.toLowerCase() === `dns-${number}`)) number++
            setEditingServer({
              index: null,
              draft: { name: `DNS-${number}`, type: 'udp', server: '', port: 53 },
            })
          }

          const saveServer = () => {
            if (!editingServer || !dns) return
            const error = dnsServerError(editingServer.draft, dns.upstream, editingServer.index)
            if (error) {
              setServerError(error)
              return
            }
            const finalized = cleanDnsServer(editingServer.draft)
            const previousName = editingServer.index === null ? undefined : dns.upstream[editingServer.index].name
            const rename = (names: string[]) =>
              names.map((name) =>
                previousName && name.toLowerCase() === previousName.toLowerCase() ? finalized.name : name,
              )
            patchDns({
              routing: dns.routing && {
                ...dns.routing,
                fallback: dns.routing.fallback && rename(dns.routing.fallback),
                rules: dns.routing.rules?.map((rule) => ({ ...rule, upstream: rename(rule.upstream) })),
              },
              upstream:
                editingServer.index === null
                  ? [...dns.upstream, finalized]
                  : dns.upstream.map((item, i) => (i === editingServer.index ? finalized : item)),
            })
            setEditingServer(null)
            setServerError(null)
          }

          return (
            <>
              <div className="flex items-center justify-between gap-4">
                <div>
                  <div className="text-[13px] font-medium">
                    {t(dnsScope === 'common' ? 'toggle.enableCommon' : 'toggle.enableMode')}
                  </div>
                  <p className="mt-0.5 text-xs text-muted-foreground">
                    {t(dnsScope === 'common' ? 'toggle.commonDescription' : 'toggle.modeDescription')}
                  </p>
                </div>
                <Switch
                  aria-label={t(dnsScope === 'common' ? 'toggle.enableCommon' : 'toggle.enableMode')}
                  checked={!!dns}
                  disabled={disabled}
                  onCheckedChange={(enabled) => {
                    setEditingServer(null)
                    setServerError(null)
                    if (dnsScope === 'common') {
                      patch({ dns: enabled ? { upstream: [{ name: t('common:routingValidation.defaultSystemDnsName'), type: 'system' }] } : undefined })
                    } else {
                      patchModeDns(enabled ? (draft.dns ? {} : dnsOverride()) : undefined)
                    }
                  }}
                />
              </div>

              {!dns ? (
                <p className="border-t border-border py-10 text-center text-[13px] text-muted-foreground">
                  {t(dnsScope === 'common' ? 'toggle.commonDisabled' : 'toggle.modeInherited')}
                </p>
              ) : (
                <>
                  <PageActions>
                    <DnsQueryDetector
                      settings={{ ...settings, dns: draft.dns, routing: draft.routing }}
                      dnsScope={dnsScope}
                      dirty={dirty}
                      busy={disabled}
                    />
                  </PageActions>
                  <DnsServersSection
                    dns={dns}
                    disabled={disabled}
                    dnsQualitySupported={dnsQualitySupported}
                    quality={quality}
                    onAdd={() => openServer(null)}
                    onEdit={(index) => openServer(index)}
                    onDelete={(index) =>
                      patchDns({ upstream: dns.upstream.filter((_, i) => i !== index) })
                    }
                    onReorder={(from, to) =>
                      patchDns({ upstream: moveItem(dns.upstream, from, to) })
                    }
                  />

                  <div className="border-t border-border pt-6">
                    <DnsRouting dns={dns} busy={disabled} hits={ruleHits(dirty)} onChange={(routing) => patchDns({ routing })} />
                  </div>

                  <div className={`grid items-start gap-8 border-t border-border pt-6 ${dnsScope === 'common' ? 'lg:grid-cols-2' : 'max-w-xl'}`}>
                    {dnsScope === 'common' && (
                      <section className="space-y-4">
                        <h3 className="text-sm font-semibold">{t('listen.title')}</h3>
                        <div className="space-y-2">
                          <div className="flex items-center justify-between gap-2">
                            <Label className="text-xs font-normal text-muted-foreground">{t('listen.addressesLabel')}</Label>
                            <Button
                              type="button"
                              variant="outline"
                              size="sm"
                              disabled={disabled}
                              onClick={() => patchDns({ listen: [...listenAddresses, ''] })}
                            >
                              <Plus data-icon="inline-start" />{t('listen.addAddress')}
                            </Button>
                          </div>
                          {listenAddresses.length > 0 && (
                            <div className="space-y-2">
                              {listenAddresses.map((address, index) => (
                                <div key={index} className="flex items-center gap-2">
                                  {typeof address === 'string' ? <Input
                                    aria-label={t('listen.addressAria', { index: index + 1 })}
                                    className="font-mono text-xs"
                                    value={address}
                                    placeholder="127.0.0.1:53"
                                    disabled={disabled}
                                    onChange={(event) =>
                                      patchDns({
                                        listen: listenAddresses.map((item, i) =>
                                          i === index ? event.target.value : item,
                                        ),
                                      })
                                    }
                                  /> : (
                                    <div className="flex min-w-0 flex-1 items-center gap-2 font-mono text-xs">
                                      <Badge variant="outline">{protocols.find(({ value }) => value === address.type)?.label}</Badge>
                                      <span className="truncate">{address.address}{address.path}</span>
                                    </div>
                                  )}
                                  <Button
                                    type="button"
                                    variant="ghost"
                                    size="icon-sm"
                                    aria-label={t('listen.deleteAddressAria', { index: index + 1 })}
                                    title={t('common:actions.delete')}
                                    disabled={disabled}
                                    onClick={() =>
                                      patchDns({ listen: listenAddresses.filter((_, i) => i !== index) })
                                    }
                                  >
                                    <Trash2 />
                                  </Button>
                                </div>
                              ))}
                            </div>
                          )}
                          <p className="text-xs text-muted-foreground">{t('listen.hint')}</p>
                        </div>
                        <div className="space-y-3 pt-1">
                          <Label className="flex cursor-pointer items-center justify-between gap-3 text-[13px] font-normal">
                            <span>{t('listen.hijackUdp')}</span>
                            <Switch
                              aria-label={t('listen.hijackUdp')}
                              checked={dns.hijack?.includes('udp:53') ?? false}
                              disabled={disabled}
                              onCheckedChange={(enabled) =>
                                patchDns({
                                  hijack: enabled
                                    ? [...(dns.hijack ?? []), 'udp:53']
                                    : dns.hijack?.filter((item) => item !== 'udp:53'),
                                })
                              }
                            />
                          </Label>
                          <Label className="flex cursor-pointer items-center justify-between gap-3 text-[13px] font-normal">
                            <span>{t('listen.hijackTcp')}</span>
                            <Switch
                              aria-label={t('listen.hijackTcp')}
                              checked={dns.hijack?.includes('tcp:53') ?? false}
                              disabled={disabled}
                              onCheckedChange={(enabled) =>
                                patchDns({
                                  hijack: enabled
                                    ? [...(dns.hijack ?? []), 'tcp:53']
                                    : dns.hijack?.filter((item) => item !== 'tcp:53'),
                                })
                              }
                            />
                          </Label>
                        </div>
                      </section>
                    )}

                    <section className="space-y-4">
                      <h3 className="text-sm font-semibold">{t('query.title')}</h3>
                      <div className="grid gap-4 sm:grid-cols-2">
                        <NumberField
                          label={t('query.timeoutLabel')}
                          value={dns.timeoutMs}
                          onChange={(timeoutMs) => patchDns({ timeoutMs })}
                          max={300000}
                          placeholder="5000"
                        />
                        <NumberField
                          label={t('query.maxInflightLabel')}
                          value={dns.maxInflight}
                          onChange={(maxInflight) => patchDns({ maxInflight })}
                          max={65536}
                          placeholder="256"
                        />
                        {dnsScope === 'common' && (
                          <NumberField
                            label={t('query.cacheCapacityLabel')}
                            value={dns.cacheCapacity}
                            onChange={(cacheCapacity) => patchDns({ cacheCapacity })}
                            min={0}
                            max={1000000}
                            placeholder="4096"
                            hint={t('query.cacheCapacityHint')}
                          />
                        )}
                      </div>
                    </section>
                  </div>

                  {dnsScope === 'common' && (
                    <DnsFakeIp value={dns.fakeIp} disabled={disabled} onChange={(fakeIp) => patchDns({ fakeIp })} />
                  )}
                </>
              )}

              <Sheet
                open={editingServer !== null}
                onOpenChange={(next) => {
                  if (!next && !disabled) {
                    setEditingServer(null)
                    setServerError(null)
                  }
                }}
              >
                {editingServer && (
                  <SheetContent>
                    <div className="border-b border-border p-5 pr-12">
                      <SheetTitle className="text-[15px] font-semibold">
                        {t(editingServer.index === null ? 'servers.addTitle' : 'servers.editTitle')}
                      </SheetTitle>
                      <SheetDescription className="mt-1 text-[13px] text-muted-foreground">
                        {t('servers.sheetDescription')}
                      </SheetDescription>
                    </div>
                    <form
                      className="flex min-h-0 flex-1 flex-col"
                      onSubmit={(event) => {
                        event.preventDefault()
                        event.stopPropagation()
                        saveServer()
                      }}
                    >
                      <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain p-5">
                        <fieldset disabled={disabled} className="space-y-4 disabled:opacity-60">
                          <TextField
                            label={t('servers.nameLabel')}
                            value={editingServer.draft.name}
                            onChange={(name) => {
                              setEditingServer({
                                ...editingServer,
                                draft: { ...editingServer.draft, name },
                              })
                              setServerError(null)
                            }}
                            required
                          />
                          <Choice
                            label={t('servers.protocolLabel')}
                            value={editingServer.draft.type}
                            options={protocols}
                            onChange={(type) => {
                              setEditingServer({
                                ...editingServer,
                                draft: changeDnsType(editingServer.draft, type),
                              })
                              setServerError(null)
                            }}
                          />
                          {editingServer.draft.type !== 'system' && (
                            <>
                              {editingServer.draft.type === 'doh' ? (
                                <TextField
                                  label={t('servers.dohUrlLabel')}
                                  value={editingServer.draft.url ?? ''}
                                  onChange={(url) => {
                                    setEditingServer({
                                      ...editingServer,
                                      draft: { ...editingServer.draft, url },
                                    })
                                    setServerError(null)
                                  }}
                                  placeholder="https://dns.example.com/dns-query"
                                  required
                                />
                              ) : (
                                <>
                                  <TextField
                                    label={t('servers.addressLabel')}
                                    value={editingServer.draft.server ?? ''}
                                    onChange={(server) => {
                                      setEditingServer({
                                        ...editingServer,
                                        draft: { ...editingServer.draft, server },
                                      })
                                      setServerError(null)
                                    }}
                                    placeholder={t('servers.addressPlaceholder')}
                                    required
                                  />
                                  <NumberField
                                    label={t('servers.portLabel')}
                                    value={editingServer.draft.port}
                                    onChange={(port) => {
                                      setEditingServer({
                                        ...editingServer,
                                        draft: { ...editingServer.draft, port },
                                      })
                                      setServerError(null)
                                    }}
                                    max={65535}
                                    placeholder={
                                      editingServer.draft.type === 'udp' || editingServer.draft.type === 'tcp'
                                        ? '53'
                                        : '853'
                                    }
                                  />
                                </>
                              )}
                              {['dot', 'doq', 'doh'].includes(editingServer.draft.type) && (
                                <TextField
                                  label={t('servers.sniLabel')}
                                  value={editingServer.draft.serverName ?? ''}
                                  onChange={(serverName) => {
                                    setEditingServer({
                                      ...editingServer,
                                      draft: { ...editingServer.draft, serverName },
                                    })
                                    setServerError(null)
                                  }}
                                  hint={t('servers.sniHint')}
                                />
                              )}
                              {editingServer.draft.type === 'doq' && (
                                <div className="space-y-1">
                                  <Toggle
                                    label="0-RTT"
                                    checked={editingServer.draft.zeroRtt ?? true}
                                    onChange={(zeroRtt) => {
                                      setEditingServer({
                                        ...editingServer,
                                        draft: { ...editingServer.draft, zeroRtt },
                                      })
                                      setServerError(null)
                                    }}
                                  />
                                  <p className="text-xs text-muted-foreground">
                                    {t('servers.zeroRttHint')}
                                  </p>
                                </div>
                              )}
                              <ListField
                                label={t('servers.bootstrapLabel')}
                                value={editingServer.draft.bootstrap}
                                onChange={(bootstrap) => {
                                  setEditingServer({
                                    ...editingServer,
                                    draft: { ...editingServer.draft, bootstrap },
                                  })
                                  setServerError(null)
                                }}
                                hint={t('servers.bootstrapHint')}
                              />
                              <Choice
                                label={t('servers.outboundLabel')}
                                value={editingServer.draft.outbound ?? 'DIRECT'}
                                options={[
                                  { value: 'DIRECT', label: t('common:route.direct') },
                                  ...policyNames(settings).map((name) => ({
                                    value: name,
                                    label: name,
                                  })),
                                  ...(editingServer.draft.outbound &&
                                  editingServer.draft.outbound !== 'DIRECT' &&
                                  !policyNames(settings).includes(editingServer.draft.outbound)
                                    ? [{ value: editingServer.draft.outbound, label: editingServer.draft.outbound }]
                                    : []),
                                ]}
                                onChange={(outbound) => {
                                  setEditingServer({
                                    ...editingServer,
                                    draft: { ...editingServer.draft, outbound },
                                  })
                                  setServerError(null)
                                }}
                              />
                            </>
                          )}
                        </fieldset>
                        {serverError && (
                          <p role="alert" className="rounded-lg bg-destructive/10 px-3 py-2 text-[13px] text-destructive">
                            {serverError}
                          </p>
                        )}
                      </div>
                      <div className="flex justify-end gap-2 border-t border-border p-5">
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          disabled={disabled}
                          onClick={() => {
                            setEditingServer(null)
                            setServerError(null)
                          }}
                        >
                          {t('common:actions.cancel')}
                        </Button>
                        <Button type="submit" size="sm" disabled={disabled}>
                          {t('common:actions.save')}
                        </Button>
                      </div>
                    </form>
                  </SheetContent>
                )}
              </Sheet>
            </>
          )
        }}
      </ConfigForm>
    </>
  )
}
