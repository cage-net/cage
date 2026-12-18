import { deletionReason, renamedOutbound } from '@/lib/outbound-edit'
import { useRef, useState, type ChangeEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Activity, Eye, EyeOff, FileUp, KeyRound, Pencil, Plus, Trash2 } from 'lucide-react'
import type { EndpointNode, EndpointType, Settings, WarpTransport } from '@/types'
import {
  getEndpointTypeLabels,
  getWarpModeLabels,
  getWarpStorageLabels,
  WARP_TERMS_URL,
  getWarpTransportLabels,
  type WarpMode,
  type WarpStorage,
  defaultPort,
  draftToEndpoint,
  emptyEndpointDraft,
  endpointDraftFrom,
  parseWarpAccount,
  parseWireGuardConfig,
  switchEndpointType,
  switchWarpTransport,
  type EndpointDraft,
} from '@/lib/endpoints'
import { RESERVED_NAMES } from '@/lib/proxies'
import { generatePrivateKey, publicKeyOf } from '@/lib/x25519'
import { Badge } from '@/components/ui/badge'
import { PageActions } from '@/components/layout/PageActions'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Textarea } from '@/components/ui/textarea'
import { Segmented } from '@/components/ui/segmented'
import { Switch } from '@/components/ui/switch'
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Field } from '@/components/common/Field'
import { InterfaceSelect } from '@/components/common/InterfaceSelect'
import { Copyable } from '@/components/common/Copyable'

type Editing = { index: number | null; draft: EndpointDraft }

const same = (a: string | undefined, b: string) => a?.toLowerCase() === b.toLowerCase()

export function EndpointsSection({
  settings,
  busy,
  testing,
  onUpdate,
  latencyLabel,
  onSpeedTest,
}: {
  settings: Settings
  /** Whether the proxy list is currently being edited or saved. */
  busy: boolean
  /** Whether a latency check or speed test is in progress. */
  testing: boolean
  onUpdate: (patch: Partial<Settings>) => Promise<string | null>
  latencyLabel: (name: string) => ReactNode
  onSpeedTest: (name: string) => void
}) {
  const { t } = useTranslation(['proxies', 'common'])
  const endpointTypeLabels = getEndpointTypeLabels()
  const warpModeLabels = getWarpModeLabels()
  const warpStorageLabels = getWarpStorageLabels()
  const warpTransportLabels = getWarpTransportLabels()
  const typeOptions = (Object.keys(endpointTypeLabels) as EndpointType[]).map((value) => ({
    value,
    label: endpointTypeLabels[value],
  }))
  const modeOptions = (Object.keys(warpModeLabels) as WarpMode[]).map((value) => ({
    value,
    label: warpModeLabels[value],
  }))
  const storageOptions = (Object.keys(warpStorageLabels) as WarpStorage[]).map((value) => ({
    value,
    label: warpStorageLabels[value],
  }))
  const transportOptions = (Object.keys(warpTransportLabels) as WarpTransport[]).map((value) => ({
    value,
    label: warpTransportLabels[value],
  }))
  /** Manual credentials are MASQUE credentials and cannot be used with WireGuard transport. */
  const manualTransportOptions = transportOptions.filter((option) => option.value !== 'wireguard')
  const { proxies } = settings
  const endpoints = settings.endpoints ?? []
  const [editing, setEditing] = useState<Editing | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [saving, setSaving] = useState(false)
  const [deleting, setDeleting] = useState<string | null>(null)
  const [confirming, setConfirming] = useState<string | null>(null)
  const [showSecret, setShowSecret] = useState(false)
  const accountInput = useRef<HTMLInputElement>(null)
  const wireGuardInput = useRef<HTMLInputElement>(null)
  const locked = busy || saving || deleting !== null
  const draft = editing?.draft

  const patch = (changes: Partial<EndpointDraft>) =>
    setEditing((current) => (current ? { ...current, draft: { ...current.draft, ...changes } } : current))
  const changeTransport = (transport: WarpTransport) =>
    setEditing((current) => current && { ...current, draft: switchWarpTransport(current.draft, transport) })
  const changeMode = (mode: WarpMode) =>
    setEditing((current) => {
      if (!current) return current
      const draft = mode === 'manual' && current.draft.transport === 'wireguard' ? switchWarpTransport(current.draft, 'auto') : current.draft
      return { ...current, draft: { ...draft, mode } }
    })

  const open = (next: Editing) => {
    setEditing(next)
    setError('')
    setNotice('')
    setConfirming(null)
    setShowSecret(false)
  }

  const importFile = (parse: (text: string) => Partial<EndpointDraft> | string) => (event: ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0]
    event.target.value = ''
    if (!file) return
    void file.text().then(
      (text) => {
        const fields = parse(text)
        if (typeof fields === 'string') {
          setError(fields)
          return
        }
        setError('')
        // wg-quick derives the interface name from the filename; reuse it when the name field is empty.
        const name = parse === parseWireGuardConfig && draft?.name.trim() === '' ? file.name.replace(/\.conf$/i, '') : undefined
        patch(name ? { ...fields, name } : fields)
      },
      () => setError(t('endpoints.readFileFailed')),
    )
  }

  const save = async () => {
    if (!editing || saving) return
    const endpoint = draftToEndpoint(editing.draft)
    if (typeof endpoint === 'string') {
      setError(endpoint)
      return
    }
    if (RESERVED_NAMES.includes(endpoint.name.toUpperCase())) {
      setError(t('view.reservedNameError', { name: endpoint.name }))
      return
    }
    if (proxies.some((item) => same(item.name, endpoint.name))
      || settings.proxyGroups?.some((item) => same(item.name, endpoint.name))
      || endpoints.some((item, index) => index !== editing.index && same(item.name, endpoint.name))) {
      setError(t('view.duplicateNameError', { name: endpoint.name }))
      return
    }
    const previous = editing.index === null ? null : endpoints[editing.index]
    setSaving(true)
    setError('')
    try {
      const patch = previous && previous.name !== endpoint.name
        ? await renamedOutbound(settings, 'endpoint', previous.name, endpoint)
        : { endpoints: editing.index === null ? [...endpoints, endpoint] : endpoints.map((item, i) => i === editing.index ? endpoint : item) }
      const problem = await onUpdate(patch)
      if (problem) { setError(problem); return }
    } catch (error) {
      setError(String(error))
      return
    } finally {
      setSaving(false)
    }
    setEditing(null)
    setNotice(t('endpoints.savedNotice', { name: endpoint.name }))
    setTimeout(() => setNotice(''), 3000)
  }

  const remove = async (endpoint: EndpointNode) => {
    try {
      const reason = await deletionReason(settings, 'endpoint', endpoint.name)
      if (reason) { setConfirming(null); setNotice(reason); return }
    } catch (error) {
      setNotice(String(error))
      return
    }
    setNotice('')
    if (confirming !== endpoint.name) {
      setConfirming(endpoint.name)
      return
    }
    setConfirming(null)
    setDeleting(endpoint.name)
    const problem = await onUpdate({ endpoints: endpoints.filter((item) => item.name !== endpoint.name) })
    setDeleting(null)
    if (problem) {
      setNotice(problem)
      return
    }
    setNotice(t('endpoints.deletedNotice', { name: endpoint.name }))
    setTimeout(() => setNotice(''), 3000)
  }

  const warp = draft?.type === 'warp'
  const wireguard = draft?.type === 'wireguard'
  const publicKey = wireguard && draft ? publicKeyOf(draft.privateKey) : null
  const auto = draft?.mode === 'auto'
  const dialerOptions = [...proxies, ...endpoints.filter((_, index) => index !== editing?.index)]
  const dialerField = draft && (
    <Field id="endpoint-dialer" label={t('editor.fields.dialer')}>
      <Select value={draft.dialer} onValueChange={(value) => value && patch({ dialer: value })}>
        <SelectTrigger id="endpoint-dialer" className="w-full">
          <SelectValue>{draft.dialer.toUpperCase() === 'DIRECT' ? t('common:route.direct') : draft.dialer}</SelectValue>
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="DIRECT">{t('common:route.direct')}</SelectItem>
          {dialerOptions.map((endpoint) => (
            <SelectItem key={endpoint.name} value={endpoint.name}>{endpoint.name}</SelectItem>
          ))}
        </SelectContent>
      </Select>
    </Field>
  )
  const secretInput = (id: string, value: string, onChange: (value: string) => void) => (
    <Input
      id={id}
      type={showSecret ? 'text' : 'password'}
      value={value}
      onChange={(e) => onChange(e.target.value)}
      autoComplete="off"
      spellCheck={false}
      className="font-mono"
    />
  )

  return (
    <section className="space-y-2">
      <input ref={accountInput} type="file" accept=".json,application/json" className="hidden" onChange={importFile(parseWarpAccount)} />
      <input ref={wireGuardInput} type="file" accept=".conf,text/plain" className="hidden" onChange={importFile(parseWireGuardConfig)} />

      <Sheet open={editing !== null} onOpenChange={(next) => { if (!next && !saving) setEditing(null) }}>
        {draft && editing && (
          <SheetContent className="max-w-[40rem]">
            <div className="border-b border-border p-5 pr-12">
              <SheetTitle className="text-[15px] font-semibold">
                {editing.index === null ? t('endpoints.add') : t('endpoints.editTitle', { name: endpoints[editing.index].name })}
              </SheetTitle>
            </div>
            <form className="flex min-h-0 flex-1 flex-col" onSubmit={(event) => { event.preventDefault(); void save() }}>
              <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1fr)_auto]">
                  <Field id="endpoint-name" label={t('editor.fields.name')}>
                    <Input id="endpoint-name" value={draft.name} onChange={(e) => patch({ name: e.target.value })} placeholder={t('endpoints.namePlaceholder')} />
                  </Field>
                  <Field label={t('editor.fields.type')}>
                    <Segmented
                      label={t('endpoints.typeAria')}
                      value={draft.type}
                      options={typeOptions}
                      disabled={editing.index !== null}
                      onChange={(type) => setEditing((current) => current && { ...current, draft: switchEndpointType(current.draft, type) })}
                    />
                  </Field>
                </div>

                {draft.type === 'interface' && (
                  <Field id="endpoint-interface" label={t('labels.endpointType.interface')} hint={t('endpoints.interfaceHint')}>
                    <InterfaceSelect id="endpoint-interface" value={draft.interface} onChange={(value) => patch({ interface: value })} />
                  </Field>
                )}

                {warp && (
                  <>
                    <Field label={t('editor.fields.credentials')}>
                      <Segmented label={t('editor.fields.credentials')} value={draft.mode} options={modeOptions} onChange={changeMode} />
                    </Field>

                    {auto ? (
                      <>
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Field label={t('editor.fields.credentialStorage')} hint={t(draft.storage === 'memory' ? 'editor.fields.credentialStorageMemoryHint' : 'editor.fields.credentialStoragePersistentHint')}>
                            <Segmented label={t('editor.fields.credentialStorage')} value={draft.storage} options={storageOptions} onChange={(storage) => patch({ storage })} />
                          </Field>
                          <Field id="endpoint-license" label={t('editor.fields.license')} hint={t('editor.fields.licenseHint')}>
                            <Input
                              id="endpoint-license"
                              type={showSecret ? 'text' : 'password'}
                              value={draft.license}
                              onChange={(e) => patch({ license: e.target.value })}
                              autoComplete="off"
                              spellCheck={false}
                              className="font-mono"
                            />
                          </Field>
                        </div>
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <Switch aria-label={t('editor.fields.acceptWarpTerms')} checked={draft.acceptTerms} onCheckedChange={(acceptTerms) => patch({ acceptTerms })} />
                            <span className="text-[13px]">{t('editor.fields.acceptWarpTerms')}</span>
                          </div>
                          <p className="text-xs text-muted-foreground">{t('editor.fields.acceptWarpTermsHint')}<Copyable value={WARP_TERMS_URL} className="text-xs" /></p>
                        </div>
                      </>
                    ) : (
                      <div className="flex items-center justify-between gap-3 rounded-lg border border-border px-3 py-2">
                        <p className="text-xs text-muted-foreground">{t('endpoints.importAccountHint')}</p>
                        <Button type="button" variant="outline" size="sm" onClick={() => accountInput.current?.click()}>
                          <FileUp data-icon="inline-start" />
                          {t('endpoints.importAccountButton')}
                        </Button>
                      </div>
                    )}

                    <Field label={t('endpoints.transport')}>
                      <Segmented label={t('endpoints.transport')} value={draft.transport} options={auto ? transportOptions : manualTransportOptions} onChange={changeTransport} />
                    </Field>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_8rem]">
                      {dialerField}
                      <Field id="endpoint-mtu" label={t('endpoints.mtu')}>
                        <Input id="endpoint-mtu" type="number" min="576" max="1500" value={draft.mtu} onChange={(e) => patch({ mtu: e.target.value })} />
                      </Field>
                    </div>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_8rem]">
                      <Field id="endpoint-server" label={t('endpoints.endpointAddress')} hint={auto ? t('endpoints.endpointAddressAutoHint') : undefined}>
                        <Input id="endpoint-server" value={draft.server} onChange={(e) => patch({ server: e.target.value })} placeholder={auto ? undefined : "162.159.198.1"} spellCheck={false} />
                      </Field>
                      <Field id="endpoint-port" label={t('editor.fields.port')}>
                        <Input id="endpoint-port" type="number" min="1" max="65535" value={draft.port} onChange={(e) => patch({ port: e.target.value })} />
                      </Field>
                    </div>

                    {draft.transport !== 'wireguard' && (
                      <Field id="endpoint-h2-server" label={t('endpoints.h2EndpointAddress')} hint={t('endpoints.h2EndpointAddressHint')}>
                        <Input id="endpoint-h2-server" value={draft.h2Server} onChange={(e) => patch({ h2Server: e.target.value })} spellCheck={false} />
                      </Field>
                    )}

                    {!auto && (
                      <>
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Field id="endpoint-ipv4" label={t('endpoints.tunnelIpv4')}>
                            <Input id="endpoint-ipv4" value={draft.ipv4} onChange={(e) => patch({ ipv4: e.target.value })} spellCheck={false} className="font-mono" />
                          </Field>
                          <Field id="endpoint-ipv6" label={t('endpoints.tunnelIpv6')}>
                            <Input id="endpoint-ipv6" value={draft.ipv6} onChange={(e) => patch({ ipv6: e.target.value })} spellCheck={false} className="font-mono" />
                          </Field>
                        </div>

                        <Field id="endpoint-private-key" label={t('editor.fields.privateKey')}>
                          <Input
                            id="endpoint-private-key"
                            type={showSecret ? 'text' : 'password'}
                            value={draft.privateKey}
                            onChange={(e) => patch({ privateKey: e.target.value })}
                            autoComplete="off"
                            spellCheck={false}
                            className="font-mono"
                          />
                        </Field>

                        <Field id="endpoint-peer-key" label={t('editor.fields.endpointPublicKey')}>
                          <Textarea
                            id="endpoint-peer-key"
                            value={draft.peerPublicKey}
                            onChange={(e) => patch({ peerPublicKey: e.target.value })}
                            placeholder="-----BEGIN PUBLIC KEY-----"
                            spellCheck={false}
                            className="font-mono text-xs"
                          />
                        </Field>
                      </>
                    )}

                    <Button type="button" variant="ghost" size="sm" className="text-muted-foreground" onClick={() => setShowSecret((shown) => !shown)}>
                      {showSecret ? <EyeOff data-icon="inline-start" /> : <Eye data-icon="inline-start" />}
                      {t(showSecret ? 'endpoints.hideKeysAndLicense' : 'endpoints.showKeysAndLicense')}
                    </Button>
                  </>
                )}
                {wireguard && (
                  <>
                    <div className="flex items-center justify-between gap-3 rounded-lg border border-border px-3 py-2">
                      <p className="text-xs text-muted-foreground">{t('endpoints.importWgHint')}</p>
                      <Button type="button" variant="outline" size="sm" onClick={() => wireGuardInput.current?.click()}>
                        <FileUp data-icon="inline-start" />
                        {t('endpoints.importWgButton')}
                      </Button>
                    </div>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_8rem]">
                      <Field id="endpoint-server" label={t('endpoints.peerAddress')}>
                        <Input id="endpoint-server" value={draft.server} onChange={(e) => patch({ server: e.target.value })} placeholder="wg.example.com" spellCheck={false} />
                      </Field>
                      <Field id="endpoint-port" label={t('editor.fields.port')}>
                        <Input id="endpoint-port" type="number" min="1" max="65535" value={draft.port} onChange={(e) => patch({ port: e.target.value })} />
                      </Field>
                    </div>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      <Field id="endpoint-ipv4" label={t('endpoints.tunnelIpv4')}>
                        <Input id="endpoint-ipv4" value={draft.ipv4} onChange={(e) => patch({ ipv4: e.target.value })} spellCheck={false} className="font-mono" />
                      </Field>
                      <Field id="endpoint-ipv6" label={t('endpoints.tunnelIpv6')}>
                        <Input id="endpoint-ipv6" value={draft.ipv6} onChange={(e) => patch({ ipv6: e.target.value })} spellCheck={false} className="font-mono" />
                      </Field>
                    </div>

                    <Field id="endpoint-private-key" label={t('editor.fields.privateKey')}>
                      <div className="flex gap-2">
                        {secretInput('endpoint-private-key', draft.privateKey, (privateKey) => patch({ privateKey }))}
                        <Button type="button" variant="outline" size="sm" className="h-auto shrink-0" onClick={() => patch({ privateKey: generatePrivateKey() })}>
                          <KeyRound data-icon="inline-start" />
                          {t('endpoints.generateKey')}
                        </Button>
                      </div>
                      {publicKey && (
                        <p className="flex min-w-0 items-center gap-1 text-xs text-muted-foreground">
                          <span className="shrink-0">{t('endpoints.publicKey')}</span>
                          <Copyable value={publicKey} persistent className="min-w-0 font-mono text-xs" />
                        </p>
                      )}
                    </Field>
                    <Field id="endpoint-peer-key" label={t('endpoints.peerPublicKey')}>
                      <Input id="endpoint-peer-key" value={draft.peerPublicKey} onChange={(e) => patch({ peerPublicKey: e.target.value })} spellCheck={false} className="font-mono" />
                    </Field>
                    <Field id="endpoint-psk" label={t('endpoints.preSharedKey')} hint={t('endpoints.optional')}>
                      {secretInput('endpoint-psk', draft.preSharedKey, (preSharedKey) => patch({ preSharedKey }))}
                    </Field>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                      {dialerField}
                      <Field id="endpoint-dns" label={t('endpoints.tunnelDns')} hint={t('endpoints.tunnelDnsHint')}>
                        <Input id="endpoint-dns" value={draft.dns} onChange={(e) => patch({ dns: e.target.value })} spellCheck={false} className="font-mono" />
                      </Field>
                    </div>

                    <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                      <Field id="endpoint-mtu" label={t('endpoints.mtu')}>
                        <Input id="endpoint-mtu" type="number" min="576" max="1500" value={draft.mtu} onChange={(e) => patch({ mtu: e.target.value })} />
                      </Field>
                      <Field id="endpoint-keepalive" label={t('endpoints.keepalive')} hint={t('endpoints.keepaliveHint')}>
                        <Input id="endpoint-keepalive" type="number" min="0" max="65535" value={draft.keepalive} onChange={(e) => patch({ keepalive: e.target.value })} />
                      </Field>
                      <Field id="endpoint-reserved" label={t('endpoints.reserved')} hint={t('endpoints.reservedHint')}>
                        <Input id="endpoint-reserved" value={draft.reserved} onChange={(e) => patch({ reserved: e.target.value })} placeholder="0, 0, 0" spellCheck={false} className="font-mono" />
                      </Field>
                    </div>

                    <Button type="button" variant="ghost" size="sm" className="text-muted-foreground" onClick={() => setShowSecret((shown) => !shown)}>
                      {showSecret ? <EyeOff data-icon="inline-start" /> : <Eye data-icon="inline-start" />}
                      {t(showSecret ? 'endpoints.hideKeys' : 'endpoints.showKeys')}
                    </Button>
                  </>
                )}
              </div>
              <div className="flex items-center justify-end gap-2 border-t border-border p-5">
                {error && <p role="alert" className="mr-auto min-w-0 text-[13px] text-destructive">{error}</p>}
                <Button type="button" variant="outline" size="sm" onClick={() => setEditing(null)} disabled={saving}>{t('common:actions.cancel')}</Button>
                <Button type="submit" size="sm" disabled={saving || busy}>{t(saving ? 'common:actions.saving' : 'common:actions.save')}</Button>
              </div>
            </form>
          </SheetContent>
        )}
      </Sheet>

      <h3 className="text-[13px] font-semibold text-foreground">
        {t('endpoints.title')}
        <span className="ml-2 font-normal text-muted-foreground">{endpoints.length}</span>
      </h3>
      <PageActions>
        <Button size="sm" variant="outline" disabled={locked || editing !== null} onClick={() => open({ index: null, draft: emptyEndpointDraft() })}>
          <Plus data-icon="inline-start" />
          {t('endpoints.add')}
        </Button>
      </PageActions>

      {notice && <p role="status" className="text-[13px] text-muted-foreground">{notice}</p>}

      {endpoints.length === 0 ? (
        <div className="rounded-xl border border-border bg-card py-8 text-center text-[13px] text-muted-foreground">{t('endpoints.empty')}</div>
      ) : (
        <ul className="divide-y divide-border rounded-xl border border-border bg-card">
          {endpoints.map((endpoint, index) => (
            <li key={endpoint.name} className="flex items-center gap-2 py-2.5 pr-3 pl-4">
              <div className="min-w-0 flex-1 space-y-0.5">
                <div className="flex flex-wrap items-center gap-1.5">
                  <span className="truncate text-[13px] font-medium text-foreground">{endpoint.name}</span>
                  {endpoint.dialer && endpoint.dialer.toUpperCase() !== 'DIRECT' && (
                    <Badge variant="outline" className="font-normal">{t('badges.viaDialer', { name: endpoint.dialer })}</Badge>
                  )}
                  <Badge variant="secondary" className="font-normal">{endpointTypeLabels[endpoint.type]}</Badge>
                  {endpoint.type === 'warp' && endpoint.privateKey === undefined && (
                    <Badge variant="secondary" className="font-normal">
                      {t(endpoint.storage === 'memory' ? 'badges.autoRegisterMemory' : 'badges.autoRegister')}
                    </Badge>
                  )}
                  {endpoint.type === 'warp' && endpoint.license && (
                    <Badge variant="secondary" className="font-normal">{t('badges.license')}</Badge>
                  )}
                  {endpoint.type === 'warp' && endpoint.transport && endpoint.transport !== 'auto' && (
                    <Badge variant="secondary" className="font-normal">{warpTransportLabels[endpoint.transport]}</Badge>
                  )}
                </div>
                {endpoint.type === 'interface' ? (
                  <span className="text-xs text-muted-foreground">{t('endpoints.interfaceSummary', { iface: endpoint.interface })}</span>
                ) : endpoint.server ? (
                  <Copyable value={`${endpoint.server}:${endpoint.port ?? defaultPort(endpoint)}`} className="text-xs text-muted-foreground" />
                ) : (
                  <span className="text-xs text-muted-foreground">{t('endpoints.autoEndpointAddress')}</span>
                )}
              </div>
              <div className="flex shrink-0 items-center gap-1">
                {latencyLabel(endpoint.name)}
                {confirming === endpoint.name ? (
                  <>
                    <span className="mr-1 text-[13px] text-muted-foreground">{t('endpoints.confirmDelete')}</span>
                    <Button variant="destructive" size="sm" disabled={deleting !== null} onClick={() => void remove(endpoint)}>
                      {t(deleting === endpoint.name ? 'common:actions.deleting' : 'common:actions.delete')}
                    </Button>
                    <Button variant="outline" size="sm" disabled={deleting !== null} onClick={() => setConfirming(null)}>{t('common:actions.cancel')}</Button>
                  </>
                ) : (
                  <>
                    <Button variant="ghost" size="icon-sm" aria-label={t('view.speedTestAria', { name: endpoint.name })} title={t('view.speedTest')} disabled={testing || locked} onClick={() => onSpeedTest(endpoint.name)}>
                      <Activity className="size-4" />
                    </Button>
                    <Button variant="ghost" size="icon-sm" aria-label={t('view.editAria', { name: endpoint.name })} title={t('common:actions.edit')} disabled={locked} onClick={() => open({ index, draft: endpointDraftFrom(endpoint) })}>
                      <Pencil className="size-4" />
                    </Button>
                    <Button variant="ghost" size="icon-sm" aria-label={t('endpoints.deleteAria', { name: endpoint.name })} title={t('common:actions.delete')} disabled={locked} onClick={() => void remove(endpoint)}>
                      <Trash2 className="size-4" />
                    </Button>
                  </>
                )}
              </div>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}
