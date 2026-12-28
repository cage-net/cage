import { editOutbound } from '@/lib/outbound-edit'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Eye, EyeOff, TriangleAlert } from 'lucide-react'
import { backend } from '@/lib/backend'
import i18n from '@/lib/i18n'
import { prepareImportedProxies } from '@/lib/proxy-share'
import {
  getCableAccessLabels,
  getCableCarrierLabels,
  getCongestionLabels,
  getTargetFamilyLabels,
  TYPE_LABELS,
  getUdpRelayLabels,
  getWireKtlsLabels,
  getWireModeLabels,
  getWirePaddingLabels,
  draftFrom,
  emptyDraft,
  isPortHopping,
  type ProxyDraft,
} from '@/lib/proxies'
import { getWarpModeLabels, getWarpStorageLabels, WARP_TERMS_URL, parseWarpAccount } from '@/lib/endpoints'
import type { CageWireInitialPadding, CageWireKtlsMode, CageWireMode, CongestionController, ProxyNode, ProxyStatus, ProxyType, Settings, UdpRelayMode } from '@/types'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet'
import { Switch } from '@/components/ui/switch'
import { Copyable } from '@/components/common/Copyable'
import { CountrySelect } from '@/components/common/CountrySelect'
import { Field } from '@/components/common/Field'

export type ProxyEditing = { index: number | null; draft: ProxyDraft; clonedFrom?: string }

const TYPE_OPTIONS = (Object.keys(TYPE_LABELS) as ProxyType[]).map((value) => ({
  value,
  label: TYPE_LABELS[value],
}))

const TLS_FINGERPRINT_FAMILY = new Map([
  ['chrome', 'Chrome'], ['edge', 'Edge'], ['opera', 'Opera'],
  ['firefox', 'Firefox'], ['safari', 'Safari'], ['okhttp', 'OkHttp'],
])

const FINGERPRINT_VARIANTS = new Set(['private', 'android', 'ios', 'ipad'] as const)
type FingerprintVariant = typeof FINGERPRINT_VARIANTS extends Set<infer T> ? T : never

function fingerprintLabel(value: string) {
  const [family, ...parts] = value.split('_')
  const name = TLS_FINGERPRINT_FAMILY.get(family)
  if (!name) return value
  return [
    name,
    ...parts.map((part) => (FINGERPRINT_VARIANTS.has(part as FingerprintVariant) ? i18n.t(`proxies:labels.fingerprintVariant.${part as FingerprintVariant}`) : part)),
  ].join(' ')
}

export interface ProxyEditorSheetProps {
  editing: ProxyEditing | null
  proxies: ProxyNode[]
  endpoints: NonNullable<Settings['endpoints']>
  settings: Settings
  outboundNames: string[]
  effectiveStatus?: ProxyStatus | null
  tlsFingerprintSupported: boolean
  tlsFingerprintProfiles: boolean
  echSupported: boolean
  saving: boolean
  busy: boolean
  error: string
  onErrorChange: (error: string) => void
  onDraftChange: (updater: (draft: ProxyDraft) => ProxyDraft) => void
  onClose: () => void
  onSave: () => Promise<void>
  onBatchImport: (raw: string) => void
}

/** Side drawer form for adding, editing, or cloning a proxy node. */
export function ProxyEditorSheet({
  editing,
  proxies,
  endpoints,
  settings,
  outboundNames,
  effectiveStatus,
  tlsFingerprintSupported,
  tlsFingerprintProfiles,
  echSupported,
  saving,
  busy,
  error,
  onErrorChange,
  onDraftChange,
  onClose,
  onSave,
  onBatchImport,
}: ProxyEditorSheetProps) {
  const { t } = useTranslation(['proxies', 'common'])
  const congestionLabels = getCongestionLabels()
  const congestionOptions = (Object.keys(congestionLabels) as CongestionController[]).map((value) => ({
    value,
    label: congestionLabels[value],
  }))
  const targetFamilyLabels = getTargetFamilyLabels()
  const targetFamilyOptions = (Object.keys(targetFamilyLabels) as ProxyDraft['targetFamily'][]).map((value) => ({
    value,
    label: targetFamilyLabels[value],
  }))
  const udpRelayLabels = getUdpRelayLabels()
  const udpRelayOptions = (Object.keys(udpRelayLabels) as UdpRelayMode[]).map((value) => ({
    value,
    label: udpRelayLabels[value],
  }))
  const wireModeLabels = getWireModeLabels()
  const wireModeOptions = (Object.keys(wireModeLabels) as CageWireMode[]).map((value) => ({
    value,
    label: wireModeLabels[value],
  }))
  const wirePaddingLabels = getWirePaddingLabels()
  const wirePaddingOptions = (Object.keys(wirePaddingLabels) as CageWireInitialPadding[]).map((value) => ({
    value,
    label: wirePaddingLabels[value],
  }))
  const wireKtlsLabels = getWireKtlsLabels()
  const wireKtlsOptions = (Object.keys(wireKtlsLabels) as CageWireKtlsMode[]).map((value) => ({
    value,
    label: wireKtlsLabels[value],
  }))
  const cableAccessLabels = getCableAccessLabels()
  const cableCarrierLabels = getCableCarrierLabels()
  const warpModeLabels = getWarpModeLabels()
  const warpStorageLabels = getWarpStorageLabels()
  const defaultFingerprintOptions = [
    { value: '', label: t('common:labels.default') },
    { value: 'chrome', label: 'Chrome' },
    { value: 'firefox', label: 'Firefox' },
    { value: 'safari', label: 'Safari' },
    { value: 'okhttp', label: 'OkHttp' },
  ]
  const [showSecret, setShowSecret] = useState(false)
  const [uriInput, setUriInput] = useState('')
  const [uriParsing, setUriParsing] = useState(false)
  const [uriError, setUriError] = useState('')
  const [uriNotice, setUriNotice] = useState('')
  const [uriMultiple, setUriMultiple] = useState(false)

  // Reset internal form helper state when starting a new editing session.
  const sessionKey = editing ? `${editing.index ?? 'new'}:${editing.clonedFrom ?? ''}` : null
  const [prevSessionKey, setPrevSessionKey] = useState<string | null>(sessionKey)
  if (prevSessionKey !== sessionKey) {
    setPrevSessionKey(sessionKey)
    setShowSecret(false)
    setUriInput('')
    setUriParsing(false)
    setUriError('')
    setUriNotice('')
    setUriMultiple(false)
  }

  const draft = editing?.draft
  const patch = (changes: Partial<ProxyDraft>) => onDraftChange((current) => ({ ...current, ...changes }))

  const changeType = (type: ProxyType) => {
    if (!draft) return
    // When switching protocol type, update untouched protocol defaults while preserving other fields.
    const defaults = emptyDraft(type)
    const untouchedPort = draft.port === emptyDraft(draft.type).port
    const untouchedAlpn = draft.alpn === emptyDraft(draft.type).alpn
    const untouchedCongestion = draft.congestionController === emptyDraft(draft.type).congestionController
    patch({
      type,
      server: draft.server === emptyDraft(draft.type).server ? defaults.server : draft.server,
      port: untouchedPort ? defaults.port : draft.port,
      alpn: untouchedAlpn ? defaults.alpn : draft.alpn,
      congestionController: untouchedCongestion ? defaults.congestionController : draft.congestionController,
    })
  }

  const fillFromUri = async () => {
    const text = uriInput.trim()
    if (!text) {
      setUriMultiple(false)
      setUriNotice('')
      setUriError(t('editor.uri.errors.empty'))
      return
    }
    if (!backend) {
      setUriMultiple(false)
      setUriNotice('')
      setUriError(t('editor.uri.errors.backendUnavailable'))
      return
    }
    setUriParsing(true)
    setUriError('')
    setUriNotice('')
    setUriMultiple(false)
    try {
      const items = await backend.parseProxyUris(text)
      const prepared = prepareImportedProxies(items, outboundNames)
      if (prepared.proxies.length > 1) {
        setUriMultiple(true)
        setUriError(t('editor.uri.errors.multiple', { count: prepared.proxies.length }))
        return
      }
      if (prepared.proxies.length === 0) {
        setUriError(prepared.errors[0]?.message ?? t('editor.uri.errors.noneFound'))
        return
      }
      const [imported] = prepared.proxies
      onDraftChange(() => draftFrom(imported))
      onErrorChange('')
      setUriInput('')
      setUriNotice(t('editor.uri.filledNotice'))
    } catch (reason) {
      setUriError(typeof reason === 'string' ? reason : t('editor.uri.errors.parseFailed'))
    } finally {
      setUriParsing(false)
    }
  }

  const selectedFingerprint = draft?.clientFingerprint ?? ''
  const fingerprintOptions = effectiveStatus?.tlsFingerprintProfiles?.length
    ? [{ value: '', label: t('common:labels.default') }, ...effectiveStatus.tlsFingerprintProfiles.map((value) => ({ value, label: fingerprintLabel(value) }))]
    : defaultFingerprintOptions.filter(({ value }) => !value || value === selectedFingerprint
      || tlsFingerprintProfiles || (value === 'chrome' && tlsFingerprintSupported))
  if (!fingerprintOptions.some(({ value }) => value === selectedFingerprint)) {
    fingerprintOptions.push({ value: selectedFingerprint, label: fingerprintLabel(selectedFingerprint) })
  }

  const warpL4 = draft?.type === 'warp-l4'
  const hysteria2 = draft?.type === 'hysteria2'
  const tuic = draft?.type === 'tuic'
  const vless = draft?.type === 'vless'
  const trojan = draft?.type === 'trojan'
  const anyTls = draft?.type === 'anytls'
  const http = draft?.type === 'http'
  const httpTls = http && (draft.httpCarrier !== 'h1' || draft.httpTls)
  const socks5 = draft?.type === 'socks5'
  const socksTls = socks5 && draft.tls
  const cageCable = draft?.type === 'cage-cable'
  const cageWire = draft?.type === 'cage-wire'
  const cageCableQuic = cageCable && draft?.cableAccess === 'direct' && draft?.cableCarrier !== 'h2' && draft?.cableCarrier !== 'ws'
  const streamProtocol = vless || trojan
  const secure = cageCable || cageWire || hysteria2 || tuic || trojan || anyTls || httpTls || socksTls || (vless && draft?.tls)
  const original = editing?.index != null ? proxies[editing.index]?.name : undefined
  const renaming = original !== undefined && draft?.name.trim() !== original
  const [referenceHint, setReferenceHint] = useState<{ original: string; settings: Settings; count: number } | null>(null)
  useEffect(() => {
    if (!renaming || original === undefined) return
    let active = true
    void editOutbound({ config: settings, resource: 'proxy', original }).then(({ references }) => {
      if (active) setReferenceHint({ original, settings, count: references.rules })
    }).catch(() => {})
    return () => { active = false }
  }, [original, renaming, settings])
  const renameHint = renaming && referenceHint?.original === original && referenceHint?.settings === settings ? referenceHint.count : 0

  return (
    <Sheet open={editing !== null} onOpenChange={(next) => { if (!next && !saving) onClose() }}>
      {draft && editing && (
        <SheetContent className="max-w-[40rem]">
          <div className="border-b border-border p-5 pr-12">
            <SheetTitle className="text-[15px] font-semibold">
              {editing.clonedFrom !== undefined ? t('editor.titleClone', { name: editing.clonedFrom })
                : editing.index === null ? t('editor.titleAdd') : t('editor.titleEdit', { name: proxies[editing.index].name })}
            </SheetTitle>
          </div>
          <form className="flex min-h-0 flex-1 flex-col" onSubmit={(event) => { event.preventDefault(); void onSave() }}>
            <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5">
              {editing.index === null && editing.clonedFrom === undefined && (
                <div className="space-y-2 rounded-lg border border-border bg-muted/20 p-3">
                  <div className="flex items-center justify-between gap-2">
                    <label htmlFor="proxy-uri-fill" className="text-[13px] font-medium text-foreground">
                      {t('editor.uri.label')}
                    </label>
                    <span className="text-xs text-muted-foreground">{t('editor.uri.hint')}</span>
                  </div>
                  <div className="flex gap-2">
                    <Input
                      id="proxy-uri-fill"
                      value={uriInput}
                      onChange={(e) => {
                        setUriInput(e.target.value)
                        if (uriError) setUriError('')
                        if (uriNotice) setUriNotice('')
                        if (uriMultiple) setUriMultiple(false)
                      }}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter') {
                          e.preventDefault()
                          void fillFromUri()
                        }
                      }}
                      placeholder={t('editor.uri.placeholder')}
                      spellCheck={false}
                      className="font-mono text-xs"
                      disabled={!backend || uriParsing || saving}
                    />
                    <Button
                      type="button"
                      variant="outline"
                      size="sm"
                      disabled={!backend || uriParsing || saving || !uriInput.trim()}
                      onClick={() => void fillFromUri()}
                    >
                      {t(uriParsing ? 'editor.uri.parsing' : 'editor.uri.parseAndFill')}
                    </Button>
                  </div>
                  {uriError && (
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-destructive" role="alert">
                      <span>{uriError}</span>
                      {uriMultiple && (
                        <Button
                          type="button"
                          variant="outline"
                          size="sm"
                          onClick={() => {
                            const raw = uriInput
                            onClose()
                            onBatchImport(raw)
                          }}
                        >
                          {t('editor.uri.switchToBatch')}
                        </Button>
                      )}
                    </div>
                  )}
                  {uriNotice && (
                    <p role="status" className="text-xs text-muted-foreground">
                      {uriNotice}
                    </p>
                  )}
                </div>
              )}
              <div className="grid grid-cols-1 gap-3">
                <Field id="proxy-name" label={t('editor.fields.name')} hint={renameHint > 0 ? t('editor.fields.nameRuleReferences', { count: renameHint }) : undefined}>
                  <Input
                    id="proxy-name"
                    value={draft.name}
                    onChange={(e) => patch({ name: e.target.value })}
                    placeholder={t('editor.fields.namePlaceholder')}
                  />
                </Field>
                <Field id="proxy-type" label={t('editor.fields.type')}>
                  <Select value={draft.type} items={TYPE_OPTIONS} onValueChange={(value) => value && changeType(value)}>
                    <SelectTrigger id="proxy-type" className="w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      {TYPE_OPTIONS.map((option) => (
                        <SelectItem key={option.value} value={option.value}>{option.label}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
              </div>

              <Field id="proxy-dialer" label={t('editor.fields.dialer')}>
                <Select value={draft.dialer} onValueChange={(value) => value && patch({ dialer: value })}>
                  <SelectTrigger id="proxy-dialer" className="w-full"><SelectValue>{draft.dialer.toUpperCase() === 'DIRECT' ? t('common:route.direct') : draft.dialer}</SelectValue></SelectTrigger>
                  <SelectContent>
                    <SelectItem value="DIRECT">{t('common:route.direct')}</SelectItem>
                    {endpoints.map((endpoint) => (
                      <SelectItem key={endpoint.name} value={endpoint.name}>{t('editor.fields.endpointOption', { name: endpoint.name })}</SelectItem>
                    ))}
                    {proxies.filter((_, index) => index !== editing.index).map((proxy) => (
                      <SelectItem key={proxy.name} value={proxy.name}>{proxy.name}</SelectItem>
                    ))}
                  </SelectContent>
                </Select>
              </Field>

              {cageCable && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-[auto_minmax(0,1fr)] sm:gap-x-6">
                  <Field label={t('editor.fields.cableAccess')}>
                    <Segmented
                      label={t('editor.fields.cableAccess')}
                      value={draft.cableAccess}
                      options={[
                        { value: 'direct', label: cableAccessLabels.direct },
                        { value: 'cdn', label: cableAccessLabels.cdn },
                      ]}
                      onChange={(cableAccess) => patch({
                        cableAccess,
                        ...(cableAccess === 'cdn' && draft.cableCarrier === 'h3' ? { cableCarrier: 'auto' } : {}),
                      })}
                    />
                  </Field>
                  <Field label={t('editor.fields.cableCarrier')}>
                    <Segmented
                      label={t('editor.fields.cableCarrier')}
                      value={draft.cableAccess === 'cdn' && draft.cableCarrier === 'h3' ? 'auto' : draft.cableCarrier}
                      options={draft.cableAccess === 'cdn'
                        ? [{ value: 'auto', label: cableCarrierLabels.auto }, { value: 'h2', label: cableCarrierLabels.h2 }, { value: 'ws', label: cableCarrierLabels.ws }]
                        : [{ value: 'auto', label: cableCarrierLabels.auto }, { value: 'h2', label: cableCarrierLabels.h2 }, { value: 'h3', label: cableCarrierLabels.h3 }, { value: 'ws', label: cableCarrierLabels.ws }]}
                      onChange={(cableCarrier) => patch({ cableCarrier })}
                    />
                  </Field>
                </div>
              )}
              <Field label={t('editor.fields.targetFamily')}>
                <Segmented label={t('editor.fields.targetFamily')} value={draft.targetFamily} options={targetFamilyOptions} onChange={(targetFamily) => patch({ targetFamily })} />
              </Field>

              <div className="grid grid-cols-1 gap-3 sm:grid-cols-[1fr_8rem]">
                <Field id="proxy-server" label={t('editor.fields.server')}>
                  <Input
                    id="proxy-server"
                    value={draft.server}
                    onChange={(e) => patch({ server: e.target.value })}
                    placeholder={t('editor.fields.serverPlaceholder')}
                    spellCheck={false}
                  />
                </Field>
                <Field id="proxy-port" label={t('editor.fields.port')}>
                  <Input
                    id="proxy-port"
                    type={hysteria2 ? 'text' : 'number'}
                    inputMode="numeric"
                    min="1"
                    max="65535"
                    spellCheck={false}
                    value={draft.port}
                    onChange={(e) => patch({ port: e.target.value })}
                  />
                </Field>
              </div>

              {warpL4 && <div className="space-y-4">
                <p className="text-xs text-muted-foreground">{t('editor.fields.warpTcpOnlyHint')}</p>
                <Field label={t('editor.fields.credentials')}>
                  <Segmented label={t('editor.fields.credentials')} value={draft.warpMode} options={Object.entries(warpModeLabels).map(([value, label]) => ({ value: value as 'auto' | 'manual', label }))} onChange={(warpMode) => patch({ warpMode })} />
                </Field>
                {draft.warpMode === 'auto' ? <>
                  <Field label={t('editor.fields.credentialStorage')} hint={t(draft.warpStorage === 'memory' ? 'editor.fields.credentialStorageMemoryHint' : 'editor.fields.credentialStoragePersistentHint')}>
                    <Segmented label={t('editor.fields.credentialStorage')} value={draft.warpStorage} options={Object.entries(warpStorageLabels).map(([value, label]) => ({ value: value as 'persistent' | 'memory', label }))} onChange={(warpStorage) => patch({ warpStorage })} />
                  </Field>
                  <Field id="proxy-warp-license" label={t('editor.fields.license')} hint={t('editor.fields.licenseHint')}>
                    <Input id="proxy-warp-license" type="password" autoComplete="off" value={draft.warpLicense} onChange={(e) => patch({ warpLicense: e.target.value })} />
                  </Field>
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <Switch aria-label={t('editor.fields.acceptWarpTerms')} checked={draft.warpAcceptTerms} onCheckedChange={(warpAcceptTerms) => patch({ warpAcceptTerms })} />
                      <span className="text-[13px]">{t('editor.fields.acceptWarpTerms')}</span>
                    </div>
                    <p className="text-xs text-muted-foreground">{t('editor.fields.acceptWarpTermsHint')}<Copyable value={WARP_TERMS_URL} className="text-xs" /></p>
                  </div>
                </> : <>
                  <Field label={t('editor.fields.accountFile')}>
                    <Input type="file" accept=".json,application/json" onChange={async (e) => {
                      const file = e.target.files?.[0]
                      e.target.value = ''
                      if (!file) return
                      try {
                        const account = parseWarpAccount(await file.text(), false)
                        if (typeof account === 'string') { onErrorChange(account); return }
                        patch({ server: account.server ?? '', warpPrivateKey: account.privateKey ?? '', warpPeerPublicKey: account.peerPublicKey ?? '' })
                      } catch { onErrorChange(t('editor.fields.readAccountFileFailed')) }
                    }} />
                  </Field>
                  <Field id="proxy-warp-private-key" label={t('editor.fields.privateKey')}>
                    <Input id="proxy-warp-private-key" type="password" autoComplete="off" value={draft.warpPrivateKey} onChange={(e) => patch({ warpPrivateKey: e.target.value })} />
                  </Field>
                  <Field id="proxy-warp-peer-key" label={t('editor.fields.endpointPublicKey')}>
                    <textarea id="proxy-warp-peer-key" className="w-full rounded-md border border-input bg-transparent p-2 text-sm" rows={3} spellCheck={false} value={draft.warpPeerPublicKey} onChange={(e) => patch({ warpPeerPublicKey: e.target.value })} />
                  </Field>
                </>}
              </div>}

              <Field id="proxy-multiplier" label={t('editor.fields.multiplier')} hint={t('editor.fields.multiplierHint')}>
                <Input id="proxy-multiplier" type="number" min="0" step="any" value={draft.multiplier} onChange={(e) => patch({ multiplier: e.target.value })} placeholder="1" />
              </Field>

              <div className="space-y-2">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Field id="proxy-upload-limit" label={t('editor.fields.uploadLimit')}>
                    <Input id="proxy-upload-limit" value={draft.uploadLimit} onChange={(e) => patch({ uploadLimit: e.target.value })} placeholder={t('editor.fields.unlimitedPlaceholder')} />
                  </Field>
                  <Field id="proxy-download-limit" label={t('editor.fields.downloadLimit')}>
                    <Input id="proxy-download-limit" value={draft.downloadLimit} onChange={(e) => patch({ downloadLimit: e.target.value })} placeholder={t('editor.fields.unlimitedPlaceholder')} />
                  </Field>
                </div>
                <p className="text-xs text-muted-foreground">{t('editor.fields.rateLimitHint')}</p>
              </div>

              <div className="space-y-2">
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Field id="proxy-upload-bandwidth" label={t('editor.fields.uploadBandwidth')}>
                    <Input id="proxy-upload-bandwidth" type="number" min="0.000008" step="any" value={draft.uploadBandwidth} onChange={(e) => patch({ uploadBandwidth: e.target.value })} placeholder={t('common:labels.unknown')} />
                  </Field>
                  <Field id="proxy-download-bandwidth" label={t('editor.fields.downloadBandwidth')}>
                    <Input id="proxy-download-bandwidth" type="number" min="0.000008" step="any" value={draft.downloadBandwidth} onChange={(e) => patch({ downloadBandwidth: e.target.value })} placeholder={t('common:labels.unknown')} />
                  </Field>
                </div>
                <p className="text-xs text-muted-foreground">{t('editor.fields.bandwidthHint')}</p>
              </div>

              {anyTls && (
                <Field id="proxy-anytls-streams" label={t('editor.fields.anyTlsStreams')}>
                  <Select
                    value={String(draft.anyTlsMultiplex?.enabled ? draft.anyTlsMultiplex.maxStreams ?? 4 : 1)}
                    onValueChange={(value) => value && patch({
                      anyTlsMultiplex: value === '1' ? undefined : { enabled: true, maxStreams: Number(value) },
                    })}
                  >
                    <SelectTrigger id="proxy-anytls-streams" className="w-full"><SelectValue /></SelectTrigger>
                    <SelectContent>
                      <SelectItem value="1">{t('editor.fields.anyTlsSequential')}</SelectItem>
                      {Array.from({ length: 15 }, (_, i) => (
                        <SelectItem key={i} value={String(i + 2)}>{i + 2}</SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
              )}

              {http && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Field label={t('editor.fields.httpVersion')}>
                    <Segmented
                      label={t('editor.fields.httpVersion')}
                      value={draft.httpCarrier}
                      options={[
                        { value: 'h1', label: 'HTTP/1.1' },
                        { value: 'h2', label: 'HTTP/2' },
                        { value: 'h3', label: 'HTTP/3' },
                      ]}
                      onChange={(httpCarrier) => patch({ httpCarrier })}
                    />
                  </Field>
                  {draft.httpCarrier === 'h1' && <Field label={t('editor.fields.transportEncryption')}>
                    <div className="flex h-8 items-center gap-2">
                      <Switch aria-label={t('editor.fields.enableTls')} checked={draft.httpTls} onCheckedChange={(httpTls) => patch({ httpTls })} />
                      <span className="text-[13px] text-muted-foreground">{draft.httpTls ? 'TLS' : t('editor.fields.unencrypted')}</span>
                    </div>
                  </Field>}
                </div>
              )}

              {socks5 && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Field label={t('editor.fields.transportEncryption')}>
                    <div className="flex h-8 items-center gap-2">
                      <Switch aria-label={t('editor.fields.enableTls')} checked={draft.tls} onCheckedChange={(tls) => patch({ tls })} />
                      <span className="text-[13px] text-muted-foreground">{draft.tls ? 'TLS' : t('editor.fields.unencrypted')}</span>
                    </div>
                  </Field>
                  <Field label={t('editor.fields.udpRelayToggle')} hint={draft.tls ? t('editor.fields.udpNotProtectedHint') : undefined}>
                    <Switch aria-label={t('editor.fields.udpRelayToggle')} checked={draft.socksUdp ?? !draft.tls} onCheckedChange={(socksUdp) => patch({ socksUdp })} />
                  </Field>
                </div>
              )}

              {(cageCable || cageWire || tuic || streamProtocol || hysteria2 || anyTls || http || socks5) && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  {!trojan && !hysteria2 && !anyTls && !http && !socks5 && <Field id="proxy-uuid" label={t('editor.fields.uuid')}>
                    <Input
                      id="proxy-uuid"
                      value={draft.uuid}
                      onChange={(e) => patch({ uuid: e.target.value })}
                      placeholder="xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx"
                      spellCheck={false}
                      className="font-mono"
                    />
                  </Field>}
                  {(http || socks5) && <Field id="proxy-username" label={t('editor.fields.username')}>
                    <Input id="proxy-username" value={draft.httpUsername} onChange={(e) => patch({ httpUsername: e.target.value })} spellCheck={false} autoComplete="off" />
                  </Field>}
                  {(tuic || trojan || hysteria2 || anyTls || http || socks5) && (
                    <Field id="proxy-password" label={t('editor.fields.password')}>
                      <div className="flex gap-1.5">
                        <Input
                          id="proxy-password"
                          type={showSecret ? 'text' : 'password'}
                          value={draft.password}
                          onChange={(e) => patch({ password: e.target.value })}
                          autoComplete="off"
                          className="font-mono"
                        />
                        <Button
                          variant="outline"
                          size="icon"
                          type="button"
                          onClick={() => setShowSecret((shown) => !shown)}
                          aria-label={t(showSecret ? 'editor.fields.hidePassword' : 'editor.fields.showPassword')}
                          title={t(showSecret ? 'editor.fields.hidePassword' : 'editor.fields.showPassword')}
                        >
                          {showSecret ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                        </Button>
                      </div>
                    </Field>
                  )}
                  {(cageCable || cageWire) && (
                    <Field id="proxy-psk" label={t('editor.fields.psk')} hint={t('editor.fields.pskHint')}>
                      <div className="flex gap-1.5">
                        <Input
                          id="proxy-psk"
                          type={showSecret ? 'text' : 'password'}
                          value={draft.psk}
                          onChange={(e) => patch({ psk: e.target.value })}
                          autoComplete="off"
                          spellCheck={false}
                          className="font-mono"
                        />
                        <Button
                          variant="outline"
                          size="icon"
                          type="button"
                          onClick={() => setShowSecret((shown) => !shown)}
                          aria-label={t(showSecret ? 'editor.fields.hidePsk' : 'editor.fields.showPsk')}
                          title={t(showSecret ? 'editor.fields.hidePsk' : 'editor.fields.showPsk')}
                        >
                          {showSecret ? <EyeOff className="size-3.5" /> : <Eye className="size-3.5" />}
                        </Button>
                      </div>
                    </Field>
                  )}
                </div>
              )}

              {cageCable && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
                  <Field id="proxy-service-id" label={t('editor.fields.serviceId')} hint={t('editor.fields.defaultToServerHint')}>
                    <Input
                      id="proxy-service-id"
                      value={draft.serviceId}
                      onChange={(e) => patch({ serviceId: e.target.value })}
                      placeholder={draft.server || 'edge.example.com'}
                      spellCheck={false}
                    />
                  </Field>
                  <Field id="proxy-cable-path" label={t('editor.fields.cablePath')} hint={t('editor.fields.cablePathHint')}>
                    <Input
                      id="proxy-cable-path"
                      value={draft.cablePath}
                      onChange={(e) => patch({ cablePath: e.target.value })}
                      placeholder="/api.v1.SyncService/Stream"
                      spellCheck={false}
                    />
                  </Field>
                  <Field id="proxy-auth-header" label={t('editor.fields.authHeader')} hint={t('editor.fields.authHeaderHint')}>
                    <Input
                      id="proxy-auth-header"
                      value={draft.authHeader}
                      onChange={(e) => patch({ authHeader: e.target.value })}
                      placeholder="authorization"
                      spellCheck={false}
                    />
                  </Field>
                </div>
              )}

              {cageWire && (
                <div className="space-y-3">
                  <Field id="proxy-wire-service-id" label={t('editor.fields.serviceId')} hint={t('editor.fields.defaultToServerHint')}>
                    <Input
                      id="proxy-wire-service-id"
                      value={draft.serviceId}
                      onChange={(e) => patch({ serviceId: e.target.value })}
                      placeholder={draft.server || 'wire.example.com'}
                      spellCheck={false}
                    />
                  </Field>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Field id="proxy-wire-path" label={t('editor.fields.wirePath')} hint={t('editor.fields.wirePathHint')}>
                      <Input
                        id="proxy-wire-path"
                        value={draft.wirePath}
                        onChange={(e) => patch({ wirePath: e.target.value })}
                        placeholder="/"
                        spellCheck={false}
                      />
                    </Field>
                    <Field id="proxy-wire-auth-header" label={t('editor.fields.authHeader')} hint={t('editor.fields.authHeaderHint')}>
                      <Input
                        id="proxy-wire-auth-header"
                        value={draft.authHeader}
                        onChange={(e) => patch({ authHeader: e.target.value })}
                        placeholder="authorization"
                        spellCheck={false}
                      />
                    </Field>
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Field label={t('editor.fields.wireTcpMode')}>
                      <Segmented
                        label={t('editor.fields.wireTcpMode')}
                        value={draft.wireTcpMode}
                        options={wireModeOptions}
                        onChange={(wireTcpMode) => patch({ wireTcpMode })}
                      />
                    </Field>
                    {draft.wireTcpMode === 'chunked' && (
                      <Field label={t('editor.fields.wireInitialPadding')}>
                        <Segmented
                          label={t('editor.fields.wireInitialPadding')}
                          value={draft.wireInitialPadding}
                          options={wirePaddingOptions}
                          onChange={(wireInitialPadding) => patch({ wireInitialPadding })}
                        />
                      </Field>
                    )}
                  </div>
                  {draft.wireTcpMode === 'chunked' && (
                    <div className="space-y-3">
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <Switch
                              aria-label={t('editor.fields.wireRawEscalation')}
                              checked={draft.wireRawEscalation}
                              onCheckedChange={(wireRawEscalation) => patch({ wireRawEscalation })}
                            />
                            <span className="text-[13px] text-foreground">{t('editor.fields.wireRawEscalation')}</span>
                          </div>
                          <p className="text-xs text-muted-foreground">{t('editor.fields.wireRawEscalationHint')}</p>
                        </div>
                        {draft.wireRawEscalation && (
                          <Field id="proxy-wire-raw-bytes" label={t('editor.fields.wireRawBytes')} hint={t('editor.fields.wireRawBytesHint')}>
                            <Input
                              id="proxy-wire-raw-bytes"
                              type="number"
                              min="1"
                              value={draft.wireRawEscalationBytes}
                              onChange={(e) => patch({ wireRawEscalationBytes: e.target.value })}
                              placeholder="1048576"
                            />
                          </Field>
                        )}
                      </div>
                      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <Switch
                              aria-label={t('editor.fields.wireReuse')}
                              checked={draft.wireReuseEnabled}
                              onCheckedChange={(wireReuseEnabled) => patch({ wireReuseEnabled })}
                            />
                            <span className="text-[13px] text-foreground">{t('editor.fields.wireReuse')}</span>
                          </div>
                          <p className="text-xs text-muted-foreground">{t('editor.fields.wireReuseHint')}</p>
                        </div>
                        <div className="space-y-1">
                          <div className="flex items-center gap-2">
                            <Switch
                              aria-label={t('editor.fields.wireFlowTrailer')}
                              checked={draft.wireFlowTrailer}
                              onCheckedChange={(wireFlowTrailer) => patch({ wireFlowTrailer })}
                            />
                            <span className="text-[13px] text-foreground">{t('editor.fields.wireFlowTrailer')}</span>
                          </div>
                          <p className="text-xs text-muted-foreground">{t('editor.fields.wireFlowTrailerHint')}</p>
                        </div>
                      </div>
                    </div>
                  )}
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <Switch
                        aria-label={t('editor.fields.wirePrewarm')}
                        checked={draft.wirePrewarmEnabled}
                        onCheckedChange={(wirePrewarmEnabled) => patch({ wirePrewarmEnabled })}
                      />
                      <span className="text-[13px] text-foreground">{t('editor.fields.wirePrewarm')}</span>
                    </div>
                    <p className="text-xs text-muted-foreground">{t('editor.fields.wirePrewarmHint')}</p>
                  </div>
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Field label={t('editor.fields.wireKtls')} hint={t('editor.fields.wireKtlsHint')}>
                      <Segmented
                        label={t('editor.fields.wireKtls')}
                        value={draft.wireKtlsMode}
                        options={wireKtlsOptions}
                        onChange={(wireKtlsMode) => patch({ wireKtlsMode })}
                      />
                    </Field>
                    {draft.wireKtlsMode === 'on' && (
                      <Field id="proxy-wire-ktls-pipe" label={t('editor.fields.wireKtlsPipe')} hint={t('editor.fields.wireKtlsPipeHint')}>
                        <Input
                          id="proxy-wire-ktls-pipe"
                          type="number"
                          min="4"
                          max="512"
                          value={draft.wireKtlsPipeSizeKiB}
                          onChange={(e) => patch({ wireKtlsPipeSizeKiB: e.target.value })}
                          placeholder="256"
                        />
                      </Field>
                    )}
                  </div>
                </div>
              )}

              {hysteria2 && isPortHopping(draft.port) && <Field id="proxy-hop-interval" label={t('editor.fields.hopInterval')} hint={t('editor.fields.hopIntervalHint')}>
                <Input id="proxy-hop-interval" type="number" min="5" value={draft.hopInterval} onChange={(e) => patch({ hopInterval: e.target.value })} placeholder="30" />
              </Field>}

              {hysteria2 && <Field id="proxy-obfs-password" label={t('editor.fields.obfsPassword')} hint={t('editor.fields.obfsPasswordHint')}>
                <Input id="proxy-obfs-password" type={showSecret ? 'text' : 'password'} value={draft.obfsPassword} onChange={(e) => patch({ obfsPassword: e.target.value })} autoComplete="off" />
              </Field>}

              {streamProtocol && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Field label={t('editor.fields.transport')}>
                    <Segmented
                      label={t('editor.fields.transport')}
                      value={draft.network}
                      options={[
                        { value: 'tcp', label: 'TCP' },
                        { value: 'ws', label: 'WebSocket' },
                        { value: 'grpc', label: 'gRPC' },
                      ]}
                      onChange={(network) => patch({ network })}
                    />
                  </Field>
                  {vless && <Field label={t('editor.fields.flow')}>
                    <Segmented
                      label={t('editor.fields.flow')}
                      value={draft.flow}
                      options={[{ value: '', label: t('common:labels.none') }, { value: 'xtls-rprx-vision', label: 'Vision' }]}
                      onChange={(flow) => patch({ flow, ...(flow ? { network: 'tcp', tls: true } : {}) })}
                    />
                  </Field>}
                  {vless && <Field label={t('editor.fields.transportEncryption')}>
                    <div className="flex h-8 items-center gap-2">
                      <Switch aria-label={t('editor.fields.enableTls')} checked={draft.tls} onCheckedChange={(tls) => patch({ tls })} />
                      <span className="text-[13px] text-muted-foreground">{draft.tls ? 'TLS' : t('editor.fields.unencrypted')}</span>
                    </div>
                  </Field>}
                </div>
              )}

              {streamProtocol && draft.network === 'ws' && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                  <Field id="proxy-ws-path" label={t('editor.fields.wsPath')}>
                    <Input
                      id="proxy-ws-path"
                      value={draft.wsPath}
                      onChange={(e) => patch({ wsPath: e.target.value })}
                      placeholder="/"
                      spellCheck={false}
                    />
                  </Field>
                  <Field id="proxy-ws-host" label={t('editor.fields.wsHost')} hint={t('editor.fields.wsHostHint')}>
                    <Input
                      id="proxy-ws-host"
                      value={draft.wsHost}
                      onChange={(e) => patch({ wsHost: e.target.value })}
                      spellCheck={false}
                    />
                  </Field>
                </div>
              )}

              {streamProtocol && draft.network === 'grpc' && (
                <Field id="proxy-grpc-service" label={t('editor.fields.grpcService')}>
                  <Input
                    id="proxy-grpc-service"
                    value={draft.grpcServiceName}
                    onChange={(e) => patch({ grpcServiceName: e.target.value })}
                    placeholder="GunService"
                    spellCheck={false}
                  />
                </Field>
              )}

              {secure && (
                <div className="space-y-3">
                  <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                    <Field id="proxy-sni" label={t('editor.fields.sni')} hint={t('editor.fields.defaultToServerHint')}>
                      <Input
                        id="proxy-sni"
                        value={draft.sni}
                        onChange={(e) => patch({ sni: e.target.value })}
                        spellCheck={false}
                      />
                    </Field>
                    <Field id="proxy-tls-verify-name" label={t('editor.fields.tlsVerifyName')} hint={t('editor.fields.tlsVerifyNameHint')}>
                      <Input
                        id="proxy-tls-verify-name"
                        value={draft.tlsVerifyName}
                        onChange={(e) => patch({ tlsVerifyName: e.target.value })}
                        spellCheck={false}
                      />
                    </Field>
                    {!hysteria2 && !cageCable && !http && <Field id="proxy-alpn" label={t('editor.fields.alpn')} hint={t(cageWire ? 'editor.fields.alpnWireHint' : 'editor.fields.alpnDefaultHint')}>
                      <Input
                        id="proxy-alpn"
                        value={draft.alpn}
                        onChange={(e) => patch({ alpn: e.target.value })}
                        spellCheck={false}
                      />
                    </Field>}
                  </div>
                  {cageWire && (
                    <div className="flex items-center gap-2">
                      <Switch
                        aria-label={t('editor.fields.sessionResumption')}
                        checked={draft.wireSessionResumption}
                        onCheckedChange={(wireSessionResumption) => patch({ wireSessionResumption })}
                      />
                      <span className="text-[13px] text-foreground">{t('editor.fields.sessionResumption')}</span>
                    </div>
                  )}
                  {(echSupported || draft.echEnabled || draft.echConfigList || draft.echDns) && (
                    <div className="space-y-3 rounded-lg border border-border p-3">
                      <div className="flex items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <Switch
                            aria-label={t('editor.fields.enableEch')}
                            checked={draft.echEnabled}
                            onCheckedChange={(echEnabled) => patch({ echEnabled })}
                          />
                          <span className="text-[13px] font-medium text-foreground">{t('editor.fields.enableEch')}</span>
                        </div>
                        <span className="text-xs text-muted-foreground">{t('editor.fields.echConstraintHint')}</span>
                      </div>
                      {(draft.echEnabled || draft.echConfigList || draft.echDns) && (
                        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
                          <Field id="proxy-ech" label={t('editor.fields.echConfig')} hint={t('editor.fields.echConfigHint')}>
                            <Input
                              id="proxy-ech"
                              value={draft.echConfigList}
                              onChange={(e) => patch({ echConfigList: e.target.value })}
                              spellCheck={false}
                            />
                          </Field>
                          <Field id="proxy-ech-dns" label={t('editor.fields.echDns')} hint={t('editor.fields.echDnsHint')}>
                            <Input
                              id="proxy-ech-dns"
                              value={draft.echDns}
                              onChange={(e) => patch({ echDns: e.target.value })}
                              spellCheck={false}
                            />
                          </Field>
                        </div>
                      )}
                    </div>
                  )}
                </div>
              )}

              {tuic && (
                <div className="grid grid-cols-1 gap-3 sm:grid-cols-[minmax(0,1fr)_auto]">
                  <Field label={t('editor.fields.congestion')}>
                    <Segmented
                      label={t('editor.fields.congestion')}
                      value={draft.congestionController}
                      options={[{ value: '' as const, label: t('badges.protocolDefault') }, ...congestionOptions]}
                      onChange={(congestionController) => patch({ congestionController })}
                    />
                  </Field>
                  <Field label={t('editor.fields.udpRelay')}>
                    <Segmented
                      label={t('editor.fields.udpRelay')}
                      value={draft.udpRelayMode}
                      options={udpRelayOptions}
                      onChange={(udpRelayMode) => patch({ udpRelayMode })}
                    />
                  </Field>
                </div>
              )}

              {tuic && (
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Switch
                      aria-label={t('editor.fields.zeroRtt')}
                      checked={draft.zeroRtt}
                      onCheckedChange={(zeroRtt) => patch({ zeroRtt })}
                    />
                    <span className="text-[13px] text-foreground">{t('editor.fields.zeroRtt')}</span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {t('editor.fields.zeroRttHint')}
                  </p>
                </div>
              )}

              {cageCableQuic && (
                <Field label={t('editor.fields.congestion')}>
                  <Segmented
                    label={t('editor.fields.congestion')}
                    value={draft.congestionController || 'taut'}
                    options={congestionOptions}
                    onChange={(congestionController) => patch({ congestionController })}
                  />
                </Field>
              )}

              {cageCableQuic && (
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Switch
                      aria-label={t('editor.fields.h3Datagram')}
                      checked={draft.h3Datagram}
                      onCheckedChange={(h3Datagram) => patch({ h3Datagram })}
                    />
                    <span className="text-[13px] text-foreground">{t('editor.fields.h3Datagram')}</span>
                  </div>
                  <p className="text-xs text-muted-foreground">
                    {t('editor.fields.h3DatagramHint')}
                  </p>
                </div>
              )}

              {(hysteria2 || tuic || cageCable || cageWire || trojan || anyTls || httpTls || socksTls
                || (vless && ((draft.tls && !draft.flow) || draft.clientFingerprint)))
                && (tlsFingerprintSupported || draft.clientFingerprint) && (
                  <Field id="proxy-tls-fingerprint" label={t('editor.fields.tlsFingerprint')}>
                    <Select value={draft.clientFingerprint} items={fingerprintOptions} onValueChange={(value) => value !== null && patch({ clientFingerprint: value })}>
                      <SelectTrigger id="proxy-tls-fingerprint" className="w-full"><SelectValue /></SelectTrigger>
                      <SelectContent>
                        {fingerprintOptions.map(({ value, label }) => <SelectItem key={value} value={value}>{label}</SelectItem>)}
                      </SelectContent>
                    </Select>
                  </Field>
                )}

              {secure && (
                <div className="space-y-1">
                  <div className="flex items-center gap-2">
                    <Switch
                      aria-label={t('editor.fields.skipCertVerify')}
                      checked={draft.skipCertVerify}
                      onCheckedChange={(skipCertVerify) => patch({ skipCertVerify })}
                    />
                    <span className="text-[13px] text-foreground">{t('editor.fields.skipCertVerify')}</span>
                  </div>
                  {draft.skipCertVerify && (
                    <p className="flex items-center gap-1.5 text-xs text-amber-700 dark:text-amber-400">
                      <TriangleAlert className="size-3 shrink-0" />
                      {t('editor.fields.skipCertVerifyWarning')}
                    </p>
                  )}
                </div>
              )}

              <Field id="proxy-country" label={t('editor.fields.country')}>
                <CountrySelect id="proxy-country" value={draft.country} onChange={(country) => patch({ country })} />
              </Field>

              <Field id="proxy-tags" label={t('editor.fields.tags')} hint={t('editor.fields.tagsHint')}>
                <Input
                  id="proxy-tags"
                  value={draft.tags}
                  onChange={(e) => patch({ tags: e.target.value })}
                  placeholder={t('editor.fields.tagsPlaceholder')}
                />
              </Field>
            </div>
            <div className="flex items-center justify-end gap-2 border-t border-border p-5">
              {error && (
                <p role="alert" className="mr-auto min-w-0 text-[13px] text-destructive">
                  {error}
                </p>
              )}
              <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={saving}>
                {t('common:actions.cancel')}
              </Button>
              <Button type="submit" size="sm" disabled={saving || busy}>
                {t(saving ? 'common:actions.saving' : 'common:actions.save')}
              </Button>
            </div>
          </form>
        </SheetContent>
      )}
    </Sheet>
  )
}
