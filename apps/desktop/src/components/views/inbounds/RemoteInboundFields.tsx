import { useTranslation } from 'react-i18next'
import type { CageCableServerAccess, CageWireKtlsMode, InboundConfig } from '@/types'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Choice, ListField, TextField, Toggle } from '@/components/common/ConfigForm'

type Remote = Extract<InboundConfig, { type: 'vless' | 'tuic' | 'trojan' | 'anytls' | 'cage-cable' | 'cage-wire' }>

function cableAccessKey(access?: CageCableServerAccess): 'direct' | 'cdn' | 'both' {
  if (Array.isArray(access)) {
    const hasDirect = access.includes('direct')
    const hasCdn = access.includes('cdn')
    if (hasDirect && hasCdn) return 'both'
    return hasCdn ? 'cdn' : 'direct'
  }
  return access === 'cdn' ? 'cdn' : 'direct'
}

export function RemoteInboundFields({ inbound, onChange }: { inbound: Remote; onChange: (value: Remote) => void }) {
  const { t } = useTranslation(['settings', 'common'])
  const cable = inbound.type === 'cage-cable'
  const wire = inbound.type === 'cage-wire'
  const cableAccess = cable ? cableAccessKey(inbound.access) : 'direct'
  const cableDirect = cable && cableAccess !== 'cdn'
  const wireKtlsMode: CageWireKtlsMode = inbound.ktls?.enabled ? 'on' : 'off'
  return (
    <div className="space-y-4">
      {cable && (
        <Choice
          label={t('inbounds.remote.accessMode')}
          value={cableAccess}
          options={[
            { value: 'direct', label: t('inbounds.remote.accessDirect') },
            { value: 'cdn', label: t('inbounds.remote.accessCdn') },
            { value: 'both', label: t('inbounds.remote.accessBoth') },
          ]}
          onChange={(mode) => {
            const access: CageCableServerAccess = mode === 'both' ? ['direct', 'cdn'] : mode
            onChange({
              ...inbound,
              access,
              tls: mode !== 'cdn' ? inbound.tls ?? { certificate: '', privateKey: '' } : inbound.tls,
            })
          }}
        />
      )}
      <div className="space-y-3">
        <div className="flex items-center justify-between">
          <span className="text-xs text-muted-foreground">{t('inbounds.remote.users')}</span>
          <Button type="button" size="sm" variant="outline" onClick={() => onChange({ ...inbound, users: [...inbound.users, { uuid: '', ...(inbound.type !== 'vless' ? { password: '' } : {}) }] })}>{t('inbounds.remote.addUser')}</Button>
        </div>
        {inbound.users.map((user, index) => (
          <div key={index} className="space-y-3 rounded-lg border border-border p-3">
            {inbound.type !== 'trojan' && inbound.type !== 'anytls' && <TextField label={t('inbounds.remote.userUuid', { index: index + 1 })} value={user.uuid ?? ''} required onChange={(uuid) => onChange({ ...inbound, users: inbound.users.map((item, i) => i === index ? { ...item, uuid } : item) })} />}
            {inbound.type === 'vless' && <Choice label={t('inbounds.remote.userFlow', { index: index + 1 })} value={user.flow ?? ''} options={[{ value: '', label: t('common:labels.none') }, { value: 'xtls-rprx-vision', label: t('inbounds.remote.flowVision') }]} onChange={(flow) => onChange({ ...inbound, users: inbound.users.map((item, i) => i === index ? { ...item, flow: flow || undefined } : item), ...(flow ? { network: 'tcp', wsPath: undefined, grpcServiceName: undefined, tls: inbound.tls ?? { certificate: '', privateKey: '' } } : {}) })} />}
            {inbound.type !== 'vless' && <div className="space-y-1.5">
              <span className="text-xs text-muted-foreground">{cable || wire ? t('inbounds.remote.psk') : t('inbounds.remote.password')}</span>
              <Input aria-label={t('inbounds.remote.userSecretAria', { index: index + 1, field: cable || wire ? 'PSK' : t('inbounds.remote.password') })} type="password" autoComplete="new-password" required value={user.password ?? ''} onChange={(event) => onChange({ ...inbound, users: inbound.users.map((item, i) => i === index ? { ...item, password: event.target.value } : item) })} />
            </div>}
            {wire && <div className="space-y-1.5">
              <span className="text-xs text-muted-foreground">{t('inbounds.remote.previousPsk')}</span>
              <Input aria-label={t('inbounds.remote.userPreviousPskAria', { index: index + 1 })} type="password" autoComplete="new-password" value={user.previousPsk ?? ''} onChange={(event) => onChange({ ...inbound, users: inbound.users.map((item, i) => i === index ? { ...item, previousPsk: event.target.value || undefined } : item) })} />
            </div>}
            <Button type="button" size="sm" variant="ghost" disabled={inbound.users.length === 1} onClick={() => onChange({ ...inbound, users: inbound.users.filter((_, i) => i !== index) })}>{t('inbounds.remote.deleteUser', { index: index + 1 })}</Button>
          </div>
        ))}
      </div>
      {(inbound.type === 'vless' || (cable && cableAccess === 'cdn')) && <Toggle label="TLS" checked={!!inbound.tls} onChange={(enabled) => onChange({ ...inbound, tls: enabled ? { certificate: '', privateKey: '' } : undefined })} />}
      {inbound.tls && <>
        <TextField label={t('inbounds.remote.certPath')} value={inbound.tls.certificate} required onChange={(certificate) => onChange({ ...inbound, tls: { ...inbound.tls!, certificate } })} />
        <TextField label={t('inbounds.remote.keyPath')} value={inbound.tls.privateKey} required onChange={(privateKey) => onChange({ ...inbound, tls: { ...inbound.tls!, privateKey } })} />
        {!cable && !wire && <ListField label="ALPN" value={inbound.tls.alpn ?? []} onChange={(alpn) => onChange({ ...inbound, tls: { ...inbound.tls!, alpn } })} hint={t('inbounds.remote.alpnHint')} />}
        {(inbound.type === 'tuic') && <Toggle label="0-RTT" checked={!!inbound.tls.zeroRtt} onChange={(zeroRtt) => onChange({ ...inbound, tls: { ...inbound.tls!, zeroRtt } })} />}
        {(!cable || cableDirect) && (
          <div className="space-y-3 rounded-lg border border-border p-3">
            <Toggle
              label={t('inbounds.remote.enableEch')}
              checked={inbound.tls.ech ? (inbound.tls.ech.enabled ?? true) : false}
              onChange={(enabled) => {
                const current = inbound.tls!.ech
                const hasData = Boolean(
                  current && (
                    current.publicCertificate.trim() ||
                    current.publicPrivateKey.trim() ||
                    current.keys.some((key) => key.config.trim() || key.privateKey.trim())
                  )
                )
                const ech = enabled
                  ? {
                      enabled: true,
                      publicCertificate: current?.publicCertificate ?? '',
                      publicPrivateKey: current?.publicPrivateKey ?? '',
                      keys: current?.keys.length ? current.keys : [{ config: '', privateKey: '', retry: true }],
                    }
                  : hasData && current
                    ? { ...current, enabled: false }
                    : undefined
                onChange({ ...inbound, tls: { ...inbound.tls!, ech } })
              }}
            />
            {inbound.tls.ech && (
              <div className="space-y-3">
                <TextField
                  label={t('inbounds.remote.echPublicCert')}
                  value={inbound.tls.ech.publicCertificate}
                  required={inbound.tls.ech.enabled ?? true}
                  onChange={(publicCertificate) => onChange({ ...inbound, tls: { ...inbound.tls!, ech: { ...inbound.tls!.ech!, publicCertificate } } })}
                />
                <TextField
                  label={t('inbounds.remote.echPublicKey')}
                  value={inbound.tls.ech.publicPrivateKey}
                  required={inbound.tls.ech.enabled ?? true}
                  onChange={(publicPrivateKey) => onChange({ ...inbound, tls: { ...inbound.tls!, ech: { ...inbound.tls!.ech!, publicPrivateKey } } })}
                />
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-xs text-muted-foreground">{t('inbounds.remote.echKeys')}</span>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      onClick={() => onChange({
                        ...inbound,
                        tls: {
                          ...inbound.tls!,
                          ech: {
                            ...inbound.tls!.ech!,
                            keys: [...inbound.tls!.ech!.keys, { config: '', privateKey: '', retry: true }],
                          },
                        },
                      })}
                    >
                      {t('inbounds.remote.addKey')}
                    </Button>
                  </div>
                  {inbound.tls.ech.keys.map((key, index) => (
                    <div key={index} className="space-y-2 rounded-md border border-border p-2.5">
                      <TextField
                        label={t('inbounds.remote.echKeyConfig', { index: index + 1 })}
                        value={key.config}
                        required={inbound.tls!.ech!.enabled ?? true}
                        onChange={(config) => onChange({
                          ...inbound,
                          tls: {
                            ...inbound.tls!,
                            ech: {
                              ...inbound.tls!.ech!,
                              keys: inbound.tls!.ech!.keys.map((item, i) => i === index ? { ...item, config } : item),
                            },
                          },
                        })}
                      />
                      <TextField
                        label={t('inbounds.remote.echKeyPrivate', { index: index + 1 })}
                        value={key.privateKey}
                        required={inbound.tls!.ech!.enabled ?? true}
                        onChange={(privateKey) => onChange({
                          ...inbound,
                          tls: {
                            ...inbound.tls!,
                            ech: {
                              ...inbound.tls!.ech!,
                              keys: inbound.tls!.ech!.keys.map((item, i) => i === index ? { ...item, privateKey } : item),
                            },
                          },
                        })}
                      />
                      <div className="flex items-center justify-between">
                        <Toggle
                          label={t('inbounds.remote.echKeyRetry')}
                          checked={key.retry}
                          onChange={(retry) => onChange({
                            ...inbound,
                            tls: {
                              ...inbound.tls!,
                              ech: {
                                ...inbound.tls!.ech!,
                                keys: inbound.tls!.ech!.keys.map((item, i) => i === index ? { ...item, retry } : item),
                              },
                            },
                          })}
                        />
                        <Button
                          type="button"
                          size="sm"
                          variant="ghost"
                          disabled={inbound.tls!.ech!.keys.length === 1}
                          onClick={() => onChange({
                            ...inbound,
                            tls: {
                              ...inbound.tls!,
                              ech: {
                                ...inbound.tls!.ech!,
                                keys: inbound.tls!.ech!.keys.filter((_, i) => i !== index),
                              },
                            },
                          })}
                        >
                          {t('common:actions.delete')}
                        </Button>
                      </div>
                    </div>
                  ))}
                </div>
              </div>
            )}
          </div>
        )}
      </>}
      {cable && <>
        <TextField label={t('inbounds.remote.serviceId')} value={inbound.serviceId ?? ''} placeholder={t('inbounds.remote.cableServiceIdPlaceholder')} hint={t('inbounds.remote.cableServiceIdHint')} onChange={(serviceId) => onChange({ ...inbound, serviceId: serviceId || undefined })} />
        <TextField label={t('inbounds.remote.endpointPath')} value={inbound.path ?? ''} placeholder="/api.v1.SyncService/Stream" onChange={(path) => onChange({ ...inbound, path: path || undefined })} />
        <TextField label={t('inbounds.remote.authHeader')} value={inbound.authHeader ?? ''} placeholder="authorization" onChange={(authHeader) => onChange({ ...inbound, authHeader: authHeader || undefined })} />
        {cableDirect && <TextField label={t('inbounds.remote.altSvcHeader')} value={inbound.altSvc ?? ''} placeholder='h3=":443"; ma=86400' onChange={(altSvc) => onChange({ ...inbound, altSvc: altSvc || undefined })} />}
        <TextField label={t('inbounds.remote.fallbackAddress')} value={inbound.fallback ?? ''} placeholder="127.0.0.1:8080" hint={t('inbounds.remote.fallbackAddressHint')} onChange={(fallback) => onChange({ ...inbound, fallback: fallback || undefined })} />
        {cableDirect && <Toggle label={t('inbounds.remote.h3Datagram')} checked={inbound.h3Datagram ?? true} onChange={(h3Datagram) => onChange({ ...inbound, h3Datagram: h3Datagram ? undefined : false })} />}
      </>}
      {wire && <>
        <TextField label={t('inbounds.remote.serviceId')} value={inbound.serviceId ?? ''} placeholder={t('inbounds.remote.wireServiceIdPlaceholder')} hint={t('inbounds.remote.wireServiceIdHint')} required onChange={(serviceId) => onChange({ ...inbound, serviceId })} />
        <TextField label={t('inbounds.remote.authHeader')} value={inbound.authHeader ?? ''} placeholder="authorization" onChange={(authHeader) => onChange({ ...inbound, authHeader: authHeader || undefined })} />
        <Toggle label={t('inbounds.remote.allowUdp')} checked={inbound.allowUdp ?? true} onChange={(allowUdp) => onChange({ ...inbound, allowUdp: allowUdp ? undefined : false })} />
        <Toggle
          label={t('inbounds.remote.allowCarrierReuse')}
          checked={inbound.reuse?.enabled ?? true}
          onChange={(enabled) => {
            const { enabled: _prev, ...rest } = inbound.reuse ?? {}
            onChange({
              ...inbound,
              reuse: enabled ? (Object.keys(rest).length ? { ...rest, enabled: true } : undefined) : { ...rest, enabled: false },
            })
          }}
        />
        <Choice
          label={t('inbounds.remote.ktlsOffload')}
          value={wireKtlsMode}
          options={[
            { value: 'off', label: t('inbounds.remote.off') },
            { value: 'on', label: t('inbounds.remote.on') },
          ]}
          onChange={(mode) => {
            const pipeSizeKiB = inbound.ktls?.pipeSizeKiB
            onChange({
              ...inbound,
              ktls: mode === 'off' && (pipeSizeKiB === undefined || pipeSizeKiB === 256)
                ? undefined
                : { enabled: mode === 'on', ...(pipeSizeKiB !== undefined && pipeSizeKiB !== 256 ? { pipeSizeKiB } : {}) },
            })
          }}
        />
      </>}
      {(inbound.type === 'vless' || inbound.type === 'trojan') && <>
        <Choice label={t('inbounds.remote.transport')} value={inbound.network ?? 'tcp'} options={[{ value: 'tcp', label: 'TCP' }, { value: 'ws', label: 'WebSocket' }, { value: 'grpc', label: 'gRPC' }]} onChange={(network) => onChange({ ...inbound, network, wsPath: network === 'ws' ? inbound.wsPath ?? '/' : undefined, grpcServiceName: network === 'grpc' ? inbound.grpcServiceName ?? 'GunService' : undefined, tls: network === 'grpc' && inbound.tls ? { ...inbound.tls, alpn: ['h2'] } : inbound.tls })} />
        {inbound.network === 'ws' && <TextField label={t('inbounds.remote.wsPath')} value={inbound.wsPath ?? '/'} required onChange={(wsPath) => onChange({ ...inbound, wsPath })} />}
        {inbound.network === 'grpc' && <TextField label={t('inbounds.remote.grpcServiceName')} value={inbound.grpcServiceName ?? 'GunService'} required onChange={(grpcServiceName) => onChange({ ...inbound, grpcServiceName })} />}
      </>}
      {(inbound.type === 'tuic' || cableDirect) && <Choice label={t('inbounds.remote.congestionControl')} value={inbound.congestionController ?? ''} options={[{ value: '', label: t('inbounds.remote.protocolDefault') }, { value: 'cubic', label: 'CUBIC' }, { value: 'bbr', label: 'BBR' }, { value: 'bbr_quiche', label: t('inbounds.remote.bbrQuiche') }, { value: 'bbr2', label: 'BBRv2' }, { value: 'new_reno', label: 'NewReno' }, { value: 'taut', label: 'Taut' }]} onChange={(congestionController) => onChange({ ...inbound, congestionController: congestionController || undefined })} />}
    </div>
  )
}
