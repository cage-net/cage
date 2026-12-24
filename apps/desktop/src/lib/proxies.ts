import type { CageCableAccess, CageCableCarrier, CageWireInitialPadding, CageWireKtlsMode, CageWireMode, CageWirePrewarm, CageWireReuse, CageWireTcp, CongestionController, HttpCarrier, Prewarm, ProxyNode, ProxyType, Rate, TargetFamily, UdpRelayMode } from '@/types'
import { countryFromCode } from './countries'
import i18n from './i18n'
import { ruleTargetField, storedRuleLines } from './rules'

/** Built-in policy names that cannot be used as proxy or endpoint names. */
export const RESERVED_NAMES = ['PASS', 'DIRECT', 'REJECT']

export const TYPE_LABELS: Record<ProxyType, string> = {
  'warp-l4': 'WARP L4',
  http: 'HTTP',
  socks5: 'SOCKS5',
  tuic: 'TUIC',
  'cage-cable': 'Cage Cable',
  'cage-wire': 'Cage Wire',
  hysteria2: 'Hysteria2',
  vless: 'VLESS',
  trojan: 'Trojan',
  anytls: 'AnyTLS',
}

export function getCongestionLabels(): Record<CongestionController, string> {
  return {
    cubic: i18n.t('proxies:labels.congestion.cubic'),
    bbr: i18n.t('proxies:labels.congestion.bbr'),
    bbr_quiche: i18n.t('proxies:labels.congestion.bbr_quiche'),
    bbr2: i18n.t('proxies:labels.congestion.bbr2'),
    new_reno: i18n.t('proxies:labels.congestion.new_reno'),
    taut: i18n.t('proxies:labels.congestion.taut'),
  }
}

export function getTargetFamilyLabels(): Record<TargetFamily | 'inherit', string> {
  return {
    inherit: i18n.t('proxies:labels.targetFamily.inherit'),
    dual: i18n.t('proxies:labels.targetFamily.dual'),
    ipv4: i18n.t('proxies:labels.targetFamily.ipv4'),
    ipv6: i18n.t('proxies:labels.targetFamily.ipv6'),
  }
}

export function getUdpRelayLabels(): Record<UdpRelayMode, string> {
  return {
    native: i18n.t('proxies:labels.udpRelay.native'),
    quic: i18n.t('proxies:labels.udpRelay.quic'),
  }
}

export function getCableAccessLabels(): Record<CageCableAccess, string> {
  return {
    direct: i18n.t('proxies:labels.cableAccess.direct'),
    cdn: i18n.t('proxies:labels.cableAccess.cdn'),
  }
}

export function getCableCarrierLabels(): Record<CageCableCarrier, string> {
  return {
    auto: i18n.t('proxies:labels.cableCarrier.auto'),
    h2: i18n.t('proxies:labels.cableCarrier.h2'),
    h3: i18n.t('proxies:labels.cableCarrier.h3'),
    ws: i18n.t('proxies:labels.cableCarrier.ws'),
  }
}

export function getWireModeLabels(): Record<CageWireMode, string> {
  return {
    chunked: i18n.t('proxies:labels.wireMode.chunked'),
    raw: i18n.t('proxies:labels.wireMode.raw'),
  }
}

export function getWirePaddingLabels(): Record<CageWireInitialPadding, string> {
  return {
    off: i18n.t('proxies:labels.wirePadding.off'),
    auto: i18n.t('proxies:labels.wirePadding.auto'),
    always: i18n.t('proxies:labels.wirePadding.always'),
  }
}

export function getWireKtlsLabels(): Record<CageWireKtlsMode, string> {
  return {
    off: i18n.t('proxies:labels.wireKtls.off'),
    on: i18n.t('proxies:labels.wireKtls.on'),
  }
}

const DEFAULT_WIRE_ALPN = ['http/1.1']
const DEFAULT_WIRE_RAW_ESCALATION_BYTES = 1048576

function normalizeCableAccess(access?: string): CageCableAccess {
  return access === 'cdn' ? 'cdn' : 'direct'
}

function normalizeCableCarrier(carrier?: string): CageCableCarrier {
  if (carrier === 'h2' || carrier === 'h3' || carrier === 'ws') return carrier
  return 'auto'
}

/** Protocol badges displayed in the proxy list. */
export function proxyBadges(proxy: ProxyNode): string[] {
  switch (proxy.type) {
    case 'warp-l4': return [TYPE_LABELS['warp-l4'], i18n.t('proxies:badges.tcpOnly')]
    case 'http':
      return [proxy.carrier === 'h3' ? 'HTTP/3' : proxy.carrier === 'h2' ? 'HTTP/2' : proxy.tls ? 'HTTPS' : TYPE_LABELS.http]
    case 'socks5':
      return [TYPE_LABELS[proxy.type]]
    case 'hysteria2':
      return [
        TYPE_LABELS.hysteria2,
        ...(proxy.obfsPassword ? ['Salamander'] : []),
        ...(isPortHopping(String(proxy.port)) ? [i18n.t('proxies:badges.portHopping')] : []),
      ]
    case 'tuic':
      return [TYPE_LABELS[proxy.type], 'QUIC', proxy.congestionController ? i18n.t(`proxies:labels.congestion.${proxy.congestionController}`) : i18n.t('proxies:badges.protocolDefault')]
    case 'cage-cable': {
      const access = normalizeCableAccess(proxy.access)
      const carrier = normalizeCableCarrier(proxy.carrier)
      return [
        TYPE_LABELS['cage-cable'],
        ...(access === 'cdn' ? ['CDN'] : []),
        i18n.t(`proxies:labels.cableCarrier.${carrier}`),
      ]
    }
    case 'cage-wire': {
      const mode = proxy.tcp?.mode === 'raw' ? 'Raw' : 'Chunked'
      const ktls = proxy.ktls?.enabled
      return [
        TYPE_LABELS['cage-wire'],
        mode,
        ...(ktls ? ['kTLS'] : []),
      ]
    }
    case 'anytls':
      return [TYPE_LABELS.anytls, 'TLS']
    case 'trojan':
    case 'vless':
      return [
        TYPE_LABELS[proxy.type],
        ...(proxy.type === 'vless' && proxy.flow ? ['Vision'] : []),
        proxy.type === 'trojan' || proxy.tls ? 'TLS' : i18n.t('proxies:badges.plaintext'),
        proxy.network === 'grpc' ? 'gRPC' : proxy.network === 'ws' ? 'WebSocket' : 'TCP',
      ]
    default:
      return [String((proxy as { type: string }).type)]
  }
}

// ---- Policy references in rules ----

export const countReferences = (rules: string | string[], name: string) => {
  const list = storedRuleLines(rules)
  return list.filter((line) => ruleTargetField(line)?.value.toLowerCase() === name.toLowerCase()).length
}

/** Replaces rule policy references from the old name to the new name. */
export function renameReferences(rules: string[], from: string, to: string): string[]
export function renameReferences(rules: string, from: string, to: string): string
export function renameReferences(rules: string | string[], from: string, to: string): string | string[] {
  const isArr = Array.isArray(rules)
  const list = storedRuleLines(rules)
  const updated = list.map((line) => {
    const field = ruleTargetField(line)
    if (!field || field.value.toLowerCase() !== from.toLowerCase()) return line
    return line.slice(0, field.start) + to + line.slice(field.end)
  })
  return isArr ? updated : updated.join(rules.includes('\r\n') ? '\r\n' : '\n')
}

// ---- Edit draft ----

/** Edit form state: fields are stored as strings and converted when saving. */
export type ProxyDraft = {
  warpMode: 'auto' | 'manual'
  warpStorage: 'persistent' | 'memory'
  warpAcceptTerms: boolean
  warpLicense: string
  warpPrivateKey: string
  warpPeerPublicKey: string
  prewarm?: Prewarm
  targetFamily: TargetFamily | 'inherit'
  multiplier: string
  uploadLimit: string
  downloadLimit: string
  /** Nominal bandwidth in Mbps. */
  uploadBandwidth: string
  downloadBandwidth: string
  type: ProxyType
  name: string
  tags: string
  country: string
  dialer: string
  server: string
  port: string
  hopInterval: string
  uuid: string
  httpUsername: string
  httpCarrier: HttpCarrier
  httpTls: boolean
  socksUdp?: boolean
  password: string
  obfsPassword: string
  sni: string
  tlsVerifyName: string
  dns?: ProxyNode['dns']
  alpn: string
  clientFingerprint: string
  quicVersion?: ProxyNode['quicVersion']
  skipCertVerify: boolean
  congestionController: CongestionController | ''
  udpRelayMode: UdpRelayMode
  zeroRtt: boolean
  cableAccess: CageCableAccess
  anyTlsMultiplex?: { enabled?: boolean; maxStreams?: number }
  cableCarrier: CageCableCarrier
  psk: string
  serviceId: string
  cablePath: string
  authHeader: string
  proofHeader: string
  echEnabled: boolean
  echConfigList: string
  echDns: string
  h3Datagram: boolean
  wirePath: string
  wireSessionResumption: boolean
  wireTcpMode: CageWireMode
  wireRawEscalation: boolean
  wireRawEscalationBytes: string
  wireInitialPadding: CageWireInitialPadding
  wireFlowTrailer: boolean
  wireReuseEnabled: boolean
  wirePrewarmEnabled: boolean
  wireKtlsMode: CageWireKtlsMode
  wireKtlsPipeSizeKiB: string
  wirePrewarmExtra?: Omit<CageWirePrewarm, 'enabled'>
  wireReuseExtra?: Omit<CageWireReuse, 'enabled'>
  wireTcpExtra?: Pick<CageWireTcp, 'allowFlowTrailer'>
  wireOpenTimeoutSecs?: number
  wireRecycleConfirmTimeoutSecs?: number
  flow: '' | 'xtls-rprx-vision'
  tls: boolean
  network: 'tcp' | 'ws' | 'grpc'
  wsPath: string
  wsHost: string
  grpcServiceName: string
}

export const emptyDraft = (type: ProxyType = 'socks5'): ProxyDraft => ({
  type,
  warpMode: 'auto', warpStorage: 'persistent', warpAcceptTerms: false,
  warpLicense: '', warpPrivateKey: '', warpPeerPublicKey: '',
  targetFamily: 'inherit',
  multiplier: '',
  uploadLimit: '',
  downloadLimit: '',
  uploadBandwidth: '',
  downloadBandwidth: '',
  name: '',
  tags: '',
  country: '',
  dialer: 'DIRECT',
  server: type === 'warp-l4' ? '162.159.198.1' : '',
  port: type === 'socks5' ? '1080' : '443',
  hopInterval: '',
  uuid: '',
  httpUsername: '',
  httpCarrier: 'h1',
  httpTls: false,
  password: '',
  obfsPassword: '',
  sni: '',
  tlsVerifyName: '',
  alpn: type === 'tuic' ? 'h3' : type === 'cage-wire' ? 'http/1.1' : '',
  clientFingerprint: '',
  skipCertVerify: false,
  congestionController: type === 'cage-cable' ? 'taut' : '',
  udpRelayMode: 'native',
  zeroRtt: false,
  cableAccess: 'direct',
  cableCarrier: 'auto',
  psk: '',
  serviceId: '',
  cablePath: '',
  authHeader: '',
  proofHeader: '',
  echEnabled: false,
  echConfigList: '',
  echDns: '',
  h3Datagram: true,
  wirePath: '',
  wireSessionResumption: true,
  wireTcpMode: 'chunked',
  wireRawEscalation: true,
  wireRawEscalationBytes: '',
  wireInitialPadding: 'auto',
  wireFlowTrailer: true,
  wireReuseEnabled: true,
  wirePrewarmEnabled: true,
  wireKtlsMode: 'off',
  wireKtlsPipeSizeKiB: '',
  flow: '',
  tls: type !== 'socks5',
  network: 'tcp',
  wsPath: '/',
  wsHost: '',
  grpcServiceName: 'GunService',
})

const limitText = (bytes?: number): string => {
  if (!bytes) return ''
  const bits = BigInt(bytes) * 8n
  const fraction = String(bits % 1000000n).padStart(6, '0').replace(/0+$/, '')
  return `${bits / 1000000n}${fraction ? `.${fraction}` : ''}`
}

const BIT_UNITS: Record<string, number> = { bps: 1, kbps: 1e3, mbps: 1e6, gbps: 1e9, tbps: 1e12 }

/** Converts a rate to bytes per second matching backend rules; returns NaN if invalid. */
export function rateBytes(rate: Rate): number {
  if (typeof rate === 'number') return Number.isSafeInteger(rate) && rate >= 0 ? rate : NaN
  const match = /^(\d*\.?\d*)([a-z]+)$/.exec(rate.replace(/\s+/g, '').toLowerCase())
  const unit = match ? BIT_UNITS[match[2]] : undefined
  if (!match || !unit || !match[1] || match[1] === '.') return NaN
  const bytes = Math.round(Number(match[1]) * unit / 8)
  return Number.isSafeInteger(bytes) ? bytes : NaN
}

/** Converts between Mbps form text and config rate values. */
const rateText = (rate?: Rate) => {
  if (rate === undefined) return ''
  const bytes = rateBytes(rate)
  return Number.isNaN(bytes) ? String(rate) : limitText(bytes)
}
const mbpsRate = (text: string): Rate | undefined | null => {
  const value = text.trim()
  if (!value) return undefined
  return Number(value) > 0 && Number.isFinite(Number(value)) ? `${value}mbps` : null
}

/** Uses fixed-point decimal arithmetic to avoid round-trip precision loss near MAX_SAFE_INTEGER. */
const limitBytes = (text: string): number | undefined => {
  const value = text.trim()
  if (!value) return undefined
  const match = /^\+?(\d*)(?:\.(\d*))?(?:e([+-]?\d+))?$/i.exec(value)
  if (!match || !Number.isFinite(Number(value)) || Number(value) <= 0 || value.length > 128) return NaN
  const scale = (match[2]?.length ?? 0) - Number(match[3] ?? 0)
  if (Math.abs(scale) > 200) return NaN
  const numerator = BigInt(`${match[1]}${match[2] ?? ''}`) * 125000n
  const divisor = 10n ** BigInt(Math.abs(scale))
  const bytes = scale > 0 ? (numerator + divisor / 2n) / divisor : numerator * divisor
  return bytes > 0n && bytes <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(bytes) : NaN
}

function bandwidthText(bandwidth: ProxyNode['bandwidth']) {
  const [upload, download] = typeof bandwidth === 'object' ? [bandwidth.upload, bandwidth.download] : [bandwidth, bandwidth]
  return { uploadBandwidth: rateText(upload), downloadBandwidth: rateText(download) }
}

export function draftFrom(proxy: ProxyNode): ProxyDraft {
  const draft: ProxyDraft = {
    ...emptyDraft(proxy.type),
    targetFamily: proxy.targetFamily ?? 'inherit',
    multiplier: proxy.multiplier === undefined ? '' : String(proxy.multiplier),
    uploadLimit: typeof proxy.rateLimit?.upload === 'string' ? proxy.rateLimit.upload : limitText(proxy.rateLimit?.upload),
    downloadLimit: typeof proxy.rateLimit?.download === 'string' ? proxy.rateLimit.download : limitText(proxy.rateLimit?.download),
    ...bandwidthText(proxy.bandwidth),
    name: proxy.name,
    tags: (proxy.tags ?? []).join(', '),
    country: proxy.country ?? '',
    dialer: proxy.dialer ?? 'DIRECT',
    clientFingerprint: proxy.fingerprint ?? '',
    quicVersion: proxy.quicVersion,
    tlsVerifyName: proxy.tlsVerifyName ?? '',
    echEnabled: proxy.ech ? (proxy.ech.enabled ?? true) : false,
    echConfigList: proxy.ech?.configList ?? '',
    echDns: proxy.ech?.dns ?? '',
    dns: proxy.dns,
    server: proxy.server ?? (proxy.type === 'warp-l4' ? '162.159.198.1' : ''),
    port: String(proxy.port ?? 443),
  }
  if (proxy.type === 'warp-l4') {
    Object.assign(draft, {
      warpMode: proxy.privateKey !== undefined || proxy.peerPublicKey !== undefined ? 'manual' : 'auto',
      warpStorage: proxy.storage ?? 'persistent', warpAcceptTerms: proxy.acceptTerms ?? false,
      warpLicense: proxy.license ?? '', warpPrivateKey: proxy.privateKey ?? '', warpPeerPublicKey: proxy.peerPublicKey ?? '',
    })
  } else if (proxy.type === 'http') {
    Object.assign(draft, {
      httpUsername: proxy.username ?? '', password: proxy.password ?? '',
      httpCarrier: proxy.carrier ?? 'h1', httpTls: proxy.tls ?? false,
      sni: proxy.sni ?? '', skipCertVerify: proxy.skipCertVerify ?? false,
    })
  } else if (proxy.type === 'socks5') {
    Object.assign(draft, {
      httpUsername: proxy.username ?? '', password: proxy.password ?? '',
      tls: proxy.tls ?? false, sni: proxy.sni ?? '',
      skipCertVerify: proxy.skipCertVerify ?? false, socksUdp: proxy.udp,
    })
  } else if (proxy.type === 'hysteria2') {
    Object.assign(draft, {
      password: proxy.password, sni: proxy.sni ?? '', skipCertVerify: proxy.skipCertVerify, obfsPassword: proxy.obfsPassword ?? '',
      hopInterval: proxy.hopInterval === undefined ? '' : String(proxy.hopInterval),
    })
  } else if (proxy.type === 'tuic') {
    Object.assign(draft, {
      uuid: proxy.uuid,
      password: proxy.password,
      sni: proxy.sni ?? '',
      alpn: proxy.alpn.join(', '),
      skipCertVerify: proxy.skipCertVerify,
      congestionController: proxy.congestionController ?? '',
      udpRelayMode: proxy.udpRelayMode ?? 'native',
      zeroRtt: proxy.zeroRtt ?? false,
    })
  } else if (proxy.type === 'cage-cable') {
    const cableAccess = normalizeCableAccess(proxy.access)
    Object.assign(draft, {
      cableAccess,
      cableCarrier: normalizeCableCarrier(proxy.carrier),
      uuid: proxy.uuid,
      psk: proxy.psk,
      serviceId: proxy.serviceId ?? '',
      cablePath: proxy.path ?? '',
      authHeader: proxy.authHeader ?? '',
      proofHeader: proxy.proofHeader ?? '',
      sni: proxy.sni ?? '',
      skipCertVerify: proxy.skipCertVerify,
      congestionController: proxy.congestionController ?? 'taut',
      h3Datagram: proxy.h3Datagram ?? true,
    })
  } else if (proxy.type === 'cage-wire') {
    const { enabled: _prewarmEnabled, ...prewarmRest } = proxy.prewarm ?? {}
    const { enabled: _reuseEnabled, ...reuseRest } = proxy.reuse ?? {}
    const tcpExtra: Pick<CageWireTcp, 'allowFlowTrailer'> = {}
    if (proxy.tcp?.allowFlowTrailer !== undefined) tcpExtra.allowFlowTrailer = proxy.tcp.allowFlowTrailer
    const ktlsMode: CageWireKtlsMode = proxy.ktls?.enabled ? 'on' : 'off'
    const rawEscalation = proxy.tcp?.rawEscalationBytes !== null
    const rawEscalationBytes =
      typeof proxy.tcp?.rawEscalationBytes === 'number' && proxy.tcp.rawEscalationBytes !== DEFAULT_WIRE_RAW_ESCALATION_BYTES
        ? String(proxy.tcp.rawEscalationBytes)
        : ''
    Object.assign(draft, {
      uuid: proxy.uuid,
      psk: proxy.psk,
      serviceId: proxy.serviceId ?? '',
      wirePath: proxy.path ?? '',
      authHeader: proxy.authHeader ?? '',
      sni: proxy.tls?.sni ?? '',
      clientFingerprint: proxy.tls?.fingerprint ?? proxy.fingerprint ?? '',
      alpn: proxy.tls?.alpn === undefined ? DEFAULT_WIRE_ALPN.join(', ') : proxy.tls.alpn.join(', '),
      wireSessionResumption: proxy.tls?.sessionResumption ?? true,
      skipCertVerify: proxy.tls?.skipCertVerify ?? false,
      wireTcpMode: proxy.tcp?.mode ?? 'chunked',
      wireRawEscalation: rawEscalation,
      wireRawEscalationBytes: rawEscalationBytes,
      wireInitialPadding: proxy.tcp?.initialPadding ?? 'auto',
      wireFlowTrailer: proxy.tcp?.flowTrailer ?? true,
      wireReuseEnabled: proxy.reuse?.enabled ?? true,
      wirePrewarmEnabled: proxy.prewarm?.enabled ?? true,
      wireKtlsMode: ktlsMode,
      wireKtlsPipeSizeKiB:
        proxy.ktls?.pipeSizeKiB !== undefined && proxy.ktls.pipeSizeKiB !== 256 ? String(proxy.ktls.pipeSizeKiB) : '',
      wirePrewarmExtra: Object.keys(prewarmRest).length > 0 ? prewarmRest : undefined,
      wireReuseExtra: Object.keys(reuseRest).length > 0 ? reuseRest : undefined,
      wireTcpExtra: Object.keys(tcpExtra).length > 0 ? tcpExtra : undefined,
      wireOpenTimeoutSecs: proxy.openTimeoutSecs,
      wireRecycleConfirmTimeoutSecs: proxy.recycleConfirmTimeoutSecs,
    })
  } else if (proxy.type === 'anytls') {
    Object.assign(draft, {
      anyTlsMultiplex: proxy.multiplex,
      password: proxy.password, sni: proxy.sni ?? '',
      alpn: (proxy.alpn ?? []).join(', '), skipCertVerify: proxy.skipCertVerify ?? false,
    })
  } else if (proxy.type === 'vless' || proxy.type === 'trojan') {
    Object.assign(draft, {
      uuid: proxy.type === 'vless' ? proxy.uuid : '',
      password: proxy.type === 'trojan' ? proxy.password : '',
      sni: proxy.sni ?? '',
      alpn: proxy.alpn.join(', '),
      skipCertVerify: proxy.skipCertVerify,
      flow: proxy.type === 'vless' ? proxy.flow ?? '' : '',
      prewarm: proxy.type === 'vless' ? proxy.prewarm : undefined,
      tls: proxy.type === 'trojan' || proxy.tls,
      network: proxy.network,
      wsPath: proxy.wsPath,
      wsHost: proxy.wsHost ?? '',
      grpcServiceName: proxy.grpcServiceName ?? 'GunService',
    })
  }
  return draft
}

/** Returns whether a Hysteria2 port string uses port-hopping syntax (comma or range). */
export const isPortHopping = (port: string) => /[,\uff0c-]/.test(port)

const splitTags = (text: string) =>
  [...new Set(text.split(/[,\uff0c]/).map((item) => item.trim()).filter(Boolean))]
const splitAlpn = (text: string) => text.split(/[,\uff0c\s]+/).filter(Boolean)
const optional = (text: string) => (text.trim() === '' ? undefined : text.trim())

/** Converts a form draft to a proxy config; validates form-level constraints only, leaving the rest to Rust validation. */
export function draftToProxy(draft: ProxyDraft): ProxyNode | string {
  const name = draft.name.trim()
  if (name === '') return i18n.t('proxies:validation.nameRequired')
  const country = draft.country.trim() === '' ? undefined : countryFromCode(draft.country)?.code
  if (draft.country.trim() !== '' && !country) return i18n.t('proxies:validation.invalidCountry')
  const multiplier = draft.multiplier.trim() === '' ? undefined : Number(draft.multiplier)
  if (multiplier !== undefined && (!Number.isFinite(multiplier) || multiplier < 0)) return i18n.t('proxies:validation.invalidMultiplier')
  const [upload, download] = [draft.uploadLimit, draft.downloadLimit].map((text) => {
    const value = text.trim()
    if (!Number.isNaN(rateBytes(value))) return value
    const bytes = limitBytes(value)
    return Number.isNaN(bytes) ? null : bytes
  })
  if (upload === null || download === null) return i18n.t('proxies:validation.invalidRateLimit')
  const rateLimit = upload === undefined && download === undefined ? undefined : { upload, download }
  const [nominalUp, nominalDown] = [draft.uploadBandwidth, draft.downloadBandwidth].map(mbpsRate)
  if (nominalUp === null || nominalDown === null) return i18n.t('proxies:validation.invalidBandwidth')
  const bandwidth = nominalUp === undefined && nominalDown === undefined ? undefined
    : nominalUp === nominalDown ? nominalUp : { upload: nominalUp, download: nominalDown }
  const targetFamily = draft.targetFamily === 'inherit' ? undefined : draft.targetFamily
  const common = { name, tags: splitTags(draft.tags), country, multiplier, rateLimit, bandwidth, targetFamily }
  const dialer = draft.dialer.toUpperCase() === 'DIRECT' ? undefined : optional(draft.dialer)
  const hopping = draft.type === 'hysteria2' && isPortHopping(draft.port)
  const port = Number(draft.port)
  if (!hopping && (!Number.isInteger(port) || port < 1 || port > 65535)) return i18n.t('proxies:validation.invalidPort')
  const usesTls =
    draft.type === 'hysteria2' ||
    draft.type === 'tuic' ||
    draft.type === 'cage-cable' ||
    draft.type === 'cage-wire' ||
    draft.type === 'anytls' ||
    draft.type === 'trojan' ||
    (draft.type === 'socks5' && draft.tls) ||
    (draft.type === 'http' && (draft.httpCarrier !== 'h1' || draft.httpTls)) ||
    (draft.type === 'vless' && draft.tls)
  const usesVision = draft.type === 'vless' && draft.flow === 'xtls-rprx-vision'
  const usesZeroRtt =
    (draft.type === 'tuic' && draft.zeroRtt)
  const tlsVerifyName = usesTls ? optional(draft.tlsVerifyName) : undefined
  const echConfigList = optional(draft.echConfigList)
  const echDns = optional(draft.echDns)
  let ech: ProxyNode['ech'] = undefined
  if (usesTls) {
    if (draft.echEnabled) {
      if (echConfigList && echDns) return i18n.t('proxies:validation.echExclusive')
      if (!echConfigList && !echDns) return i18n.t('proxies:validation.echRequired')
      if (draft.skipCertVerify) return i18n.t('proxies:validation.echRequiresCertVerify')
      if (usesVision) return i18n.t('proxies:validation.echIncompatibleVision')
      if (usesZeroRtt) return i18n.t('proxies:validation.echIncompatibleZeroRtt')
      ech = { enabled: true, ...(echConfigList ? { configList: echConfigList } : {}), ...(echDns ? { dns: echDns } : {}) }
    } else if (echConfigList || echDns) {
      ech = { enabled: false, ...(echConfigList ? { configList: echConfigList } : {}), ...(echDns ? { dns: echDns } : {}) }
    }
  }
  const base = {
    ...common,
    dialer,
    tlsVerifyName,
    ech,
    dns: draft.dns,
    server: draft.server.trim(),
    port,
  }
  switch (draft.type) {
    case 'warp-l4': {
      if (!base.server) base.server = '162.159.198.1'
      if (draft.warpMode === 'manual') {
        if (!draft.warpPrivateKey.trim() || !draft.warpPeerPublicKey.trim()) return i18n.t('proxies:validation.warpKeysRequired')
        return { ...base, type: 'warp-l4', privateKey: draft.warpPrivateKey.trim(), peerPublicKey: draft.warpPeerPublicKey.trim() }
      }
      if (!draft.warpAcceptTerms) return i18n.t('proxies:validation.warpTermsRequired')
      const license = optional(draft.warpLicense)
      if (license && !/^[a-zA-Z0-9-]{1,64}$/.test(license)) return i18n.t('proxies:validation.invalidLicense')
      return { ...base, type: 'warp-l4', storage: draft.warpStorage, acceptTerms: true, license }
    }
    case 'http': {
      const username = optional(draft.httpUsername)
      const password = draft.password || undefined
      if (Boolean(username) !== Boolean(password)) return i18n.t('proxies:validation.usernamePasswordPair')
      const tls = draft.httpCarrier !== 'h1' || draft.httpTls
      return {
        ...base, type: 'http',
        carrier: draft.httpCarrier === 'h1' ? undefined : draft.httpCarrier,
        tls: draft.httpCarrier === 'h1' && draft.httpTls ? true : undefined,
        sni: tls ? optional(draft.sni) : undefined,
        skipCertVerify: tls && draft.skipCertVerify ? true : undefined,
        fingerprint: tls ? optional(draft.clientFingerprint) : undefined,
        quicVersion: draft.httpCarrier === 'h3' ? draft.quicVersion : undefined,
        username, password,
      }
    }
    case 'socks5': {
      const username = draft.httpUsername || undefined
      const password = draft.password || undefined
      if (Boolean(username) !== Boolean(password)) return i18n.t('proxies:validation.usernamePasswordPair')
      return {
        ...base, type: 'socks5', username, password,
        tls: draft.tls || undefined,
        sni: draft.tls ? optional(draft.sni) : undefined,
        skipCertVerify: draft.tls && draft.skipCertVerify ? true : undefined,
        fingerprint: draft.tls ? optional(draft.clientFingerprint) : undefined,
        udp: draft.socksUdp,
      }
    }
    case 'hysteria2': {
      if (!draft.password) return i18n.t('proxies:validation.passwordRequired')
      if (draft.obfsPassword && new TextEncoder().encode(draft.obfsPassword).length < 4) return i18n.t('proxies:validation.obfsPasswordTooShort')
      const hopInterval = hopping && draft.hopInterval.trim() !== '' ? Number(draft.hopInterval) : undefined
      if (hopInterval !== undefined && (!Number.isInteger(hopInterval) || hopInterval < 5)) return i18n.t('proxies:validation.invalidHopInterval')
      return {
        ...base, type: 'hysteria2', quicVersion: draft.quicVersion, fingerprint: optional(draft.clientFingerprint), port: hopping ? draft.port.replace(/\s/g, '').replace(/\uff0c/g, ',') : port, hopInterval,
        password: draft.password, sni: optional(draft.sni), skipCertVerify: draft.skipCertVerify, obfsPassword: draft.obfsPassword || undefined,
      }
    }
    case 'tuic':
      return {
        ...base, quicVersion: draft.quicVersion, fingerprint: optional(draft.clientFingerprint),
        type: draft.type,
        uuid: draft.uuid.trim(),
        password: draft.password,
        sni: optional(draft.sni),
        alpn: splitAlpn(draft.alpn),
        skipCertVerify: draft.skipCertVerify,
        congestionController: draft.congestionController || undefined,
        udpRelayMode: draft.udpRelayMode,
        zeroRtt: draft.zeroRtt,
      }
    case 'cage-cable': {
      if (!draft.uuid.trim()) return i18n.t('proxies:validation.uuidRequired')
      if (!draft.psk.trim()) return i18n.t('proxies:validation.pskRequired')
      const access = draft.cableAccess
      const carrier = access === 'cdn' && draft.cableCarrier === 'h3' ? 'auto' : draft.cableCarrier
      const usesQuic = access === 'direct' && carrier !== 'h2' && carrier !== 'ws'
      return {
        ...base,
        quicVersion: usesQuic ? draft.quicVersion : undefined,
        fingerprint: optional(draft.clientFingerprint),
        type: 'cage-cable',
        access,
        carrier,
        uuid: draft.uuid.trim(),
        psk: draft.psk.trim(),
        serviceId: optional(draft.serviceId),
        path: optional(draft.cablePath),
        authHeader: optional(draft.authHeader),
        proofHeader: optional(draft.proofHeader),
        sni: optional(draft.sni),
        skipCertVerify: draft.skipCertVerify,
        congestionController: draft.congestionController || 'taut',
        h3Datagram: draft.h3Datagram ? undefined : false,
      }
    }
    case 'cage-wire': {
      if (!draft.uuid.trim()) return i18n.t('proxies:validation.uuidRequired')
      if (!draft.psk.trim()) return i18n.t('proxies:validation.pskRequired')
      const alpn = splitAlpn(draft.alpn)
      if (alpn.length > 0 && !alpn.includes('http/1.1')) return i18n.t('proxies:validation.wireAlpnMissingHttp11')
      const wirePath = optional(draft.wirePath)
      // oxlint-disable-next-line no-control-regex -- Path must not contain whitespace or control characters
      if (wirePath && (!wirePath.startsWith('/') || /[\s\x00-\x1f\x7f]/.test(wirePath))) return i18n.t('proxies:validation.invalidWirePath')
      const authHeader = optional(draft.authHeader)
      // oxlint-disable-next-line no-control-regex -- Header name must not contain whitespace, colons, or control characters
      if (authHeader && /[\s:\x00-\x1f\x7f]/.test(authHeader)) return i18n.t('proxies:validation.invalidAuthHeader')
      let rawEscalationBytes: number | null | undefined = undefined
      if (draft.wireTcpMode === 'chunked') {
        if (!draft.wireRawEscalation) {
          rawEscalationBytes = null
        } else if (draft.wireRawEscalationBytes.trim() !== '') {
          const parsed = Number(draft.wireRawEscalationBytes.trim())
          if (!Number.isInteger(parsed) || parsed <= 0) return i18n.t('proxies:validation.invalidRawEscalationBytes')
          if (parsed !== DEFAULT_WIRE_RAW_ESCALATION_BYTES) rawEscalationBytes = parsed
        }
      }
      let pipeSizeKiB: number | undefined = undefined
      if (draft.wireKtlsPipeSizeKiB.trim() !== '') {
        const parsed = Number(draft.wireKtlsPipeSizeKiB.trim())
        if (!Number.isInteger(parsed) || parsed < 4 || parsed > 512) return i18n.t('proxies:validation.invalidKtlsPipeSize')
        if (parsed !== 256) pipeSizeKiB = parsed
      }
      const isDefaultAlpn =
        alpn.length === DEFAULT_WIRE_ALPN.length && alpn.every((item, index) => item === DEFAULT_WIRE_ALPN[index])
      const tlsObj = {
        ...(optional(draft.sni) ? { sni: optional(draft.sni) } : {}),
        ...(isDefaultAlpn ? {} : { alpn }),
        ...(draft.wireSessionResumption ? {} : { sessionResumption: false }),
        ...(draft.skipCertVerify ? { skipCertVerify: true } : {}),
      }
      const tcpObj: CageWireTcp = {
        ...draft.wireTcpExtra,
        ...(draft.wireTcpMode === 'raw' ? { mode: 'raw' } : {}),
        ...(rawEscalationBytes !== undefined ? { rawEscalationBytes } : {}),
        ...(draft.wireTcpMode === 'chunked' && draft.wireInitialPadding !== 'auto'
          ? { initialPadding: draft.wireInitialPadding }
          : {}),
        ...(draft.wireTcpMode === 'chunked' && !draft.wireFlowTrailer ? { flowTrailer: false } : {}),
      }
      const reuseObj: CageWireReuse = {
        ...draft.wireReuseExtra,
        ...(draft.wireReuseEnabled ? {} : { enabled: false }),
      }
      const prewarmObj: CageWirePrewarm = {
        ...(draft.wirePrewarmExtra ?? {}),
        ...(!draft.wirePrewarmEnabled
          ? { enabled: false }
          : draft.wirePrewarmExtra
            ? { enabled: true }
            : {}),
      }
      const ktlsObj =
        draft.wireKtlsMode !== 'off' || pipeSizeKiB !== undefined
          ? { enabled: draft.wireKtlsMode === 'on', ...(pipeSizeKiB !== undefined ? { pipeSizeKiB } : {}) }
          : undefined
      return {
        ...base,
        fingerprint: optional(draft.clientFingerprint),
        type: 'cage-wire',
        uuid: draft.uuid.trim(),
        psk: draft.psk.trim(),
        ...(optional(draft.serviceId) ? { serviceId: optional(draft.serviceId) } : {}),
        ...(Object.keys(tlsObj).length > 0 ? { tls: tlsObj } : {}),
        ...(wirePath ? { path: wirePath } : {}),
        ...(authHeader ? { authHeader } : {}),
        ...(Object.keys(tcpObj).length > 0 ? { tcp: tcpObj } : {}),
        ...(Object.keys(reuseObj).length > 0 ? { reuse: reuseObj } : {}),
        ...(Object.keys(prewarmObj).length > 0 ? { prewarm: prewarmObj } : {}),
        ...(draft.wireOpenTimeoutSecs !== undefined ? { openTimeoutSecs: draft.wireOpenTimeoutSecs } : {}),
        ...(draft.wireRecycleConfirmTimeoutSecs !== undefined
          ? { recycleConfirmTimeoutSecs: draft.wireRecycleConfirmTimeoutSecs }
          : {}),
        ...(ktlsObj ? { ktls: ktlsObj } : {}),
      }
    }
    case 'anytls':
      if (!draft.password) return i18n.t('proxies:validation.passwordRequired')
      return {
        ...(draft.anyTlsMultiplex ? { multiplex: draft.anyTlsMultiplex } : {}),
        ...base, type: 'anytls', fingerprint: optional(draft.clientFingerprint), password: draft.password,
        sni: optional(draft.sni), alpn: splitAlpn(draft.alpn), skipCertVerify: draft.skipCertVerify,
      }
    case 'trojan':
      if (!draft.password) return i18n.t('proxies:validation.passwordRequired')
      return {
        ...base, type: 'trojan', fingerprint: optional(draft.clientFingerprint), password: draft.password,
        sni: optional(draft.sni), alpn: splitAlpn(draft.alpn), skipCertVerify: draft.skipCertVerify,
        network: draft.network, wsPath: draft.network === 'ws' ? draft.wsPath.trim() : '/',
        wsHost: draft.network === 'ws' ? optional(draft.wsHost) : undefined,
        grpcServiceName: draft.network === 'grpc' ? optional(draft.grpcServiceName) : undefined,
      }
    case 'vless':
      if (draft.prewarm && draft.prewarm.enabled !== false && (!draft.tls || draft.network !== 'tcp')) return i18n.t('proxies:validation.prewarmRequiresTcpTls')
      if (draft.flow && (!draft.tls || draft.network !== 'tcp')) return i18n.t('proxies:validation.visionRequiresTcpTls')
      return {
        ...base,
        type: 'vless',
        fingerprint: optional(draft.clientFingerprint),
        prewarm: draft.prewarm,
        uuid: draft.uuid.trim(),
        flow: draft.flow || undefined,
        tls: draft.tls,
        sni: optional(draft.sni),
        alpn: splitAlpn(draft.alpn),
        skipCertVerify: draft.skipCertVerify,
        network: draft.network,
        wsPath: draft.network === 'ws' ? draft.wsPath.trim() : '/',
        wsHost: draft.network === 'ws' ? optional(draft.wsHost) : undefined,
        grpcServiceName: draft.network === 'grpc' ? optional(draft.grpcServiceName) : undefined,
      }
  }
}
