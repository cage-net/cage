import type { EndpointNode, EndpointType, ProxyConfig, WarpTransport } from '@/types'
import i18n from './i18n'

export function getEndpointTypeLabels(): Record<EndpointType, string> {
  return {
    interface: i18n.t('proxies:labels.endpointType.interface'),
    warp: i18n.t('proxies:labels.endpointType.warp'),
    wireguard: i18n.t('proxies:labels.endpointType.wireguard'),
  }
}

/** Default port and MTU per endpoint type, matching Rust; omitted when equal to the default. */
const DEFAULTS = {
  warp: { port: 443, mtu: 1280 },
  wireguard: { port: 51820, mtu: 1420 },
} as const

const WIREGUARD_KEEPALIVE = 25

/** Default WARP port depends on transport: 2408 for WireGuard, 443 otherwise. */
const warpPort = (transport: WarpTransport) => (transport === 'wireguard' ? 2408 : DEFAULTS.warp.port)

/** Default port for an endpoint address. */
export function defaultPort(endpoint: EndpointNode) {
  if (endpoint.type === 'interface') return 0
  if (endpoint.type === 'warp') return warpPort(endpoint.transport ?? 'auto')
  return DEFAULTS.wireguard.port
}

export type WarpMode = 'auto' | 'manual'
export type WarpStorage = 'persistent' | 'memory'

export function getWarpModeLabels(): Record<WarpMode, string> {
  return {
    auto: i18n.t('proxies:labels.warpMode.auto'),
    manual: i18n.t('proxies:labels.warpMode.manual'),
  }
}

export function getWarpStorageLabels(): Record<WarpStorage, string> {
  return {
    persistent: i18n.t('proxies:labels.warpStorage.persistent'),
    memory: i18n.t('proxies:labels.warpStorage.memory'),
  }
}

export const WARP_TERMS_URL = 'https://www.cloudflare.com/application/terms/'

export function getWarpTransportLabels(): Record<WarpTransport, string> {
  return {
    auto: i18n.t('proxies:labels.warpTransport.auto'),
    h3: i18n.t('proxies:labels.warpTransport.h3'),
    h2: i18n.t('proxies:labels.warpTransport.h2'),
    wireguard: i18n.t('proxies:labels.warpTransport.wireguard'),
  }
}

/** Names of proxies and endpoints, with proxies listed before endpoints. */
export const outboundNames = (config: Pick<ProxyConfig, 'proxies' | 'endpoints'>) => [
  ...config.proxies.map((proxy) => proxy.name),
  ...(config.endpoints ?? []).map((endpoint) => endpoint.name),
]

type Json = Record<string, unknown>

/** Editor form state: fields are kept as strings and converted on save. */
export type EndpointDraft = {
  type: EndpointType
  name: string
  interface: string
  dialer: string
  server: string
  port: string
  h2Server: string
  transport: WarpTransport
  mode: WarpMode
  storage: WarpStorage
  license: string
  acceptTerms: boolean
  privateKey: string
  peerPublicKey: string
  ipv4: string
  ipv6: string
  mtu: string
  preSharedKey: string
  /** Multiple addresses separated by commas or whitespace. */
  dns: string
  keepalive: string
  /** Three integers or Base64. */
  reserved: string
}

export const emptyEndpointDraft = (type: EndpointType = 'interface'): EndpointDraft => ({
  type,
  name: '',
  interface: '',
  dialer: 'DIRECT',
  server: '',
  port: String(type === 'wireguard' ? DEFAULTS.wireguard.port : DEFAULTS.warp.port),
  h2Server: '',
  transport: 'auto',
  mode: 'auto',
  storage: 'persistent',
  license: '',
  acceptTerms: false,
  privateKey: '',
  peerPublicKey: '',
  ipv4: '',
  ipv6: '',
  mtu: String(type === 'wireguard' ? DEFAULTS.wireguard.mtu : DEFAULTS.warp.mtu),
  preSharedKey: '',
  dns: '',
  keepalive: String(WIREGUARD_KEEPALIVE),
  reserved: '',
})

/** Switches a new endpoint's type, updating port and MTU to the new type's defaults if still unchanged. */
export function switchEndpointType(draft: EndpointDraft, type: EndpointType): EndpointDraft {
  const before = emptyEndpointDraft(draft.type)
  const after = emptyEndpointDraft(type)
  return {
    ...draft,
    type,
    port: draft.port === before.port ? after.port : draft.port,
    mtu: draft.mtu === before.mtu ? after.mtu : draft.mtu,
  }
}

/** Switches the WARP transport, updating the port to the new transport's default if still unchanged. */
export function switchWarpTransport(draft: EndpointDraft, transport: WarpTransport): EndpointDraft {
  const port = draft.port === String(warpPort(draft.transport)) ? String(warpPort(transport)) : draft.port
  return { ...draft, transport, port }
}

export function endpointDraftFrom(endpoint: EndpointNode): EndpointDraft {
  const draft = { ...emptyEndpointDraft(endpoint.type), name: endpoint.name }
  if (endpoint.type === 'interface') return { ...draft, interface: endpoint.interface }
  if (endpoint.type === 'wireguard') {
    return {
      ...draft,
      dialer: endpoint.dialer ?? 'DIRECT',
      server: endpoint.server,
      port: String(endpoint.port ?? DEFAULTS.wireguard.port),
      privateKey: endpoint.privateKey,
      peerPublicKey: endpoint.peerPublicKey,
      preSharedKey: endpoint.preSharedKey ?? '',
      ipv4: endpoint.ipv4 ?? '',
      ipv6: endpoint.ipv6 ?? '',
      dns: (endpoint.dns ?? []).join(', '),
      mtu: String(endpoint.mtu ?? DEFAULTS.wireguard.mtu),
      keepalive: String(endpoint.keepalive ?? WIREGUARD_KEEPALIVE),
      reserved: Array.isArray(endpoint.reserved) ? endpoint.reserved.join(', ') : endpoint.reserved ?? '',
    }
  }
  return {
    ...draft,
    dialer: endpoint.dialer ?? 'DIRECT',
    server: endpoint.server ?? '',
    port: String(endpoint.port ?? warpPort(endpoint.transport ?? 'auto')),
    h2Server: endpoint.h2Server ?? '',
    transport: endpoint.transport ?? 'auto',
    mode: endpoint.privateKey === undefined ? 'auto' : 'manual',
    storage: endpoint.storage ?? 'persistent',
    license: endpoint.license ?? '',
    acceptTerms: endpoint.acceptTerms ?? false,
    privateKey: endpoint.privateKey ?? '',
    peerPublicKey: endpoint.peerPublicKey ?? '',
    ipv4: endpoint.ipv4 ?? '',
    ipv6: endpoint.ipv6 ?? '',
    mtu: String(endpoint.mtu ?? 1280),
  }
}

const optional = (text: string) => (text.trim() === '' ? undefined : text.trim())

/** Converts a form draft to an endpoint config; checks form-level constraints only, leaving remaining validation to Rust. */
export function draftToEndpoint(draft: EndpointDraft): EndpointNode | string {
  const name = draft.name.trim()
  if (name === '') return i18n.t('proxies:validation.nameRequired')
  if (draft.type === 'interface') {
    const iface = optional(draft.interface)
    if (!iface) return i18n.t('proxies:endpoints.validation.interfaceRequired')
    return { name, type: 'interface', interface: iface }
  }
  const port = Number(draft.port)
  if (!Number.isInteger(port) || port < 1 || port > 65535) return i18n.t('proxies:validation.invalidPort')
  const mtu = Number(draft.mtu)
  if (!Number.isInteger(mtu) || mtu < 576 || mtu > 1500) return i18n.t('proxies:endpoints.validation.invalidMtu')
  if (draft.type === 'wireguard') return draftToWireGuard(draft, name, port, mtu)
  const common = {
    name,
    type: 'warp' as const,
    dialer: draft.dialer.toUpperCase() === 'DIRECT' ? undefined : optional(draft.dialer),
    server: optional(draft.server),
    port: port === warpPort(draft.transport) ? undefined : port,
    h2Server: optional(draft.h2Server),
    transport: draft.transport === 'auto' ? undefined : draft.transport,
    mtu: mtu === 1280 ? undefined : mtu,
  }
  if (draft.mode === 'auto') {
    if (!draft.acceptTerms) return i18n.t('proxies:validation.warpTermsRequired')
    return {
      ...common,
      storage: draft.storage === 'persistent' ? undefined : draft.storage,
      acceptTerms: true,
      license: optional(draft.license),
    }
  }
  if (!common.server) return i18n.t('proxies:endpoints.validation.endpointAddressRequired')
  if (!optional(draft.privateKey) || !optional(draft.peerPublicKey)) return i18n.t('proxies:validation.warpKeysRequired')
  if (!optional(draft.ipv4)) return i18n.t('proxies:endpoints.validation.tunnelIpv4Required')
  return {
    ...common,
    privateKey: draft.privateKey.trim(),
    peerPublicKey: draft.peerPublicKey.trim(),
    ipv4: draft.ipv4.trim(),
    ipv6: optional(draft.ipv6),
  }
}

function draftToWireGuard(draft: EndpointDraft, name: string, port: number, mtu: number): EndpointNode | string {
  const server = optional(draft.server)
  if (!server) return i18n.t('proxies:endpoints.validation.peerAddressRequired')
  const privateKey = optional(draft.privateKey)
  const peerPublicKey = optional(draft.peerPublicKey)
  if (!privateKey || !peerPublicKey) return i18n.t('proxies:endpoints.validation.peerKeysRequired')
  const ipv4 = optional(draft.ipv4)
  const ipv6 = optional(draft.ipv6)
  if (!ipv4 && !ipv6) return i18n.t('proxies:endpoints.validation.tunnelAddressRequired')
  const keepalive = Number(draft.keepalive)
  if (draft.keepalive.trim() === '' || !Number.isInteger(keepalive) || keepalive < 0 || keepalive > 65535) {
    return i18n.t('proxies:endpoints.validation.invalidKeepalive')
  }
  const reserved = parseReserved(draft.reserved)
  if (reserved === null) return i18n.t('proxies:endpoints.validation.invalidReserved')
  const dns = draft.dns.split(/[\s,\uff0c]+/).filter(Boolean)
  return {
    name,
    type: 'wireguard',
    dialer: draft.dialer.toUpperCase() === 'DIRECT' ? undefined : optional(draft.dialer),
    server,
    port: port === DEFAULTS.wireguard.port ? undefined : port,
    privateKey,
    peerPublicKey,
    preSharedKey: optional(draft.preSharedKey),
    ipv4,
    ipv6,
    dns: dns.length > 0 ? dns : undefined,
    mtu: mtu === DEFAULTS.wireguard.mtu ? undefined : mtu,
    keepalive: keepalive === WIREGUARD_KEEPALIVE ? undefined : keepalive,
    reserved,
  }
}

/** Reserved bytes: empty means all zeros; comma- or whitespace-separated input is parsed as 3 integers, otherwise decoded as Base64. Returns null if invalid. */
function parseReserved(text: string): number[] | string | undefined | null {
  const value = text.trim()
  if (value === '') return undefined
  const parts = value.replace(/^\[|\]$/g, '').split(/[\s,\uff0c]+/).filter(Boolean)
  if (parts.length > 1) {
    const bytes = parts.map(Number)
    return bytes.length === 3 && bytes.every((byte, index) => /^\d+$/.test(parts[index]) && byte <= 255) ? bytes : null
  }
  try {
    return atob(value).length === 3 ? value : null
  } catch {
    return null
  }
}

/**
 * Parses a wg-quick config file into draft fields. Supports a single peer only; `AllowedIPs` maps to
 * no field because routing is handled by rules. Also reads non-standard `Reserved` emitted by some WARP generators.
 */
export function parseWireGuardConfig(text: string): Partial<EndpointDraft> | string {
  const sections: { name: string; fields: Map<string, string> }[] = []
  for (const raw of text.split(/\r?\n/)) {
    const line = raw.replace(/[#;].*$/, '').trim()
    if (line === '') continue
    const section = /^\[(.+)\]$/.exec(line)
    if (section) {
      sections.push({ name: section[1].trim().toLowerCase(), fields: new Map() })
      continue
    }
    const separator = line.indexOf('=')
    if (separator < 0 || sections.length === 0) return i18n.t('proxies:endpoints.validation.wgInvalidFormat')
    const key = line.slice(0, separator).trim().toLowerCase()
    const value = line.slice(separator + 1).trim()
    const fields = sections[sections.length - 1].fields
    // Address and DNS may span multiple lines.
    fields.set(key, fields.has(key) && (key === 'address' || key === 'dns') ? `${fields.get(key)}, ${value}` : value)
  }
  const iface = sections.filter((section) => section.name === 'interface')
  const peers = sections.filter((section) => section.name === 'peer')
  if (iface.length !== 1) return i18n.t('proxies:endpoints.validation.wgMissingInterface')
  if (peers.length === 0) return i18n.t('proxies:endpoints.validation.wgMissingPeer')
  if (peers.length > 1) return i18n.t('proxies:endpoints.validation.wgMultiplePeers')
  const local = iface[0].fields
  const peer = peers[0].fields
  const endpoint = /^\[(.+)\]:(\d+)$/.exec(peer.get('endpoint') ?? '') ?? /^([^:]+):(\d+)$/.exec(peer.get('endpoint') ?? '')
  if (!endpoint) return i18n.t('proxies:endpoints.validation.wgMissingEndpoint')
  const privateKey = local.get('privatekey') ?? ''
  const peerPublicKey = peer.get('publickey') ?? ''
  if (privateKey === '' || peerPublicKey === '') return i18n.t('proxies:endpoints.validation.wgMissingKeys')
  const list = (value: string | undefined) => (value ?? '').split(',').map((item) => item.trim()).filter(Boolean)
  const addresses = list(local.get('address')).map((address) => address.replace(/\/\d+$/, ''))
  const ipv4 = addresses.find((address) => /^\d+\.\d+\.\d+\.\d+$/.test(address)) ?? ''
  const ipv6 = addresses.find((address) => address.includes(':')) ?? ''
  if (ipv4 === '' && ipv6 === '') return i18n.t('proxies:endpoints.validation.wgMissingAddress')
  // Non-IP entries in DNS are search domains and are ignored.
  const dns = list(local.get('dns')).filter((item) => /^[\d.]+$/.test(item) || item.includes(':'))
  return {
    type: 'wireguard',
    server: endpoint[1],
    port: endpoint[2],
    privateKey,
    peerPublicKey,
    preSharedKey: peer.get('presharedkey') ?? '',
    ipv4,
    ipv6,
    dns: dns.join(', '),
    mtu: local.get('mtu') ?? String(DEFAULTS.wireguard.mtu),
    // wg-quick disables keepalive by default; use our default when omitted so idle NAT mappings do not expire.
    keepalive: peer.get('persistentkeepalive')?.replace(/^off$/i, '0') ?? String(WIREGUARD_KEEPALIVE),
    reserved: peer.get('reserved') ?? local.get('reserved') ?? '',
  }
}

/** Parses a WARP account file in usque `config.json` format into draft fields. */
export function parseWarpAccount(text: string, requireAddress = true): Partial<EndpointDraft> | string {
  let account: Json
  try {
    account = JSON.parse(text)
  } catch {
    return i18n.t('proxies:endpoints.validation.accountInvalidJson')
  }
  const field = (key: string) => (typeof account?.[key] === 'string' ? (account[key] as string).trim() : '')
  const fields = {
    server: field('endpoint_v4') || field('endpoint_v6'),
    privateKey: field('private_key'),
    peerPublicKey: field('endpoint_pub_key'),
    ipv4: field('ipv4'),
  }
  if (!fields.server || !fields.privateKey || !fields.peerPublicKey || (requireAddress && !fields.ipv4)) return i18n.t(requireAddress ? 'proxies:endpoints.validation.accountMissingFieldsWithAddress' : 'proxies:endpoints.validation.accountMissingFields')
  return { ...fields, mode: 'manual', ipv6: field('ipv6'), h2Server: field('endpoint_h2_v4') }
}
