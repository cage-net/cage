import { cleanDnsRule, dnsMatchError } from './dns-routing'
import { i18n } from './i18n'
import type { DnsConfig, DnsListener, InboundConfig, InboundKind, Settings } from '../types'

export const cleanLines = (value?: string | string[]) =>
  (Array.isArray(value) ? value : (value ?? '').split(/\r?\n/)).map((line) => line.trim()).filter(Boolean)

export const dnsListeners = (value: DnsConfig['listen']): DnsListener[] =>
  Array.isArray(value) ? value : typeof value === 'string' ? value.split(/\r?\n/) : value ? [value] : []

type ApplicationFilter = NonNullable<Settings['applicationFilter']>

export function applicationFilterError(value: unknown): string | null {
  if (value === undefined) return null
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return i18n.t('validation:applicationFilter.mustBeObject')
  const filter = value as Record<string, unknown>
  if (Object.keys(filter).some((key) => !['mode', 'include', 'exclude'].includes(key))) return i18n.t('validation:applicationFilter.unsupportedFields')
  if (filter.mode !== undefined && !['all', 'include', 'exclude'].includes(filter.mode as string)) return i18n.t('validation:applicationFilter.invalidMode')
  for (const names of [filter.include ?? [], filter.exclude ?? []]) {
    if (!Array.isArray(names) || names.length > 256) return i18n.t('validation:applicationFilter.processNamesArray')
    // oxlint-disable-next-line no-control-regex -- Process names must not contain control characters
    if (names.some((name) => typeof name !== 'string' || !name.trim() || name !== name.trim() || name.length + 1 >= 260 || /[/\\*?\x00-\x1f\x7f-\x9f]/.test(name))) return i18n.t('validation:applicationFilter.processNameInvalid')
  }
  return null
}

export function privacyError(value: unknown): string | null {
  if (value === undefined) return null
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return i18n.t('validation:privacy.mustBeObject')
  const privacy = value as Record<string, unknown>
  const unknown = Object.keys(privacy).find((key) => key !== 'blockStun')
  if (unknown) return i18n.t('validation:privacy.unsupportedField', { field: unknown })
  if ('blockStun' in privacy && typeof privacy.blockStun !== 'boolean') return i18n.t('validation:privacy.blockStunBoolean')
  return null
}

/** Both lists are persisted independently. */
export function normalizeApplicationFilter(value: unknown): ApplicationFilter | undefined {
  if (typeof value !== 'object' || value === null || Array.isArray(value)) return undefined
  const { mode = 'all', include, exclude } = value as Partial<ApplicationFilter>
  return {
    mode,
    include: include ?? [],
    exclude: exclude ?? [],
  }
}

export function cleanDnsServer(
  upstream: DnsConfig['upstream'][number],
): DnsConfig['upstream'][number] {
  return upstream.type === 'system'
    ? { name: upstream.name.trim(), type: upstream.type }
    : {
        ...upstream,
        name: upstream.name.trim(),
        bootstrap: cleanLines(upstream.bootstrap),
        server: upstream.server?.trim() || undefined,
        url: upstream.url?.trim() || undefined,
        serverName: upstream.serverName?.trim() || undefined,
        outbound: upstream.outbound?.trim() || undefined,
      }
}

export function cleanSettings(draft: Pick<Settings, 'routing' | 'dns' | 'bypassCidr' | 'bypassPorts' | 'bypassDscp' | 'egress' | 'privacy' | 'controller' | 'applicationFilter' | 'connectionRateHistory'>) {
  const dns = draft.dns && {
    ...draft.dns,
    listen: dnsListeners(draft.dns.listen).flatMap<DnsListener>((listener) =>
      typeof listener === 'string' ? cleanLines([listener]) : [listener]),
    upstream: draft.dns.upstream.map(cleanDnsServer),
    routing: draft.dns.routing && {
      ...draft.dns.routing,
      fallback: draft.dns.routing.fallback && cleanLines(draft.dns.routing.fallback),
      rules: draft.dns.routing.rules?.map(cleanDnsRule),
    },
    fakeIp: draft.dns.fakeIp && {
      ...draft.dns.fakeIp,
      domain: cleanLines(draft.dns.fakeIp.domain),
      domainSuffix: cleanLines(draft.dns.fakeIp.domainSuffix),
      geosite: cleanLines(draft.dns.fakeIp.geosite),
      inet4Range: draft.dns.fakeIp.inet4Range?.trim() || undefined,
      inet6Range: draft.dns.fakeIp.inet6Range?.trim() || undefined,
    },
  }
  const controller = draft.controller && {
    ...draft.controller,
    listen: cleanLines(draft.controller.listen),
    domain: draft.controller.domain?.trim() || undefined,
    httpsHost: draft.controller.httpsHost?.trim() || undefined,
    lanHttp: draft.controller.lanHttp?.trim() || undefined,
    address: draft.controller.address?.trim() || undefined,
  }
  return {
    ...draft,
    ...(draft.egress ? {egress:{...draft.egress,interface:draft.egress.interface?.trim()||undefined,sourceIpv4:draft.egress.sourceIpv4?.trim()||undefined,sourceIpv6:draft.egress.sourceIpv6?.trim()||undefined}}:{}),
    bypassDscp: draft.bypassDscp ?? 0,
    privacy: { blockStun: draft.privacy?.blockStun ?? false },
    bypassCidr: cleanLines(draft.bypassCidr),
    bypassPorts: draft.bypassPorts ?? [],
    applicationFilter: { mode: draft.applicationFilter?.mode ?? 'all', include: cleanLines(draft.applicationFilter?.include), exclude: cleanLines(draft.applicationFilter?.exclude) },
    dns,
    controller,
  }
}

export function changeDnsType(
  upstream: DnsConfig['upstream'][number],
  type: DnsConfig['upstream'][number]['type'],
): DnsConfig['upstream'][number] {
  if (type === 'system') return { name: upstream.name, type }
  const { server: _server, port: _port, url: _url, zeroRtt, ...common } = upstream
  return {
    ...common,
    type,
    ...(type === 'doq' ? { zeroRtt } : {}),
    ...(type === 'doh' ? { url: '' } : { server: '', port: type === 'udp' || type === 'tcp' ? 53 : 853 }),
  }
}

export function changeInboundType(inbound: InboundConfig, type: InboundKind): InboundConfig {
  if (type === 'cage-cable') return { name: inbound.name, type, listen: '127.0.0.1:443', access: 'direct', users: [{ uuid: '', password: '' }], tls: { certificate: '', privateKey: '' } }
  if (type === 'cage-wire') return { name: inbound.name, type, listen: '127.0.0.1:443', serviceId: '', users: [{ uuid: '', password: '' }], tls: { certificate: '', privateKey: '' } }
  if (type === 'vless' || type === 'tuic' || type === 'trojan' || type === 'anytls') return { name: inbound.name, type, listen: '127.0.0.1:443', users: [{ uuid: '', ...(type !== 'vless' ? { password: '' } : {}) }], ...(type !== 'vless' ? { tls: { certificate: '', privateKey: '' } } : {}) }
  if (type === 'tun') return { name: inbound.name, type, interfaceName: 'utun9', bypassInterface: '' }
  if (type === 'transparent') return { name: inbound.name, type, listen: '127.0.0.1:1080', bypassMark: 255 }
  return { name: inbound.name, type, listen: '127.0.0.1:1080' }
}

const cableAllowsDirect = (access?: InboundConfig extends never ? never : 'direct' | 'cdn' | ('direct' | 'cdn')[]) =>
  !access || access === 'direct' || (Array.isArray(access) && access.includes('direct'))

export const cleanInbounds = (inbounds: InboundConfig[]): InboundConfig[] =>
  inbounds.map((inbound) => {
    const common = { ...inbound, name: inbound.name.trim() }
    if (common.type === 'tun') {
      if (common.bypassInterface !== undefined)
        return {
          ...common,
          interfaceName: common.interfaceName.trim(),
          bypassInterface: common.bypassInterface.trim(),
          bypassMark: undefined,
        }
      return { ...common, interfaceName: common.interfaceName.trim() }
    }
    const listen = cleanLines(common.listen)
    if (common.type === 'cage-cable') {
      return {
        ...common,
        listen: listen.length === 1 ? listen[0] : listen,
        users: common.users.map((user) => ({
          ...user,
          uuid: user.uuid?.trim(),
          password: user.password?.trim(),
          name: user.name?.trim() || undefined,
          flow: undefined,
        })),
        tls: common.tls && {
          certificate: common.tls.certificate.trim(),
          privateKey: common.tls.privateKey.trim(),
        },
        serviceId: common.serviceId?.trim() || undefined,
        path: common.path?.trim() || undefined,
        authHeader: common.authHeader?.trim() || undefined,
        proofHeader: common.proofHeader?.trim() || undefined,
        altSvc: common.altSvc?.trim() || undefined,
        fallback: common.fallback?.trim() || undefined,
      }
    }
    if (common.type === 'cage-wire') {
      return {
        ...common,
        listen: listen.length === 1 ? listen[0] : listen,
        users: common.users.map((user) => ({
          ...user,
          uuid: user.uuid?.trim(),
          password: user.password?.trim(),
          previousPsk: user.previousPsk?.trim() || undefined,
          name: user.name?.trim() || undefined,
          flow: undefined,
        })),
        tls: common.tls && {
          ...common.tls,
          certificate: common.tls.certificate.trim(),
          privateKey: common.tls.privateKey.trim(),
        },
        serviceId: common.serviceId?.trim() || undefined,
        authHeader: common.authHeader?.trim() || undefined,
        fallback: undefined,
      }
    }
    if (common.type === 'vless' || common.type === 'tuic' || common.type === 'trojan' || common.type === 'anytls') return { ...common, listen: listen.length === 1 ? listen[0] : listen, users: common.users.map((user) => ({ ...user, uuid: common.type === 'trojan' || common.type === 'anytls' ? undefined : user.uuid?.trim(), name: user.name?.trim() || undefined, flow: user.flow || undefined })), tls: common.tls && { ...common.tls, certificate: common.tls.certificate.trim(), privateKey: common.tls.privateKey.trim() } }
    if (common.type === 'mixed') {
      return {
        ...common,
        listen: listen.length === 1 ? listen[0] : listen,
        optimisticConnect: common.optimisticConnect ? true : undefined,
      }
    }
    return { ...common, listen: listen.length === 1 ? listen[0] : listen }
  })

const ipVersion = (value: string): 4 | 6 | undefined => {
  if (
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(value) &&
    value.split('.').every((part) => Number(part) <= 255 && String(Number(part)) === part)
  )
    return 4
  if (value.includes(':') && !value.includes('%')) {
    try {
      if (new URL(`http://[${value}]/`).hostname.startsWith('[')) return 6
    } catch {
      /* Invalid address. */
    }
  }
  return undefined
}
const integer = (value: number, min: number, max: number) =>
  Number.isInteger(value) && value >= min && value <= max
const addressKey = (value: string): string | undefined => {
  const match = /^(?:\[([^\]]+)\]|([^:]+)):(\d+)$/.exec(value)
  if (!match || !ipVersion(match[1] ?? match[2]) || !integer(Number(match[3]), 1, 65535)) return undefined
  return new URL(`http://${value}/`).host
}
const uniqueNames = (names: string[]) =>
  names.every((name) => name.trim() !== '') &&
  new Set(names.map((name) => name.trim().toLowerCase())).size === names.length
const validAddresses = (values: string[]) => {
  const keys = values.map(addressKey)
  return keys.every(Boolean) && new Set(keys).size === keys.length
}
const validDnsAddresses = (listeners: DnsListener[]) => {
  const keys = new Set<string>()
  for (const listener of listeners) {
    const plain = typeof listener === 'string'
    const address = addressKey(plain ? listener : listener.address)
    if (!address) return false
    for (const protocol of plain ? ['tcp', 'udp'] : [listener.type === 'doq' ? 'udp' : 'tcp']) {
      const key = `${protocol}:${address}`
      if (keys.has(key)) return false
      keys.add(key)
    }
  }
  return true
}
const isLoopback = (value: string) => {
  const host = new URL(`http://${value}/`).hostname
  return host === '[::1]' || host.startsWith('127.')
}

export function dnsServerError(
  item: DnsConfig['upstream'][number],
  existing: DnsConfig['upstream'],
  index: number | null = null,
): string | null {
  const name = item.name.trim()
  if (!name) return i18n.t('validation:dns.serverNameRequired')
  if (
    existing.some(
      (other, i) => i !== index && other.name.trim().toLowerCase() === name.toLowerCase(),
    )
  ) {
    return i18n.t('validation:dns.serverNameDuplicate')
  }
  if (item.type === 'system') return null
  let host = item.server?.trim() ?? ''
  if (item.type === 'doh') {
    const urlStr = item.url?.trim() ?? ''
    if (!urlStr) return i18n.t('validation:dns.dohUrlRequired')
    try {
      const url = new URL(urlStr)
      if (url.protocol !== 'https:' || url.username || url.password || url.hash)
        return i18n.t('validation:dns.dohUrlHttpsOnly')
      host = url.hostname.replace(/^\[|\]$/g, '')
    } catch {
      return i18n.t('validation:dns.dohUrlInvalid')
    }
  } else {
    if (!host || /\s/.test(host)) return i18n.t('validation:dns.serverAddressInvalid')
    const port = item.port ?? (item.type === 'udp' || item.type === 'tcp' ? 53 : 853)
    if (!integer(port, 1, 65535)) return i18n.t('validation:dns.serverPortInvalid')
  }
  const bootstrap = cleanLines(item.bootstrap)
  if (!ipVersion(host) && !bootstrap.length) return i18n.t('validation:dns.bootstrapRequired', { name })
  if (bootstrap.some((ip) => !ipVersion(ip))) return i18n.t('validation:dns.bootstrapMustBeIp')
  return null
}

export function dnsRoutingError(routing: NonNullable<DnsConfig['routing']>, upstream: DnsConfig['upstream']): string | null {
  if (routing.mode === 'trafficRules') return null
  if (routing.mode !== undefined && routing.mode !== 'dnsRules') return i18n.t('validation:dns.routingModeInvalid')
  const names = new Set(upstream.map((item) => item.name.toLowerCase()))
  const validUpstreams = (items: string[]) => Array.isArray(items) && items.length > 0 &&
    items.every((name) => typeof name === 'string' && names.has(name.toLowerCase())) &&
    new Set(items.map((name) => name.toLowerCase())).size === items.length
  if (!validUpstreams(routing.fallback ?? [])) return i18n.t('validation:dns.fallbackInvalid')
  for (const rule of routing.rules ?? []) {
    if (!validUpstreams(rule.upstream)) return i18n.t('validation:dns.ruleUpstreamInvalid')
    const error = dnsMatchError(rule)
    if (error) return error
  }
  return null
}

function cidrPrefix(cidr: string, version: 4 | 6): number | null {
  const [ip, prefix, extra] = cidr.split('/')
  if (ipVersion(ip) !== version || prefix === undefined || extra !== undefined || !/^\d+$/.test(prefix)) return null
  const value = Number(prefix)
  return integer(value, 0, version === 4 ? 32 : 128) ? value : null
}

export function fakeIpError(fakeIp: NonNullable<DnsConfig['fakeIp']>): string | null {
  if (!fakeIp.enabled) return null
  if (fakeIp.inet4Range !== undefined && (cidrPrefix(fakeIp.inet4Range, 4) ?? 31) > 30) return i18n.t('validation:dns.fakeIpIpv4RangeInvalid')
  if (fakeIp.inet6Range !== undefined && (cidrPrefix(fakeIp.inet6Range, 6) ?? 121) > 120) return i18n.t('validation:dns.fakeIpIpv6RangeInvalid')
  if (!integer(fakeIp.ttl ?? 1, 1, 3600)) return i18n.t('validation:dns.fakeIpTtlRange')
  return null
}

export function settingsError(draft: ReturnType<typeof cleanSettings>): string | null {
  const filterError = applicationFilterError(draft.applicationFilter)
  if (filterError) return filterError
  const privacyErr = privacyError(draft.privacy)
  if (privacyErr) return privacyErr
  if (!integer(draft.bypassDscp, 0, 63)) return i18n.t('validation:settings.bypassDscpRange')
  if (draft.egress?.mark!==undefined&&!integer(draft.egress.mark,1,4294967295)) return i18n.t('validation:settings.egressMarkRange')
  if(draft.egress?.sourceIpv4&&ipVersion(draft.egress.sourceIpv4)!==4)return i18n.t('validation:settings.sourceIpv4Invalid')
  if(draft.egress?.sourceIpv6&&ipVersion(draft.egress.sourceIpv6)!==6)return i18n.t('validation:settings.sourceIpv6Invalid')
  if (!Array.isArray(draft.bypassPorts) || draft.bypassPorts.some((port) => !integer(port, 1, 65535))) return i18n.t('validation:settings.bypassPortsRange')
  for (const cidr of draft.bypassCidr) {
    const [ip, prefix, extra] = cidr.split('/')
    const version = ipVersion(ip)
    if (
      !version ||
      prefix === undefined ||
      extra !== undefined ||
      !/^\d+$/.test(prefix) ||
      !integer(Number(prefix), 0, version === 4 ? 32 : 128)
    )
      return i18n.t('validation:settings.bypassCidrInvalid', { cidr })
  }
  const dns = draft.dns
  if (dns) {
    if (!dns.upstream.length || !uniqueNames(dns.upstream.map((item) => item.name)))
      return i18n.t('validation:dns.serversEmptyOrDuplicate')
    if (!integer(dns.timeoutMs ?? 5000, 1, 300000) || !integer(dns.maxInflight ?? 256, 1, 65536))
      return i18n.t('validation:dns.timeoutOrInflightInvalid')
    if (!integer(dns.cacheCapacity ?? 4096, 0, 1000000)) return i18n.t('validation:dns.cacheCapacityRange')
    if (!validDnsAddresses(dns.listen)) return i18n.t('validation:dns.listenAddressInvalid')
    for (let i = 0; i < dns.upstream.length; i++) {
      const error = dnsServerError(dns.upstream[i], dns.upstream, i)
      if (error) return error
    }
    if (dns.fakeIp) {
      const error = fakeIpError(dns.fakeIp)
      if (error) return error
    }
    if (dns.routing) {
      const error = dnsRoutingError(dns.routing, dns.upstream)
      if (error) return error
    }
  }
  const controller = draft.controller
  if (controller) {
    if (!controller.listen.length || !validAddresses(controller.listen)) return i18n.t('validation:controller.listenInvalid')
    if (!controller.listen.every(isLoopback)) return i18n.t('validation:controller.loopbackOnly')
    if (controller.domain && !dns) return i18n.t('validation:controller.domainRequiresDns')
  }
  return null
}

export function inboundsError(inbounds: InboundConfig[]): string | null {
  if (!uniqueNames(inbounds.map((item) => item.name))) return i18n.t('validation:inbound.nameEmptyOrDuplicate')
  const addresses: string[] = []
  const interfaces: string[] = []
  for (const item of inbounds) {
    if (item.type === 'vless' || item.type === 'tuic' || item.type === 'cage-cable' || item.type === 'cage-wire' || item.type === 'trojan' || item.type === 'anytls') {
      if (item.type === 'trojan' || item.type === 'anytls') {
        if (!item.tls || !item.users.length || item.users.some((user) => !user.password)) return i18n.t('validation:inbound.tlsAndPasswordRequired')
        if (new Set(item.users.map((user) => user.password)).size !== item.users.length) return i18n.t('validation:inbound.duplicatePassword')
      } else {
        if (!item.users.length || item.users.some((user) => !/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test((user.uuid ?? '').trim()))) return i18n.t('validation:inbound.invalidUuid')
        if (new Set(item.users.map((user) => (user.uuid ?? '').trim().toLowerCase())).size !== item.users.length) return i18n.t('validation:inbound.duplicateUuid')
      }
      if ((item.type === 'tuic') && (!item.tls || item.users.some((user) => !user.password))) return i18n.t('validation:inbound.tuicTlsAndPasswordRequired')
      if (item.type === 'cage-cable') {
        if (item.users.some((user) => !user.password?.trim())) return i18n.t('validation:inbound.cablePskRequired')
        if (cableAllowsDirect(item.access) && !item.tls) return i18n.t('validation:inbound.cableDirectTlsRequired')
      }
      if (item.type === 'cage-wire') {
        if (item.users.some((user) => !user.password?.trim())) return i18n.t('validation:inbound.wirePskRequired')
        if (item.users.some((user) => user.previousPsk?.trim() && user.previousPsk.trim() === user.password?.trim())) return i18n.t('validation:inbound.wirePreviousPskSame')
        const serviceId = item.serviceId?.trim() ?? ''
        // oxlint-disable-next-line no-control-regex -- serviceId must not contain whitespace or control characters
        if (!serviceId || (!ipVersion(serviceId) && (/[:/[\]#?@\s\x00-\x1f\x7f]/.test(serviceId)))) return i18n.t('validation:inbound.wireServiceIdInvalid')
        if (!item.tls) return i18n.t('validation:inbound.wireTlsRequired')
        if (item.ktls?.pipeSizeKiB !== undefined && !integer(item.ktls.pipeSizeKiB, 4, 512)) return i18n.t('validation:inbound.wireKtlsPipeSizeRange')
      }
      if (item.type === 'vless' && item.users.some((user) => user.flow) && (!item.tls || (item.network ?? 'tcp') !== 'tcp')) return i18n.t('validation:inbound.visionRequiresTcpTls')
      if (item.tls && (!item.tls.certificate.trim() || !item.tls.privateKey.trim())) return i18n.t('validation:inbound.certAndKeyRequired')
      const ech = item.tls?.ech
      if (ech && (ech.enabled ?? true)) {
        if (item.type === 'cage-cable' && !cableAllowsDirect(item.access)) return i18n.t('validation:inbound.cableEchDirectOnly')
        if (item.type === 'vless' && item.users.some((user) => user.flow === 'xtls-rprx-vision')) return i18n.t('validation:inbound.visionEchUnsupported')
        if (item.tls?.zeroRtt) return i18n.t('validation:inbound.echZeroRttUnsupported')
        if (!ech.publicCertificate.trim() || !ech.publicPrivateKey.trim() || !ech.keys.some((key) => key.retry) || ech.keys.some((key) => !key.config.trim() || !key.privateKey.trim())) {
          return i18n.t('validation:inbound.echFieldsRequired')
        }
      }
    }
    if (item.type === 'tun') {
      interfaces.push(item.interfaceName.toLowerCase())
      if (!/^[a-zA-Z0-9_-]{1,15}$/.test(item.interfaceName)) return i18n.t('validation:inbound.tunInterfaceInvalid')
      if (
        item.bypassMark !== undefined
          ? !integer(item.bypassMark, 1, 4294967295)
          : !item.bypassInterface?.trim() ||
            item.bypassInterface.toLowerCase() === item.interfaceName.toLowerCase()
      )
        return i18n.t('validation:inbound.tunBypassRequired')
    } else {
      const listen = cleanLines(item.listen)
      if (!listen.length || !validAddresses(listen)) return i18n.t('validation:inbound.listenInvalid')
      addresses.push(...listen)
      if (
        item.bypassMark !== undefined &&
        (item.type !== 'transparent' || !integer(item.bypassMark, 1, 4294967295))
      )
        return i18n.t('validation:inbound.bypassMarkInvalid')
    }
  }
  if (!validAddresses(addresses)) return i18n.t('validation:inbound.listenDuplicate')
  if (new Set(interfaces).size !== interfaces.length) return i18n.t('validation:inbound.tunInterfaceDuplicate')
  if (
    inbounds.some(
      (item) =>
        item.type === 'tun' &&
        item.bypassInterface &&
        interfaces.includes(item.bypassInterface.toLowerCase()),
    )
  )
    return i18n.t('validation:inbound.tunBypassConflict')
  return null
}
