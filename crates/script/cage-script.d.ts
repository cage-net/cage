/**
 * Type definitions for Cage JavaScript rule scripts.
 *
 * Scripts execute in strict mode as global scripts (not ES modules): do not use
 * `import` or `export`. The runtime exposes only the ECMAScript standard library,
 * with no DOM, `console`, timers, network, filesystem, or `Intl`.
 */

/** Connection metadata passed to the rule matcher. */
interface CageFlow {
  /** Classification tags produced by earlier evaluation stages. */
  readonly tags: Readonly<Record<string, boolean | string | undefined>>
  readonly transport: 'tcp' | 'udp'
  readonly destination: CageEndpoint
  /** Omitted when the source endpoint is unknown. */
  readonly source?: CageEndpoint
  readonly domain: string | undefined
  /** How the domain was obtained: OS capture, TLS/QUIC SNI, HTTP Host, DNS correlation, explicit proxy request, or Fake-IP. */
  readonly domainSource: 'system' | 'sni' | 'http' | 'dns' | 'inbound' | 'fakeIp' | undefined
  /** Sniffed application protocol; `undefined` until identified, after which the engine re-evaluates rules. */
  readonly protocol: 'tls' | 'quic' | 'http' | 'ssh' | 'socks4' | 'socks5' | 'http-connect' | undefined
  /** Originating application metadata; omitted when unavailable. */
  readonly app?: CageApp
  readonly network: CageNetwork
  /** Proxy inbound that accepted the connection; omitted for transparent capture and other sources. */
  readonly inbound?: CageInbound
}

interface CageEndpoint {
  /** IP address or hostname. */
  readonly host: string
  readonly port: number
}

interface CageApp {
  /** macOS bundle identifier, e.g. `com.google.Chrome`. */
  readonly bundleId: string | undefined
  /** Owning app bundle identifier; helper processes, extensions, and delegated system services map to the owning app. */
  readonly ownerBundleId: string | undefined
  /** Full path to the executable. */
  readonly executable: string | undefined
  /** macOS code signing identifier. */
  readonly signingId: string | undefined
  readonly pid: number | undefined
  readonly uid: number | undefined
  /** Ancestor process executable paths from nearest to farthest; empty when unavailable. */
  readonly ancestors: readonly string[]
}

interface CageNetwork {
  /** Original egress network interface name, e.g. `en0`. */
  readonly interface: string | undefined
  readonly interfaceType: 'wifi' | 'wired' | 'cellular' | 'virtual' | undefined
  /** System network service name, e.g. `Wi-Fi`. */
  readonly service: string | undefined
}

interface CageInbound {
  readonly name: string
  readonly protocol:
    | 'hysteria2'
    | 'trojan'
    | 'cage-cable'
    | 'cage-wire'
    | 'tuic'
    | 'vless'
    | 'socks5'
    | 'http'
    | 'transparent'
    | 'tun'
  readonly port: number
}

/** Global `match` function required by rule scripts: returning `true` matches; any non-boolean return value is treated as an error. */
type CageMatch = (flow: CageFlow) => boolean

/**
 * Uppercase ISO country/region code for an IP address (e.g. `US`), or `undefined` if invalid or unlisted.
 * Requires `geoip: true` in the script definition; otherwise throws.
 */
declare function geoip(ip: string): string | undefined

/**
 * Returns whether `domain` matches the case-insensitive GeoSite category `code`.
 * The category must be declared in the script definition's `geosite` list; otherwise throws.
 */
declare function geosite(domain: string, code: string): boolean

/** Input passed to inline DNS routing expressions (no flow metadata or tags). */
interface CageDnsQuery {
  /** Normalized lowercase ASCII domain name without trailing dot. */
  readonly domain: string
  /** Uppercase DNS record type, e.g. `A`, `AAAA`, `HTTPS`. */
  readonly type: string
}
