import { useEffect, useMemo, useRef, useState } from 'react'
import type { Connection, ConnectionSnapshot, Settings } from '@/types'
import { connectionAppKey } from './connection-apps'
import { connectionRouteKind } from './connection-route'
import globeData from './globe-data.json'
import { i18n } from './i18n'
import { useGeoData } from './geo-data'
import { isIpAddress, loadIpInfo } from './ip-info'

export type LngLat = [number, number]

const centers = globeData.centers as unknown as Record<string, LngLat>

/** Center coordinates of a country or region. */
export const countryCenter = (code?: string | null): LngLat | undefined => (code ? centers[code.toUpperCase()] : undefined)

const wrapLng = (degrees: number) => ((((degrees + 180) % 360) + 360) % 360) - 180

/** Computes the center of the shortest longitude span covering all coordinates so trans-Pacific or trans-Atlantic distributions are not split across map edges. */
export function optimalCenter(points: LngLat[]): LngLat | null {
  if (points.length === 0) return null
  if (points.length === 1) return points[0]
  const sorted = points.map(([lng]) => wrapLng(lng)).sort((a, b) => a - b)
  let maxGap = -1
  let gapStart = sorted[0]
  for (let index = 0; index < sorted.length; index++) {
    const current = sorted[index]
    const next = index + 1 < sorted.length ? sorted[index + 1] : sorted[0] + 360
    const gap = next - current
    if (gap > maxGap) {
      maxGap = gap
      gapStart = current
    }
  }
  const centerLng = wrapLng(gapStart + maxGap / 2 + 180)
  const avgLat = points.reduce((sum, [, lat]) => sum + lat, 0) / points.length
  return [centerLng, avgLat]
}

function decode(rows: number[][], count: (lat: number) => number): LngLat[] {
  const { step, from } = globeData
  const points: LngLat[] = []
  rows.forEach((runs, row) => {
    const lat = from + row * step
    const total = count(lat)
    for (let index = 0; index < runs.length; index += 2) {
      for (let offset = 0; offset < runs[index + 1]; offset++) points.push([-180 + ((runs[index] + offset) * 360) / total, lat])
    }
  })
  return points
}

let dots: LngLat[] | null = null
let flatDots: LngLat[] | null = null

/** Spherical dot-grid coordinates with equal latitudinal and longitudinal spacing. */
export const landDots = () => (dots ??= decode(globeData.rows, (lat) => Math.round((360 * Math.cos((lat * Math.PI) / 180)) / globeData.step)))

/** Planar dot-grid coordinates with an equal number of points per row. */
export const flatLandDots = () => (flatDots ??= decode(globeData.flatRows, () => Math.round(360 / globeData.step)))

/** Local device region derived from the system locale setting. */
export function localCountry(): string | undefined {
  try {
    const region = new Intl.Locale(navigator.language).maximize().region
    return region && countryCenter(region) ? region : undefined
  } catch {
    return undefined
  }
}

export type RouteSpeed = {
  upload: number
  download: number
  total: number
}

export type RouteFlow = {
  key: string
  /** Outbound name; null for direct connections. */
  outbound: string | null
  country: string
  connections: number
  speed: number
  bytes: number
  apps: string[]
}

export type RouteOutbound = {
  key: string
  direct: boolean
  name: string
  /** Outbound region; undefined when undetermined. */
  country?: string
  connections: number
  speed: number
  bytes: number
  apps: string[]
  flows: RouteFlow[]
}

export type RouteRegion = {
  country: string
  connections: number
  speed: number
  bytes: number
  outbounds: { key: string; name: string; connections: number; speed: number; bytes: number }[]
  apps: string[]
}

export type RouteApp = {
  key: string
  name: string
  path: string
  identifier: string
  connections: number
  located: number
  speed: number
  bytes: number
  outbounds: string[]
  countries: string[]
}

export type RouteMap = {
  outbounds: RouteOutbound[]
  direct: RouteOutbound | null
  regions: RouteRegion[]
  apps: RouteApp[]
  /** Number of active connections whose target region could not be determined. */
  unlocated: number
  connections: number
  proxiedConnections: number
  directConnections: number
  speed: number
  uploadSpeed: number
  downloadSpeed: number
  bytes: number
  uploadBytes: number
  downloadBytes: number
}

/** Newly observed connections in the current snapshot, recorded by route flow. */
export type RouteArrival = { flow: string; failed: boolean }

export type RouteLookup = {
  /** Country/region code for an IP address; null for LAN or unknown addresses. */
  ip: (ip: string) => Promise<string | null>
  /** Region of an outbound; falls back to configured node lookup when omitted. */
  outbound?: (name: string) => string | undefined
}

const defaultLookup: RouteLookup = {
  ip: async (ip) => {
    const info = await loadIpInfo(ip)
    return !info || info.lan ? null : info.country
  },
}

export const DIRECT_NAME = 'Direct'
export const directLabel = () => i18n.t('common:route.direct')

type Placed = { kind: 'direct' | 'proxied'; name: string; country: string | null }

const byTraffic = (
  a: { speed: number; connections: number; bytes: number },
  b: { speed: number; connections: number; bytes: number },
) => b.speed - a.speed || b.connections - a.connections || b.bytes - a.bytes

/** Aggregates active connections into route flows, target regions, and active app distributions. */
export function buildRouteMap(
  active: Connection[],
  countries: Map<string, string | null>,
  speeds: Map<string, RouteSpeed>,
  resolveNodeCountry: (name: string) => string | undefined,
): RouteMap {
  const outbounds = new Map<string, RouteOutbound>()
  const regions = new Map<string, {
    country: string
    connections: number
    speed: number
    bytes: number
    outbounds: Map<string, RouteRegion['outbounds'][number]>
    apps: Set<string>
  }>()
  const apps = new Map<string, {
    key: string
    name: string
    path: string
    identifier: string
    connections: number
    located: number
    speed: number
    bytes: number
    outbounds: Map<string, string>
    countries: Set<string>
  }>()

  let unlocated = 0
  let proxiedConnections = 0
  let directConnections = 0
  let uploadSpeed = 0
  let downloadSpeed = 0
  let uploadBytes = 0
  let downloadBytes = 0

  for (const connection of active) {
    const placed = place(connection, countries)
    if (!placed) continue
    const outboundKey = placed.kind === 'direct' ? 'direct' : `proxy:${placed.name}`

    if (placed.kind === 'direct') directConnections++
    else proxiedConnections++

    const connSpeed = speeds.get(connection.id) ?? { upload: 0, download: 0, total: 0 }
    const connBytes = connection.uploadBytes + connection.downloadBytes
    uploadSpeed += connSpeed.upload
    downloadSpeed += connSpeed.download
    uploadBytes += connection.uploadBytes
    downloadBytes += connection.downloadBytes

    const appKey = connectionAppKey(connection) || '__unknown__'
    const appName = connection.appName || connection.appIdentifier || i18n.t('common:labels.unknownApp')
    let app = apps.get(appKey)
    if (!app) {
      app = {
        key: appKey,
        name: appName,
        path: connection.appPath,
        identifier: connection.appIdentifier,
        connections: 0,
        located: 0,
        speed: 0,
        bytes: 0,
        outbounds: new Map(),
        countries: new Set(),
      }
      apps.set(appKey, app)
    }
    app.connections++
    app.speed += connSpeed.total
    app.bytes += connBytes
    app.outbounds.set(outboundKey, placed.name)

    if (!placed.country) {
      unlocated++
      continue
    }

    app.located++
    app.countries.add(placed.country)

    let outbound = outbounds.get(outboundKey)
    if (!outbound) {
      outbound = {
        key: outboundKey,
        direct: placed.kind === 'direct',
        name: placed.name,
        country: placed.kind === 'direct' ? undefined : resolveNodeCountry(placed.name),
        connections: 0,
        speed: 0,
        bytes: 0,
        apps: [],
        flows: [],
      }
      outbounds.set(outboundKey, outbound)
    }
    const key = flowKey(placed)
    let flow = outbound.flows.find((item) => item.key === key)
    if (!flow) {
      flow = {
        key,
        outbound: placed.kind === 'direct' ? null : placed.name,
        country: placed.country,
        connections: 0,
        speed: 0,
        bytes: 0,
        apps: [],
      }
      outbound.flows.push(flow)
    }
    flow.connections++
    flow.speed += connSpeed.total
    flow.bytes += connBytes
    if (!flow.apps.includes(appKey)) flow.apps.push(appKey)

    outbound.connections++
    outbound.speed += connSpeed.total
    outbound.bytes += connBytes
    if (!outbound.apps.includes(appKey)) outbound.apps.push(appKey)

    let region = regions.get(placed.country)
    if (!region) {
      region = {
        country: placed.country,
        connections: 0,
        speed: 0,
        bytes: 0,
        outbounds: new Map(),
        apps: new Set(),
      }
      regions.set(placed.country, region)
    }
    region.connections++
    region.speed += connSpeed.total
    region.bytes += connBytes
    region.apps.add(appKey)
    const regionOutbound = region.outbounds.get(outboundKey) ?? { key: outboundKey, name: placed.name, connections: 0, speed: 0, bytes: 0 }
    regionOutbound.connections++
    regionOutbound.speed += connSpeed.total
    regionOutbound.bytes += connBytes
    region.outbounds.set(outboundKey, regionOutbound)
  }

  for (const outbound of outbounds.values()) outbound.flows.sort(byTraffic)
  const direct = outbounds.get('direct') ?? null
  outbounds.delete('direct')
  const list = [...outbounds.values()].sort(byTraffic)

  const regionList: RouteRegion[] = [...regions.values()]
    .map((region) => ({
      country: region.country,
      connections: region.connections,
      speed: region.speed,
      bytes: region.bytes,
      outbounds: [...region.outbounds.values()].sort(byTraffic),
      apps: [...region.apps],
    }))
    .sort(byTraffic)

  const regionOrder = new Map(regionList.map((region, index) => [region.country, index]))
  const outboundOrder = new Map([...list, ...(direct ? [direct] : [])].map((item, index) => [item.key, index]))

  const appList: RouteApp[] = [...apps.values()]
    .map((app) => ({
      key: app.key,
      name: app.name,
      path: app.path,
      identifier: app.identifier,
      connections: app.connections,
      located: app.located,
      speed: app.speed,
      bytes: app.bytes,
      outbounds: [...app.outbounds].sort(([a], [b]) => (outboundOrder.get(a) ?? 999) - (outboundOrder.get(b) ?? 999))
        .map(([, name]) => name),
      countries: [...app.countries].sort((a, b) => (regionOrder.get(a) ?? 999) - (regionOrder.get(b) ?? 999)),
    }))
    .sort(byTraffic)

  return {
    outbounds: list,
    direct,
    regions: regionList,
    apps: appList,
    unlocated,
    connections: proxiedConnections + directConnections,
    proxiedConnections,
    directConnections,
    speed: uploadSpeed + downloadSpeed,
    uploadSpeed,
    downloadSpeed,
    bytes: uploadBytes + downloadBytes,
    uploadBytes,
    downloadBytes,
  }
}

/** Aggregates active connections into route flows by outbound and target region, deriving speeds from byte deltas between consecutive snapshots. */
export function useRouteMap(snapshot: ConnectionSnapshot, settings: Settings, lookup: RouteLookup = defaultLookup) {
  const { revision, missingIp } = useGeoData()
  const [locations, setLocations] = useState(() => ({ revision, countries: new Map<string, string | null>() }))
  const { countries } = locations
  if (locations.revision !== revision) {
    setLocations({ revision, countries: new Map() })
  }
  const pending = useRef(new Map<string, number>())
  const previous = useRef<{ time: number; bytes: Map<string, { upload: number; download: number }>; seen: Set<string> } | null>(null)
  const [sample, setSample] = useState<{ speeds: Map<string, RouteSpeed>; arrivals: Connection[]; serial: number }>(
    () => ({ speeds: new Map(), arrivals: [], serial: 0 }),
  )

  // Region lookups complete asynchronously and are cached per address.
  useEffect(() => {
    const hosts = new Set<string>()
    for (const connection of [...snapshot.active, ...snapshot.closed]) hosts.add(connection.targetHost)
    for (const proxy of settings.proxies) if (!proxy.country && 'server' in proxy) hosts.add(proxy.server)
    for (const endpoint of settings.endpoints ?? []) if ('server' in endpoint && endpoint.server) hosts.add(endpoint.server)
    for (const host of hosts) {
      if (countries.has(host) || pending.current.get(host) === revision || !isIpAddress(host)) continue
      pending.current.set(host, revision)
      void lookup.ip(host).then((country) => {
        if (pending.current.get(host) !== revision) return
        pending.current.delete(host)
        // An old lookup may finish after a new database was activated.
        setLocations(current => current.revision === revision
          ? { revision, countries: new Map(current.countries).set(host, country) }
          : current)
      })
    }
  }, [snapshot, settings.proxies, settings.endpoints, countries, lookup, revision])

  useEffect(() => {
    const time = performance.now()
    const last = previous.current
    const seconds = last ? (time - last.time) / 1000 : 0
    const bytes = new Map<string, { upload: number; download: number }>()
    const seen = new Set<string>()
    const speeds = new Map<string, RouteSpeed>()
    const arrivals: Connection[] = []
    for (const connection of snapshot.active) {
      bytes.set(connection.id, { upload: connection.uploadBytes, download: connection.downloadBytes })
      seen.add(connection.id)
      const before = last?.bytes.get(connection.id)
      if (before !== undefined && seconds > 0) {
        const upload = Math.max(0, connection.uploadBytes - before.upload) / seconds
        const download = Math.max(0, connection.downloadBytes - before.download) / seconds
        speeds.set(connection.id, { upload, download, total: upload + download })
      }
      if (last && !last.seen.has(connection.id)) arrivals.push(connection)
    }
    // Failed connections appear only in the closed list; record them on first sight.
    for (const connection of snapshot.closed) {
      seen.add(connection.id)
      if (last && !last.seen.has(connection.id) && connection.error) arrivals.push(connection)
    }
    previous.current = { time, bytes, seen }
    // oxlint-disable-next-line react/set-state-in-effect -- Speeds depend on consecutive snapshots and must be computed after snapshot updates
    setSample((current) => ({ speeds, arrivals, serial: current.serial + 1 }))
  }, [snapshot])

  const map = useMemo(() => {
    const nodeCountry = (name: string, depth = 0): string | undefined => {
      if (lookup.outbound) return lookup.outbound(name)
      const proxy = settings.proxies.find((item) => item.name === name)
      if (proxy) return proxy.country || ('server' in proxy ? countries.get(proxy.server) ?? undefined : undefined)
      const endpoint = settings.endpoints?.find((item) => item.name === name)
      if (endpoint && 'server' in endpoint && endpoint.server) return countries.get(endpoint.server) ?? undefined
      const group = settings.proxyGroups?.find((item) => item.name === name)
      return group?.selected && depth < 4 ? nodeCountry(group.selected, depth + 1) : undefined
    }
    return buildRouteMap(snapshot.active, countries, sample.speeds, nodeCountry)
  }, [snapshot, countries, sample, settings, lookup])

  const arrivals = useMemo(() => sample.arrivals.flatMap((connection): RouteArrival[] => {
    const placed = place(connection, countries)
    return placed?.country ? [{ flow: flowKey(placed), failed: connection.status !== 'active' }] : []
  }), [sample, countries])

  return { map, arrivals, serial: sample.serial, missingIp: missingIp && lookup === defaultLookup }
}

function place(connection: Connection, countries: Map<string, string | null>): Placed | null {
  const route = connectionRouteKind(connection)
  if (route !== 'proxy' && route !== 'direct' && route !== 'pass') return null
  const kind = route === 'proxy' ? 'proxied' : 'direct'
  const country = countries.get(connection.targetHost) ?? null
  return { kind, name: kind === 'direct' ? directLabel() : connection.outboundName || i18n.t('common:route.proxy'), country: country && countryCenter(country) ? country : null }
}

const flowKey = (placed: Placed) => `${placed.kind === 'direct' ? '' : placed.name}|${placed.country}`
