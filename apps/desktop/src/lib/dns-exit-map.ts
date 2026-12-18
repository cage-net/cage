import { useEffect, useMemo, useRef, useState } from 'react'
import { resolveCountryCode } from './countries'
import { canLoadIpInfo, isIpAddress, loadIpInfo, type IpInfo } from './ip-info'
import type { DnsExitReport } from './network-diagnostics'
import { countryCenter, optimalCenter, type LngLat } from './route-map'

export type DnsExitResolver = DnsExitReport['resolvers'][number]

export type DnsExitRegionResolver = {
  ip: string
  operator: string | null
  org: string | null
  asn: number | null
  ecs: string | null
  role: DnsExitResolver['role']
  count: number
}

export type DnsExitRegionNode = {
  country: string
  at: LngLat
  order: number
  hasResolver: boolean
  hasObserver: boolean
  hasUnknown: boolean
  observerOnly: boolean
  totalCount: number
  resolvers: DnsExitRegionResolver[]
}

export type DnsExitMapModel = {
  regions: DnsExitRegionNode[]
  resolverCountries: (string | null)[]
  focusCenter: LngLat | null
  locatedResolvers: number
  unlocatedResolvers: number
  pendingLookups: number
  totalResolvers: number
  hasResolver: boolean
  hasObserver: boolean
  hasUnknown: boolean
}

const ROLE_RANK: Record<DnsExitResolver['role'], number> = {
  resolver: 0,
  unknown: 1,
  observer: 2,
}

function validCountry(value?: string | null): { code: string; at: LngLat } | null {
  const code = resolveCountryCode(value)
  if (!code) return null
  const at = countryCenter(code)
  return at ? { code, at } : null
}

function regionPriority(region: DnsExitRegionNode): number {
  if (region.hasResolver) return 0
  if (region.hasUnknown) return 1
  return 2
}

/** Aggregates DNS egress observations by region into a flat map model; prefers online region info and falls back to the local offline database when missing or unmatched. */
export function buildDnsExitMap(
  resolvers: DnsExitResolver[],
  ipInfos: Map<string, IpInfo | null>,
  geoSupported = true,
): DnsExitMapModel {
  const regionMap = new Map<
    string,
    {
      country: string
      at: LngLat
      order: number
      hasResolver: boolean
      hasObserver: boolean
      hasUnknown: boolean
      totalCount: number
      resolvers: DnsExitRegionResolver[]
    }
  >()
  const resolverCountries: (string | null)[] = []

  let locatedResolvers = 0
  let unlocatedResolvers = 0
  let pendingLookups = 0

  for (const resolver of resolvers) {
    let resolved = validCountry(resolver.country)
    let fallbackInfo: IpInfo | null = null

    if (!resolved) {
      if (geoSupported && isIpAddress(resolver.ip) && !ipInfos.has(resolver.ip)) {
        pendingLookups++
        resolverCountries.push(null)
        continue
      }
      fallbackInfo = ipInfos.get(resolver.ip) ?? null
      if (!fallbackInfo?.lan) {
        resolved = validCountry(fallbackInfo?.country)
      }
    }

    if (!resolved) {
      unlocatedResolvers++
      resolverCountries.push(null)
      continue
    }

    locatedResolvers++
    resolverCountries.push(resolved.code)

    let region = regionMap.get(resolved.code)
    if (!region) {
      region = {
        country: resolved.code,
        at: resolved.at,
        order: regionMap.size + 1,
        hasResolver: false,
        hasObserver: false,
        hasUnknown: false,
        totalCount: 0,
        resolvers: [],
      }
      regionMap.set(resolved.code, region)
    }

    if (resolver.role === 'resolver') region.hasResolver = true
    else if (resolver.role === 'observer') region.hasObserver = true
    else region.hasUnknown = true

    region.totalCount += resolver.count
    region.resolvers.push({
      ip: resolver.ip,
      operator: resolver.operator,
      org: resolver.org ?? fallbackInfo?.organization ?? null,
      asn: resolver.asn ?? fallbackInfo?.asn ?? null,
      ecs: resolver.ecs,
      role: resolver.role,
      count: resolver.count,
    })
  }

  const regions: DnsExitRegionNode[] = [...regionMap.values()]
    .map((region) => ({
      country: region.country,
      at: region.at,
      order: region.order,
      hasResolver: region.hasResolver,
      hasObserver: region.hasObserver,
      hasUnknown: region.hasUnknown,
      observerOnly: !region.hasResolver && !region.hasUnknown && region.hasObserver,
      totalCount: region.totalCount,
      resolvers: [...region.resolvers].sort(
        (a, b) => ROLE_RANK[a.role] - ROLE_RANK[b.role] || b.count - a.count,
      ),
    }))
    .sort(
      (a, b) =>
        regionPriority(a) - regionPriority(b) ||
        b.totalCount - a.totalCount ||
        a.order - b.order,
    )

  return {
    regions,
    resolverCountries,
    focusCenter: optimalCenter(regions.map((region) => region.at)),
    locatedResolvers,
    unlocatedResolvers,
    pendingLookups,
    totalResolvers: resolvers.length,
    hasResolver: regions.some((region) => region.hasResolver),
    hasObserver: regions.some((region) => region.observerOnly),
    hasUnknown: regions.some((region) => !region.hasResolver && region.hasUnknown),
  }
}

/** Asynchronously fills missing or unmatched online regions with local offline GeoIP lookups to build the DNS egress flat map model. */
export function useDnsExitMap(
  resolvers: DnsExitResolver[],
  lookup?: (ip: string) => Promise<IpInfo | null>,
) {
  const geoSupported = Boolean(lookup) || canLoadIpInfo()
  const [ipInfos, setIpInfos] = useState<Map<string, IpInfo | null>>(() => new Map())
  const pending = useRef(new Set<string>())
  const mounted = useRef(true)
  const resolveIp = lookup ?? loadIpInfo

  useEffect(() => {
    const alive = mounted
    alive.current = true
    return () => {
      alive.current = false
    }
  }, [])

  useEffect(() => {
    if (!geoSupported) return
    const missingIps = new Set<string>()
    for (const resolver of resolvers) {
      if (!validCountry(resolver.country) && isIpAddress(resolver.ip)) {
        missingIps.add(resolver.ip)
      }
    }
    for (const ip of missingIps) {
      if (ipInfos.has(ip) || pending.current.has(ip)) continue
      pending.current.add(ip)
      void resolveIp(ip)
        .catch(() => null)
        .then((info) => {
          pending.current.delete(ip)
          if (!mounted.current) return
          setIpInfos((current) => {
            if (current.has(ip)) return current
            return new Map(current).set(ip, info)
          })
        })
    }
  }, [resolvers, ipInfos, geoSupported, resolveIp])

  const map = useMemo(
    () => buildDnsExitMap(resolvers, ipInfos, geoSupported),
    [resolvers, ipInfos, geoSupported],
  )

  return { map, geoSupported }
}
