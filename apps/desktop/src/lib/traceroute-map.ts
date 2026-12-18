import { useEffect, useMemo, useRef, useState } from 'react'
import { canLoadIpInfo, isIpAddress, loadIpInfo, type IpInfo } from './ip-info'
import type { DiagnosticHop } from './network-diagnostics'
import { countryCenter, optimalCenter, type LngLat } from './route-map'

export { optimalCenter }

export type TracerouteIpDetail = {
  ip: string
  rtts: number[]
  upperBound: boolean
  notes: string[]
  asn: number | null
  organization: string | null
  network: string | null
}

export type TracerouteRegionNode = {
  country: string
  at: LngLat
  order: number
  confirmedTtls: number[]
  candidateTtls: number[]
  ttls: number[]
  reached: boolean
  candidateOnly: boolean
  ips: TracerouteIpDetail[]
}

export type TracerouteSegment = {
  key: string
  from: string
  to: string
  fromAt: LngLat
  toAt: LngLat
  dashed: boolean
  curveSign: 1 | -1
  transitions: { fromTtl: number; toTtl: number; dashed: boolean }[]
  ttls: number[]
}

export type TracerouteMapModel = {
  regions: TracerouteRegionNode[]
  segments: TracerouteSegment[]
  hopRegions: Map<number, string[]>
  focusCenter: LngLat | null
  locatedHops: number
  lanHops: number
  unknownHops: number
  timeoutHops: number
  pendingLookups: number
  totalHops: number
  hasReached: boolean
  hasCandidate: boolean
  hasGap: boolean
}

/** Formats a set of hop numbers into compact range notation, e.g. `#3–5, #7`. */
export function formatHopRanges(ttls: number[]): string {
  const unique = [...new Set(ttls)].sort((a, b) => a - b)
  if (unique.length === 0) return ''
  const parts: string[] = []
  let start = unique[0]
  let end = unique[0]
  for (let index = 1; index < unique.length; index++) {
    const value = unique[index]
    if (value === end + 1) {
      end = value
    } else {
      parts.push(start === end ? `#${start}` : `#${start}–${end}`)
      start = value
      end = value
    }
  }
  parts.push(start === end ? `#${start}` : `#${start}–${end}`)
  return parts.join(', ')
}

/** Aggregates per-hop probe results and local geo info into a flat map model without fabricating coordinates for missing hops, private IPs, or the origin. */
export function buildTracerouteMap(
  hops: DiagnosticHop[],
  ipInfos: Map<string, IpInfo | null>,
  selectedIp?: string | null,
): TracerouteMapModel {
  const sortedHops = [...hops].sort((a, b) => a.ttl - b.ttl)
  const regionMap = new Map<
    string,
    {
      country: string
      at: LngLat
      order: number
      confirmedTtls: number[]
      candidateTtls: number[]
      reached: boolean
      ips: Map<string, TracerouteIpDetail>
    }
  >()
  const hopRegions = new Map<number, string[]>()
  const edgeMap = new Map<
    string,
    {
      from: string
      to: string
      fromAt: LngLat
      toAt: LngLat
      dashed: boolean
      order: number
      transitions: { fromTtl: number; toTtl: number; dashed: boolean }[]
      ttls: Set<number>
    }
  >()

  let locatedHops = 0
  let lanHops = 0
  let unknownHops = 0
  let timeoutHops = 0
  let pendingLookups = 0
  let prevCountry: string | null = null
  let prevTtl: number | null = null
  let hasGap = false

  const ensureRegion = (country: string, at: LngLat) => {
    let region = regionMap.get(country)
    if (!region) {
      region = {
        country,
        at,
        order: regionMap.size + 1,
        confirmedTtls: [],
        candidateTtls: [],
        reached: false,
        ips: new Map(),
      }
      regionMap.set(country, region)
    }
    return region
  }

  for (const hop of sortedHops) {
    if (prevTtl !== null && hop.ttl > prevTtl + 1) {
      hasGap = true
    }

    const byIp = new Map<string, { rtts: number[]; upperBound: boolean; notes: string[] }>()
    for (const probe of hop.probes) {
      if (!probe.ip) continue
      let entry = byIp.get(probe.ip)
      if (!entry) {
        entry = { rtts: [], upperBound: false, notes: [] }
        byIp.set(probe.ip, entry)
      }
      if (probe.rttMs !== null) entry.rtts.push(probe.rttMs)
      if (probe.upperBound) entry.upperBound = true
      if (probe.note && !entry.notes.includes(probe.note)) entry.notes.push(probe.note)
    }

    if (byIp.size === 0) {
      timeoutHops++
      if (prevCountry !== null) hasGap = true
      continue
    }

    let sawLan = false
    let sawUnknown = false
    let sawPending = false
    const locatedCountries: string[] = []
    const countryIpsInHop = new Map<string, string[]>()

    for (const [ip, probeData] of byIp) {
      if (!ipInfos.has(ip)) {
        pendingLookups++
        sawPending = true
        continue
      }
      const info = ipInfos.get(ip) ?? null
      if (info?.lan) {
        sawLan = true
        continue
      }
      const code = info?.country?.trim().toUpperCase() || null
      const at = code ? countryCenter(code) : undefined
      if (!code || !at) {
        sawUnknown = true
        continue
      }
      if (!locatedCountries.includes(code)) locatedCountries.push(code)
      countryIpsInHop.set(code, [...(countryIpsInHop.get(code) ?? []), ip])

      const region = ensureRegion(code, at)
      let detail = region.ips.get(ip)
      if (!detail) {
        detail = {
          ip,
          rtts: [],
          upperBound: false,
          notes: [],
          asn: info?.asn ?? null,
          organization: info?.organization ?? null,
          network: info?.network ?? null,
        }
        region.ips.set(ip, detail)
      }
      detail.rtts.push(...probeData.rtts)
      if (probeData.upperBound) detail.upperBound = true
      for (const note of probeData.notes) {
        if (!detail.notes.includes(note)) detail.notes.push(note)
      }
    }

    if (locatedCountries.length === 0) {
      if (sawLan && !sawUnknown && !sawPending) lanHops++
      else unknownHops++
      if (prevCountry !== null) hasGap = true
      continue
    }

    locatedHops++
    hopRegions.set(hop.ttl, locatedCountries)

    if (locatedCountries.length === 1) {
      const country = locatedCountries[0]
      const region = regionMap.get(country)!
      if (!region.confirmedTtls.includes(hop.ttl)) region.confirmedTtls.push(hop.ttl)
      if (hop.reached && (!selectedIp || countryIpsInHop.get(country)?.includes(selectedIp))) {
        region.reached = true
      }

      if (prevCountry !== null && prevCountry !== country) {
        const edgeKey = `${prevCountry}->${country}`
        const fromAt = regionMap.get(prevCountry)!.at
        const toAt = region.at
        const existing = edgeMap.get(edgeKey)
        const transition = { fromTtl: prevTtl!, toTtl: hop.ttl, dashed: hasGap }
        if (existing) {
          existing.dashed = existing.dashed && hasGap
          existing.transitions.push(transition)
          existing.ttls.add(prevTtl!)
          existing.ttls.add(hop.ttl)
        } else {
          edgeMap.set(edgeKey, {
            from: prevCountry,
            to: country,
            fromAt,
            toAt,
            dashed: hasGap,
            order: edgeMap.size,
            transitions: [transition],
            ttls: new Set([prevTtl!, hop.ttl]),
          })
        }
      }
      prevCountry = country
      prevTtl = hop.ttl
      hasGap = false
    } else {
      // When a single TTL receives responses from multiple regions, mark candidate nodes only without chaining them or guessing branch relationships.
      for (const country of locatedCountries) {
        const region = regionMap.get(country)!
        if (!region.candidateTtls.includes(hop.ttl)) region.candidateTtls.push(hop.ttl)
        if (hop.reached && selectedIp && countryIpsInHop.get(country)?.includes(selectedIp)) {
          region.reached = true
        }
      }
      if (prevCountry !== null) hasGap = true
    }
  }

  const regions: TracerouteRegionNode[] = [...regionMap.values()]
    .map((region) => {
      const ttls = [...new Set([...region.confirmedTtls, ...region.candidateTtls])].sort((a, b) => a - b)
      return {
        country: region.country,
        at: region.at,
        order: region.order,
        confirmedTtls: region.confirmedTtls,
        candidateTtls: region.candidateTtls,
        ttls,
        reached: region.reached,
        candidateOnly: region.confirmedTtls.length === 0 && region.candidateTtls.length > 0,
        ips: [...region.ips.values()],
      }
    })
    .sort((a, b) => a.order - b.order)

  const segments: TracerouteSegment[] = [...edgeMap.values()].map((edge) => {
    const reverse = edgeMap.get(`${edge.to}->${edge.from}`)
    const curveSign: 1 | -1 = reverse && reverse.order < edge.order ? -1 : 1
    return {
      key: `${edge.from}->${edge.to}`,
      from: edge.from,
      to: edge.to,
      fromAt: edge.fromAt,
      toAt: edge.toAt,
      dashed: edge.dashed,
      curveSign,
      transitions: edge.transitions,
      ttls: [...edge.ttls].sort((a, b) => a - b),
    }
  })

  return {
    regions,
    segments,
    hopRegions,
    focusCenter: optimalCenter(regions.map((region) => region.at)),
    locatedHops,
    lanHops,
    unknownHops,
    timeoutHops,
    pendingLookups,
    totalHops: sortedHops.length,
    hasReached: regions.some((region) => region.reached),
    hasCandidate: regions.some((region) => region.candidateOnly),
    hasGap: segments.some((segment) => segment.dashed),
  }
}

/** Asynchronously resolves offline country and ASN metadata for hop IPs, reusing the shared cache to build the flat map model. */
export function useTracerouteMap(
  hops: DiagnosticHop[],
  selectedIp?: string | null,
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
    const ips = new Set<string>()
    for (const hop of hops) {
      for (const probe of hop.probes) {
        if (probe.ip && isIpAddress(probe.ip)) ips.add(probe.ip)
      }
    }
    for (const ip of ips) {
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
  }, [hops, ipInfos, geoSupported, resolveIp])

  const map = useMemo(() => buildTracerouteMap(hops, ipInfos, selectedIp), [hops, ipInfos, selectedIp])

  return { map, geoSupported }
}
