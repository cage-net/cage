import { expect, test } from 'bun:test'
import type { Connection } from '../src/types'
import { DIRECT_NAME, buildRouteMap, type RouteSpeed } from '../src/lib/route-map'

const conn = (
  id: string,
  overrides: Partial<Connection>,
): Connection => ({
  id,
  instanceId: 'test',
  runtimeName: 'test',
  backend: 'macosFlow',
  capabilities: { canClose: true, traffic: true, lifecycle: true },
  transport: 'TCP',
  startTime: 1000,
  duration: 1,
  appName: 'Google Chrome',
  appIdentifier: 'com.google.Chrome',
  appPath: '/Applications/Google Chrome.app',
  targetHost: '1.1.1.1',
  targetPort: 443,
  route: 'Proxy',
  outboundName: 'US_02_QUIC',
  status: 'active',
  statusText: 'Active',
  uploadBytes: 100,
  downloadBytes: 900,
  ...overrides,
})

test('aggregates routes, target regions, and active apps while excluding blocked flows and counting unlocated connections', () => {
  const active: Connection[] = [
    conn('1', { targetHost: '142.250.66.78', outboundName: 'US_02_QUIC', uploadBytes: 1000, downloadBytes: 9000 }),
    conn('2', { targetHost: '142.250.66.79', outboundName: 'US_02_QUIC', uploadBytes: 500, downloadBytes: 1500 }),
    conn('3', {
      targetHost: '17.253.144.10',
      route: 'Direct',
      outboundName: undefined,
      appName: 'Safari',
      appIdentifier: 'com.apple.Safari',
      uploadBytes: 200,
      downloadBytes: 800,
    }),
    conn('4', {
      targetHost: '10.0.0.1',
      outboundName: 'US_02_QUIC',
      appName: 'curl',
      appIdentifier: '/usr/bin/curl',
      uploadBytes: 50,
      downloadBytes: 150,
    }),
    conn('5', {
      targetHost: '0.0.0.0',
      route: 'Blocked',
      outboundName: undefined,
      uploadBytes: 999,
      downloadBytes: 999,
    }),
  ]

  const countries = new Map<string, string | null>([
    ['142.250.66.78', 'US'],
    ['142.250.66.79', 'US'],
    ['17.253.144.10', 'CN'],
    ['10.0.0.1', null],
  ])

  const speeds = new Map<string, RouteSpeed>([
    ['1', { upload: 100, download: 2000, total: 2100 }],
    ['3', { upload: 50, download: 500, total: 550 }],
    ['4', { upload: 10, download: 90, total: 100 }],
  ])

  const nodeCountry = (name: string) => (name === 'US_02_QUIC' ? 'US' : undefined)
  const map = buildRouteMap(active, countries, speeds, nodeCountry)

  expect(map.connections).toBe(4)
  expect(map.proxiedConnections).toBe(3)
  expect(map.directConnections).toBe(1)
  expect(map.unlocated).toBe(1)
  expect(map.uploadSpeed).toBe(160)
  expect(map.downloadSpeed).toBe(2590)
  expect(map.speed).toBe(2750)
  expect(map.bytes).toBe(13_200)

  expect(map.outbounds).toHaveLength(1)
  expect(map.outbounds[0].name).toBe('US_02_QUIC')
  expect(map.outbounds[0].country).toBe('US')
  expect(map.outbounds[0].connections).toBe(2)
  expect(map.outbounds[0].bytes).toBe(12_000)
  expect(map.outbounds[0].apps).toEqual(['com.google.Chrome'])
  expect(map.outbounds[0].flows[0].country).toBe('US')

  expect(map.direct?.name).toBe(DIRECT_NAME)
  expect(map.direct?.connections).toBe(1)

  expect(map.regions.map((r) => [r.country, r.connections])).toEqual([
    ['US', 2],
    ['CN', 1],
  ])
  expect(map.regions[0].outbounds[0].name).toBe('US_02_QUIC')

  expect(map.apps.map((a) => [a.name, a.connections, a.located])).toEqual([
    ['Google Chrome', 2, 2],
    ['Safari', 1, 1],
    ['curl', 1, 0],
  ])
  expect(map.apps[0].countries).toEqual(['US'])
  expect(map.apps[2].outbounds).toEqual(['US_02_QUIC'])
})

test('groups by connection route kind, distinguishing a proxy named Direct from the built-in Direct route', () => {
  const active = [
    conn('proxy', { routeKind: 'proxy', route: 'Proxied', outboundName: 'Direct' }),
    conn('direct', { routeKind: 'direct', route: 'Direct', outboundName: undefined }),
    conn('blocked', { routeKind: 'blocked', route: 'Blocked' }),
  ]
  const map = buildRouteMap(active, new Map([['1.1.1.1', 'AU']]), new Map(), () => 'JP')

  expect(map.connections).toBe(2)
  expect(map.outbounds[0]).toMatchObject({ name: 'Direct', direct: false, country: 'JP', connections: 1 })
  expect(map.direct).toMatchObject({ name: 'Direct', direct: true, connections: 1 })
  expect(new Set(map.regions[0].outbounds.map((item) => item.key)).size).toBe(2)
})
