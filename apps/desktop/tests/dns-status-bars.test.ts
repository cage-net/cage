import { expect, test } from 'bun:test'
import { buildDnsStatus, isDnsLookupStatusOk, parseDnsLookupAnswer } from '../src/lib/dns-status-bars'
import type { DnsQualitySnapshot } from '../src/lib/dns-quality'

const HOUR_MS = 3_600_000

const emptySnapshot = (until: number): DnsQualitySnapshot => ({
  since: until - 24 * HOUR_MS,
  until,
  resolutionMs: HOUR_MS,
  availableSince: null,
  persistedAt: null,
  mode: 'persistent',
  storageError: null,
  dropped: 0,
  interrupted: false,
  truncated: false,
  summary: {
    queries: {
      count: 0, answers: 0, nxDomain: 0, noData: 0, serverErrors: 0, refused: 0,
      timeouts: 0, transportErrors: 0, invalidResponses: 0, cancelled: 0,
      networkUnavailable: 0, overloaded: 0, latencyCount: 0, latencyBins: [], maxMs: 0,
    },
    attempts: {
      count: 0, answers: 0, nxDomain: 0, noData: 0, serverErrors: 0, refused: 0,
      timeouts: 0, transportErrors: 0, invalidResponses: 0, cancelled: 0,
      networkUnavailable: 0, overloaded: 0, latencyCount: 0, latencyBins: [], maxMs: 0,
    },
    memoryCache: 0,
    restoredCache: 0,
    upstreamQueries: 0,
    local: 0,
    admission: 0,
  },
  rows: [],
  history: [],
})

test('buildDnsStatus maps 24-hour passive buckets to status bars and latency', () => {
  const endHour = 1_700_000_400_000 - (1_700_000_400_000 % HOUR_MS)
  const snapshot = emptySnapshot(endHour + HOUR_MS)
  snapshot.resolverBuckets = [
    {
      resolverId: 'r1',
      name: 'Cloudflare',
      protocol: 'doh',
      points: [
        { time: endHour - 2 * HOUR_MS, succeeded: 10, failed: 0, timeouts: 0, p50: 42 },
        { time: endHour - HOUR_MS, succeeded: 3, failed: 1, timeouts: 0, p50: 85 },
        { time: endHour, succeeded: 0, failed: 4, timeouts: 4, p50: null },
      ],
    },
  ]

  const result = buildDnsStatus({ name: 'Cloudflare', type: 'doh' }, snapshot)
  expect(result.bars.slots).toHaveLength(24)
  expect(result.bars.slots.at(-3)?.state).toBe('ok')
  expect(result.bars.slots.at(-2)?.state).toBe('degraded')
  expect(result.bars.slots.at(-1)?.state).toBe('failed')
  expect(result.tone).toBe('failed')
})

test('buildDnsStatus displays millisecond latency and matching tone when the latest slot is healthy', () => {
  const endHour = 1_700_000_400_000 - (1_700_000_400_000 % HOUR_MS)
  const snapshot = emptySnapshot(endHour + HOUR_MS)
  snapshot.resolverBuckets = [
    {
      resolverId: 'r2',
      name: 'Local',
      protocol: 'udp',
      points: [{ time: endHour, succeeded: 5, failed: 0, timeouts: 0, p50: 27.6 }],
    },
  ]

  const result = buildDnsStatus({ name: 'local', type: 'udp' }, snapshot)
  expect(result.label).toBe('28 ms')
  expect(result.tone).toBe('ok')
  expect(result.bars.slots.at(-1)?.state).toBe('ok')
})

test('parseDnsLookupAnswer parses query header, status, and answer records', () => {
  const parsed = parseDnsLookupAnswer(
    'Query: example.com. A\nStatus: No Error\nexample.com. 60 IN A 93.184.216.34\n',
  )
  expect(parsed).toEqual({
    query: 'example.com. A',
    status: 'No Error',
    truncated: false,
    empty: false,
    records: ['example.com. 60 IN A 93.184.216.34'],
  })
})

test('isDnsLookupStatusOk treats No Error and NoError as healthy', () => {
  expect(isDnsLookupStatusOk('No Error')).toBe(true)
  expect(isDnsLookupStatusOk('NoError')).toBe(true)
  expect(isDnsLookupStatusOk('Non-Existent Domain')).toBe(false)
  expect(isDnsLookupStatusOk('Server Failure')).toBe(false)
  expect(isDnsLookupStatusOk(null)).toBe(false)
})
