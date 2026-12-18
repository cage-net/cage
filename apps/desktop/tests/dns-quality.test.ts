import { expect, test } from 'bun:test'
import { dnsCacheRate, dnsFailureRate, dnsTrendSegments, type DnsQualityPoint } from '../src/lib/dns-quality'

test('treats negative responses as resolved outcomes and excludes unresolved cases from failure rate', () => {
  const stats = { answers: 80, nxDomain: 10, noData: 5, serverErrors: 1, refused: 1, timeouts: 1, transportErrors: 1, invalidResponses: 1 }
  expect(dnsFailureRate(stats)).toBe(0.05)
  expect(dnsFailureRate({ answers: 0, nxDomain: 0, noData: 0, serverErrors: 0, refused: 0, timeouts: 0, transportErrors: 0, invalidResponses: 0 })).toBeNull()
})
test('excludes local answers from cache hit rate and counts restored cache hits alongside memory hits', () => {
  expect(dnsCacheRate({ memoryCache: 30, restoredCache: 10, upstreamQueries: 60 })).toBe(0.4)
  expect(dnsCacheRate({ memoryCache: 0, restoredCache: 0, upstreamQueries: 0 })).toBeNull()
})
test('does not zero-fill missing DNS trend windows or samples without latency', () => {
  const point = (time: number, p95: number | null) => ({ time, p95 }) as DnsQualityPoint
  const segments = dnsTrendSegments([point(0, 10), point(60_000, 20), point(180_000, null), point(240_000, 5), point(360_000, 7)], 60_000, (point) => point.p95)
  expect(segments.map((part) => part.map((point) => point.time))).toEqual([[0, 60_000], [240_000], [360_000]])
})
