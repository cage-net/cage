import { expect, test } from 'bun:test'
import { advanceTraffic, emptyTrafficHistory, mergeRates, rateBars } from '../src/lib/traffic'
import type { ConnectionSnapshot } from '../src/types'

const snapshot: ConnectionSnapshot = {
  active: [], closed: [], stats: {
    totalProxiedRequests: 1355, totalDirectRequests: 10, totalBlockedRequests: 2,
    totalUploadBytes: 174_500_000, totalDownloadBytes: 59_400_000,
    activeProxiedConnections: 30, uploadSpeed: 3220, downloadSpeed: 610,
  },
}

test('backfills samples collected while hidden, deduplicates within the same second, and preserves observation gaps', () => {
  const rates = mergeRates(
    [{ time: 1000, upload: 1, download: 2 }, { time: 10_000, upload: 1, download: 2 }],
    [{ time: 10_900, upload: 3, download: 4 }, { time: 12_000, upload: 5, download: 6 }], 12_000,
  )
  expect(rates.map((rate) => rate.time)).toEqual([1000, 10_900, 12_000])
  expect(rates[1].upload).toBe(3)
  const bars = rateBars(rates, rates.length)
  expect(bars.find((bar) => bar.key === 2)?.sample).toBeNull()
})

test('adopts backend rate history on refresh without duplicating samples across repeated reads', () => {
  const time = Date.now() - 1000
  const sampled = { ...snapshot, rateHistory: [{ time, upload: 10, download: 20 }] }
  const first = advanceTraffic(emptyTrafficHistory, sampled, 1000)
  const next = advanceTraffic(first, sampled, 1100)
  expect(next.rates).toEqual(sampled.rateHistory)
})

test('replaces the previous instance history with an empty history after a backend restart', () => {
  const first = advanceTraffic(emptyTrafficHistory, snapshot, 1000)
  expect(first.rates).toHaveLength(1)
  const next = advanceTraffic(first, { ...snapshot, rateHistory: [] }, 2000)
  expect(next.rates).toEqual([])
})
