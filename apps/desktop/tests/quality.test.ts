import { expect, test } from 'bun:test'
import {
  connectFailureRate,
  histogramPercentile,
  packetLossRate,
  qualityRowHealth,
  rttJitter,
  summarizeQualityRows,
  transferErrorRate,
  trendSegments,
  type Histogram,
  type QualityPoint,
  type QualityRow,
} from '../src/lib/quality'
import { parseSettings, toEngineConfig } from '../src/lib/settings'

function makeHistogram(binIndex: number, count: number, maxMs: number): Histogram {
  const bins = new Array<number>(32).fill(0)
  bins[binIndex] = count
  return { bins, count, sumMs: count * maxMs, maxMs }
}

test('connect failure rate uses only decided outcomes and returns null without samples', () => {
  expect(connectFailureRate({ connected: 0, connectFailed: 0 })).toBeNull()
  expect(connectFailureRate({ connected: 90, connectFailed: 10 })).toBe(0.1)
})

test('merged histogram percentiles and summary metrics are computed accurately', () => {
  const fast = makeHistogram(8, 80, 38) // bound 40ms
  const slow = makeHistogram(12, 20, 195) // bound 200ms
  expect(histogramPercentile([fast, slow], 0.5)).toBe(40)
  expect(histogramPercentile([fast, slow], 0.95)).toBe(195)
  expect(histogramPercentile([], 0.5)).toBeNull()

  const row = (id: string, connect: Histogram, connected: number, failed: number, peakDownload10s: number) =>
    ({
      key: { identity: { id, revision: 'r1', name: id, protocol: 'vless', coreVersion: '0.1' }, transport: 'TCP' },
      connectP50: histogramPercentile([connect], 0.5),
      connectP95: histogramPercentile([connect], 0.95),
      freshConnectP50: null,
      reusedConnectP50: null,
      firstDownstreamP50: null,
      firstDownstreamP95: null,
      stats: {
        connected,
        connectFailed: failed,
        connectTimeouts: failed,
        transferErrors: 0,
        uploadBytes: 100,
        downloadBytes: 500,
        peakDownload10s,
        connect,
      },
    }) as QualityRow

  const summary = summarizeQualityRows([row('a', fast, 80, 1, 1000), row('b', slow, 20, 4, 2500)])
  expect(summary.connectP50).toBe(40)
  expect(summary.connectP95).toBe(195)
  expect(summary.connected).toBe(100)
  expect(summary.connectFailed).toBe(5)
  expect(summary.peakDownload10s).toBe(2500)
  expect(summary.peakRow?.key.identity.id).toBe('b')
})

test('node health grades distinguish latency, packet loss, and failure rate', () => {
  expect(qualityRowHealth({ connectP50: 40, stats: { connected: 100, connectFailed: 0, transferErrors: 0 } as QualityRow['stats'] })).toBe('good')
  expect(qualityRowHealth({ connectP50: 110, stats: { connected: 100, connectFailed: 0, transferErrors: 0 } as QualityRow['stats'] })).toBe('warn')
  expect(qualityRowHealth({ connectP50: 40, stats: { connected: 97, connectFailed: 3, transferErrors: 0 } as QualityRow['stats'] })).toBe('warn')
  expect(qualityRowHealth({ connectP50: 40, stats: { connected: 100, connectFailed: 0, transferErrors: 0, txPackets: 1000, txRetransmits: 20 } as QualityRow['stats'] })).toBe('warn')
  expect(qualityRowHealth({ connectP50: 40, stats: { connected: 100, connectFailed: 0, transferErrors: 0, txPackets: 1000, txRetransmits: 60 } as QualityRow['stats'] })).toBe('bad')
  expect(qualityRowHealth({ connectP50: 40, stats: { connected: 100, connectFailed: 0, transferErrors: 6 } as QualityRow['stats'] })).toBe('bad')
  expect(qualityRowHealth({ connectP50: 200, stats: { connected: 100, connectFailed: 0, transferErrors: 0 } as QualityRow['stats'] })).toBe('bad')
  expect(qualityRowHealth({ connectP50: 40, stats: { connected: 90, connectFailed: 10, transferErrors: 0 } as QualityRow['stats'] })).toBe('bad')
})

test('packet loss rate, transfer error rate, and jitter return null without samples', () => {
  expect(packetLossRate({ txPackets: 0, txRetransmits: 0 })).toBeNull()
  expect(packetLossRate({ txPackets: 200, txRetransmits: 5 })).toBe(0.025)
  expect(transferErrorRate({ connected: 0, transferErrors: 0 })).toBeNull()
  expect(transferErrorRate({ connected: 100, transferErrors: 4 })).toBe(0.04)
  expect(rttJitter(30, 85)).toBe(55)
  expect(rttJitter(30, null)).toBeNull()
})

test('historical trends break across missing windows and observation gaps without zero-filling', () => {
  const point = (time: number, value: number | null, gaps = 0) => ({ time, connectP95: value, stats: { gaps } }) as QualityPoint
  const points = [point(0, 100), point(60_000, 120), point(180_000, 90), point(240_000, null), point(300_000, 70), point(360_000, 80, 1), point(420_000, 100)]
  expect(trendSegments(points, 60_000, (point) => point.connectP95).map((part) => part.map((point) => point.time)))
    .toEqual([[0, 60_000], [180_000], [300_000], [420_000]])
})

test('config import, normalization, and save preserve stable proxy IDs', () => {
  const config = { proxies: [{ id: 'stable-node', name: 'Node', type: 'socks5', server: 'localhost', port: 1080 }], rules: [] }
  const saved = toEngineConfig(parseSettings(config))
  expect(saved.proxies[0].id).toBe('stable-node')
  const renamed = parseSettings({ ...saved, proxies: saved.proxies.map((proxy) => ({ ...proxy, name: 'New Name' })) })
  expect(toEngineConfig(renamed).proxies[0].id).toBe('stable-node')
})
