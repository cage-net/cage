import { expect, test } from 'bun:test'
import { buildProxyStatusBars, STATUS_SLOT_COUNT } from '../src/lib/proxy-status-bars'
import type { LinkCheckPath, LinkCheckSample, LinkCheckSnapshot } from '../src/lib/link-check'
import type { QualitySnapshot } from '../src/lib/quality'
import type { ProxyNode } from '../src/types'

const proxy = (overrides: Partial<ProxyNode> = {}): ProxyNode => ({
  id: 'node-1',
  name: 'Hong Kong Node',
  type: 'socks5',
  server: '127.0.0.1',
  port: 1080,
  tags: [],
  ...overrides,
} as ProxyNode)

const linkSample = (time: number, latencyMs: number | null, opts: Partial<LinkCheckSample> = {}): LinkCheckSample => ({
  time,
  latencyMs,
  error: latencyMs === null ? 'Check timed out' : null,
  event: null,
  failures: latencyMs === null ? 1 : 0,
  successes: latencyMs !== null ? 1 : 0,
  unhealthy: false,
  networkUnavailable: false,
  ...opts,
})

const linkSnapshot = (paths: LinkCheckPath[]): LinkCheckSnapshot => ({
  settings: {
    enabled: true,
    intervalSeconds: 60,
    url: 'https://www.gstatic.com/generate_204',
    expectedStatus: 204,
    paths: paths.map((p) => p.id),
  },
  running: false,
  paused: false,
  storageError: null,
  paths,
  history: [],
  truncated: false,
  since: 0,
  until: 86_400_000,
})

const qualitySnapshot = (overrides: Partial<QualitySnapshot> = {}): QualitySnapshot => ({
  live: [],
  current: [],
  since: 0,
  until: 24 * 3_600_000 + 15 * 60_000,
  resolutionMs: 3_600_000,
  persistedAt: null,
  mode: 'persistent',
  storageError: null,
  dropped: 0,
  interrupted: false,
  availableSince: 0,
  truncated: false,
  rows: [],
  totals: [],
  history: [],
  segments: [],
  failures: [],
  proxyBuckets: [],
  ...overrides,
})

test('right-aligns the latest 24 active link-check samples and maps ok, degraded, failed, and unavailable states', () => {
  const recent: LinkCheckSample[] = [
    linkSample(1000, 120),
    linkSample(2000, 1200),
    linkSample(3000, null, { error: 'Connection failed' }),
    linkSample(4000, null, { error: 'Network unavailable', networkUnavailable: true }),
  ]
  const links = linkSnapshot([{
    id: 'node-1',
    name: 'Hong Kong Node',
    revision: 'r1',
    coreVersion: '1',
    selected: true,
    state: 'available',
    latest: recent[3],
    count: 4,
    succeeded: 2,
    recent,
  }])
  const bars = buildProxyStatusBars(proxy(), links, qualitySnapshot())

  expect(bars.source).toBe('linkCheck')
  expect(bars.slots).toHaveLength(STATUS_SLOT_COUNT)
  expect(bars.slots.slice(0, STATUS_SLOT_COUNT - 4).every((slot) => slot.state === 'empty')).toBe(true)
  expect(bars.slots.slice(-4).map((slot) => slot.state)).toEqual(['ok', 'degraded', 'failed', 'unavailable'])
})

test('falls back to 24-hour observed connection quality buckets when no active link-check history exists', () => {
  const endHour = 24 * 3_600_000
  const quality = qualitySnapshot({
    until: endHour + 10 * 60_000,
    proxyBuckets: [{
      proxyId: 'node-1',
      points: [
        { time: endHour - 3 * 3_600_000, connected: 12, connectFailed: 0, connectTimeouts: 0, transferErrors: 0, connectP50: 1, nodeRttMeanMs: 196.3, gaps: 0 },
        { time: endHour - 2 * 3_600_000, connected: 9, connectFailed: 1, connectTimeouts: 0, transferErrors: 0, connectP50: 1, gaps: 0 },
        { time: endHour - 1 * 3_600_000, connected: 1, connectFailed: 3, connectTimeouts: 2, transferErrors: 0, connectP50: 400, gaps: 0 },
        { time: endHour, connected: 5, connectFailed: 0, connectTimeouts: 0, transferErrors: 0, connectP50: 1300, gaps: 0 },
      ],
    }],
  })
  const bars = buildProxyStatusBars(proxy(), linkSnapshot([]), quality)

  expect(bars.source).toBe('quality')
  expect(bars.slots).toHaveLength(STATUS_SLOT_COUNT)
  expect(bars.slots.slice(0, STATUS_SLOT_COUNT - 4).every((slot) => slot.state === 'empty')).toBe(true)
  expect(bars.slots.slice(-4).map((slot) => slot.state)).toEqual(['ok', 'degraded', 'failed', 'degraded'])
  expect(bars.slots.at(-4)?.tooltip).toContain('196 ms')
  expect(bars.slots.at(-3)?.tooltip).toContain('9/10')
  expect(bars.slots.slice(-4).every((slot) => !slot.tooltip.includes('1 ms'))).toBe(true)
})

test('prefers active link checks when both sources exist and returns 24 empty slots when neither has data', () => {
  const endHour = 24 * 3_600_000
  const quality = qualitySnapshot({
    until: endHour,
    proxyBuckets: [{
      proxyId: 'node-1',
      points: [{ time: endHour, connected: 10, connectFailed: 0, connectTimeouts: 0, transferErrors: 0, connectP50: 80, gaps: 0 }],
    }],
  })
  const links = linkSnapshot([{
    id: 'node-1',
    name: 'Hong Kong Node',
    revision: 'r1',
    coreVersion: '1',
    selected: true,
    state: 'available',
    latest: linkSample(endHour, 90),
    count: 1,
    succeeded: 1,
    recent: [linkSample(endHour, 90)],
  }])

  expect(buildProxyStatusBars(proxy(), links, quality).source).toBe('linkCheck')
  const emptyBars = buildProxyStatusBars(proxy({ id: 'other', name: 'Other' }), links, quality)
  expect(emptyBars.source).toBe('none')
  expect(emptyBars.slots).toHaveLength(STATUS_SLOT_COUNT)
  expect(emptyBars.slots.every((slot) => slot.state === 'empty')).toBe(true)
})
