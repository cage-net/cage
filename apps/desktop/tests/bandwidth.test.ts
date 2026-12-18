import { expect, test } from 'bun:test'
import { bandwidthMbps, bandwidthUtilization, effectiveCapacity, type BandwidthSnapshot } from '../src/lib/bandwidth'
import type { ProxyNode } from '../src/types'

const snapshot = (): BandwidthSnapshot => ({
  identity: { id: 'a', revision: 'v1', name: 'a', protocol: 'socks5', coreVersion: 'test' },
  upload: { bytesPerSecond: 1e6, observedAt: Date.now(), samples: 3, source: 'passive', confident: true },
  download: { bytesPerSecond: 10e6, observedAt: Date.now(), samples: 1, source: 'speedtest', confident: true },
  uploadSpeed: 2e5, downloadSpeed: 5e6, active: 2, connecting: 1, pending: 0,
})
const proxy = (): ProxyNode => ({ name: 'a', type: 'socks5', server: 'localhost', port: 1080, tags: [] })

test('computes bandwidth utilization from the higher of upload/download and keeps estimates separate from manual config', () => {
  const view = snapshot()
  expect(bandwidthUtilization(proxy(), view)).toBe(0.5)
  expect(effectiveCapacity({ ...proxy(), bandwidth: '160mbps' }, view, 'download')).toBe(20e6)
  expect(effectiveCapacity({ ...proxy(), bandwidth: '160mbps', rateLimit: { upload: 0, download: '64mbps' } }, view, 'download')).toBe(8e6)
  expect(effectiveCapacity({ ...proxy(), rateLimit: { download: 8e6 } }, view, 'download')).toBe(8e6)
  expect(view.download?.bytesPerSecond).toBe(10e6)
})

test('skips utilization with insufficient samples and displays unknown vs. zero rates distinctly', () => {
  const view = snapshot()
  view.download!.confident = false
  expect(bandwidthUtilization(proxy(), view)).toBeNull()
  expect(effectiveCapacity({ ...proxy(), rateLimit: { download: 8e6 } }, view, 'download')).toBe(0)
  expect(bandwidthMbps(null)).toBe('—')
  expect(bandwidthMbps(0)).toBe('0 Mbps')
  expect(bandwidthMbps(12500000)).toBe('100 Mbps')
})
