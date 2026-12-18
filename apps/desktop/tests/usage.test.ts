import { expect, test } from 'bun:test'
import { usageApplications, usageBars, usageRange, usageSummary, type UsageRow, type UsageSnapshot } from '../src/lib/usage'

test('merges routes per stable application identity, sorts by traffic, and preserves unknown apps and unobserved traffic', () => {
  const row = (application: string, route: UsageRow['route'], bytes: number): UsageRow => ({
    application, name: '', identifier: '', route, connections: 1, uploadBytes: bytes, downloadBytes: bytes * 2,
    connected: 0, connectFailed: 0, cancelled: 0, transferErrors: 0,
  })
  const rows = [
    { ...row('id:browser', 'proxy', 10), connected: 1, transferErrors: 1 },
    { ...row('id:browser', 'direct', 5), connected: 1 },
    row('unknown', 'observed', 999),
    { ...row('path:/bin/curl', 'direct', 2), connected: 1 },
    row('id:blocked', 'blocked', 999),
  ]
  const apps = usageApplications(rows)
  expect(apps[0].application).toBe('id:browser')
  expect(apps[0].uploadBytes).toBe(15)
  expect(apps[0].connections).toBe(2)
  expect(apps.find((app) => app.application === 'unknown')?.trafficObserved).toBe(false)
  expect(apps.find((app) => app.application === 'path:/bin/curl')?.path).toBe('/bin/curl')
  expect(usageSummary(rows)).toEqual({
    connections: 5, uploadBytes: 17, downloadBytes: 34,
    connected: 3, connectFailed: 0, cancelled: 0, transferErrors: 1, observed: 1, blocked: 1,
  })
})

test('today range starts at local midnight while week and month use rolling windows', () => {
  const time = new Date(2026, 9, 28, 13, 27).getTime()
  expect(usageRange('today', time).since).toBe(new Date(2026, 9, 28).getTime())
  expect(usageRange('week', time)).toEqual({ since: time - 7 * 86_400_000, until: time })
  expect(usageRange('month', time).since).toBe(time - 30 * 86_400_000)
})

test('trend preserves missing buckets and distinguishes observed zero from absent stats', () => {
  const snapshot = { since: 200, until: 3200, resolutionMs: 1000, history: [{ time: 0, connections: 1, uploadBytes: 0, downloadBytes: 0 }, { time: 2000, connections: 1, uploadBytes: 7, downloadBytes: 12 }] } as UsageSnapshot
  const bars = usageBars(snapshot)
  expect(bars.map((bar) => bar.time)).toEqual([0, 1000, 2000, 3000])
  expect(bars[0].point?.uploadBytes).toBe(0)
  expect(bars[1].point).toBeNull()
  expect(bars[2].point?.downloadBytes).toBe(12)
})
