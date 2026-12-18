import { expect, test } from 'bun:test'
import { overviewUsageBars, usageBars, usageRange, usageTrendSnapshot, USAGE_HOUR, USAGE_QUARTER_HOUR, type UsageSnapshot } from '../src/lib/usage'

test('preserves hourly granularity for today trends from legacy backends and leaves future hours empty', () => {
  const time = new Date(2026, 9, 30, 1, 22).getTime()
  const range = usageRange('today', time)
  const snapshot = {
    ...range, resolutionMs: 3_600_000,
    history: [{ time: range.since, uploadBytes: 10, downloadBytes: 20 }],
    routes: [
      { time: range.since, route: 'proxy', uploadBytes: 10, downloadBytes: 20 },
      { time: range.since, route: 'direct', uploadBytes: 3, downloadBytes: 12 },
      { time: range.since + 3_600_000, route: 'observed', uploadBytes: 99, downloadBytes: 99 },
    ],
  } as UsageSnapshot
  const trend = usageTrendSnapshot(snapshot, 'today')
  expect(trend.since).toBe(new Date(2026, 9, 30).getTime())
  expect(trend.until).toBe(new Date(2026, 9, 31).getTime())
  expect(snapshot.until).toBe(time)
  const bars = usageBars(trend)
  expect(bars).toHaveLength(24)
  expect(bars[0].point?.downloadBytes).toBe(20)
  expect(bars.slice(2).every((bar) => bar.point === null)).toBe(true)
  const overview = overviewUsageBars(trend)
  expect(overview.daily).toBe(false)
  expect(overview.bars).toHaveLength(24)
  expect(overview.bars[0].point).toEqual({ uploadBytes: 13, downloadBytes: 32 })
  expect(overview.bars[1].point).toEqual({ uploadBytes: 0, downloadBytes: 0 })
  expect(overview.bars.slice(2).every((bar) => bar.point === null)).toBe(true)
})

test('shows full-day 15-minute buckets in today overview and leaves future slots empty', () => {
  const range = usageRange('today', new Date(2026, 9, 30, 0, 18).getTime())
  const resolutionMs = USAGE_QUARTER_HOUR
  const routes = [
    { time: range.since, route: 'proxy', uploadBytes: 3, downloadBytes: 0 },
    { time: range.since + resolutionMs, route: 'direct', uploadBytes: 0, downloadBytes: 20 },
  ] as UsageSnapshot['routes']
  const trend = usageTrendSnapshot({ ...range, resolutionMs, routes }, 'today')
  const { bars } = overviewUsageBars(trend)
  expect(bars).toHaveLength(96)
  expect(bars.slice(0, 2)).toEqual([
    { time: range.since, point: { uploadBytes: 3, downloadBytes: 0 } },
    { time: range.since + resolutionMs, point: { uploadBytes: 0, downloadBytes: 20 } },
  ])
  expect(bars.slice(2).every((bar) => bar.point === null)).toBe(true)
  expect(bars.at(-1)?.time).toBe(trend.until - resolutionMs)
})

test('accumulates upload and download bytes per local date for 7-day and 30-day windows', () => {
  const time = new Date(2026, 9, 30, 12).getTime()
  const yesterday = new Date(2026, 9, 29).getTime()
  const today = new Date(2026, 9, 30).getTime()
  const routes = [
    { time: yesterday, route: 'proxy', uploadBytes: 0, downloadBytes: 20 },
    { time: yesterday + 3_600_000, route: 'direct', uploadBytes: 3, downloadBytes: 12 },
    { time: today, route: 'proxy', uploadBytes: 8, downloadBytes: 0 },
  ] as UsageSnapshot['routes']
  for (const period of ['week', 'month'] as const) {
    const overview = overviewUsageBars({ ...usageRange(period, time), resolutionMs: USAGE_HOUR, routes })
    expect(overview.daily).toBe(true)
    expect(overview.bars.slice(-2)).toEqual([
      { time: yesterday, point: { uploadBytes: 3, downloadBytes: 32 } },
      { time: today, point: { uploadBytes: 8, downloadBytes: 0 } },
    ])
  }
})

test('ends cross-month today trends at next-day midnight while keeping original ranges for longer periods', () => {
  const snapshot = usageRange('today', new Date(2026, 9, 31, 23, 59).getTime())
  expect(usageTrendSnapshot(snapshot, 'today').until).toBe(new Date(2026, 10, 1).getTime())
  for (const period of ['week', 'month'] as const) {
    const range = usageRange(period, snapshot.until)
    expect(usageTrendSnapshot(range, period)).toBe(range)
  }
})
