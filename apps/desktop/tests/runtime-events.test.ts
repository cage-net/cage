import { expect, test } from 'bun:test'
import { eventMarkers, type RuntimeEvent } from '../src/lib/runtime-events'
import { rateBars } from '../src/lib/traffic'
const event = (id: number, time: number, kind: RuntimeEvent['kind'] = 'configChanged', since: number | null = null): RuntimeEvent => ({
  id, time, kind, since, source: 'backend', instanceId: 'test', sequence: id,
  revision: null, subject: null, previous: null, current: null, count: null,
})

test('chart marks only visible events, clips gaps to the visible boundary, and does not infer backward time spans', () => {
  const { markers, gaps } = eventMarkers([event(1, 50), event(2, 150, 'observationGap', 50), event(3, 180, 'clockChanged', 200), event(4, 250)], 100, 200)
  expect(markers.map(({ x, events }) => ({ x, ids: events.map(({ id }) => id) }))).toEqual([
    { x: 250, ids: [2] },
    { x: 400, ids: [3] },
  ])
  expect(gaps).toEqual([{ id: 2, start: 0, end: 250 }])
  expect(eventMarkers([event(1, 100)], 100, 100)).toEqual({ markers: [], gaps: [] })
})
test('buckets traffic by actual sample timestamps so stale pre-pause data does not spill into the last five minutes', () => {
  const bars = rateBars([{ time: 3_000, upload: 10, download: 20 }, { time: 303_000, upload: 30, download: 40 }], 2)
  expect(bars).toHaveLength(100)
  expect(bars.filter((bar) => bar.sample !== null)).toHaveLength(1)
  expect(bars.at(-1)?.sample?.download).toBe(40)
  const merged = rateBars([{ time: 301_000, upload: 10, download: 20 }, { time: 302_000, upload: 30, download: 40 }], 2)
  expect(merged.at(-1)?.sample).toEqual({ upload: 20, download: 30 })
})
