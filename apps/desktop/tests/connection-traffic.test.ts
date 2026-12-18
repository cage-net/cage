import { expect, test } from 'bun:test'
import type { Connection } from '../src/types'
import { advanceConnectionTraffic as advance, connectionRateSegments, emptyConnectionTraffic as empty } from '../src/lib/connection-traffic'

const connection = (uploadBytes: number, downloadBytes: number, status: Connection['status'] = 'active') => ({ uploadBytes, downloadBytes, status }) as Connection

test('uses the first cumulative sample as baseline and computes bidirectional rates from actual sample interval', () => {
  const initial = advance(empty, connection(10_000, 20_000), 1000, false)
  expect(initial.rates).toEqual([])
  const next = advance(initial, connection(11_000, 24_000), 3000, false)
  expect(next.rates).toEqual([{ time: 3000, upload: 500, download: 2000 }])
})

test('resets baseline after pause/resume, sampling gaps, and counter rollbacks', () => {
  const initial = advance(empty, connection(100, 200), 1000, false)
  const paused = advance(initial, connection(500, 800), 2000, true)
  const resumed = advance(paused, connection(1000, 2000), 3000, false)
  expect(resumed.rates).toEqual([])
  const gap = advance(resumed, connection(5000, 6000), 7000, false)
  expect(gap.rates).toEqual([])
  const reset = advance(gap, connection(0, 0), 8000, false)
  expect(reset.rates).toEqual([])
  expect(advance(reset, connection(100, 200), 9000, false).rates[0]).toEqual({ time: 9000, upload: 100, download: 200 })
})

test('retains the last 60 seconds and freezes after recording the final delta before close', () => {
  let history = advance(empty, connection(0, 0), 1000, false)
  for (let i = 2; i <= 70; i++) history = advance(history, connection(i * 100, i * 200), i * 1000, false)
  expect(history.rates[0].time).toBe(10_000)
  const closed = advance(history, connection(7100, 14200, 'closed'), 71000, false)
  expect(closed.rates.at(-1)).toEqual({ time: 71000, upload: 100, download: 200 })
  expect(advance(closed, connection(7100, 14200, 'closed'), 72000, false)).toBe(closed)
  expect(advance(empty, connection(7100, 14200, 'closed'), 71000, false).rates).toEqual([])
})

test('preserves zero rates during idle traffic and splits chart segments across observation gaps', () => {
  let history = advance(empty, connection(100, 200), 1000, false)
  history = advance(history, connection(100, 200), 2000, false)
  history = advance(history, connection(100, 200), 8000, false)
  history = advance(history, connection(100, 200), 9000, false)
  expect(connectionRateSegments(history.rates)).toEqual([
    [{ time: 2000, upload: 0, download: 0 }],
    [{ time: 9000, upload: 0, download: 0, breakBefore: true }],
  ])
})

test('preserves curve breaks even across brief pause/resume intervals', () => {
  let history = advance(empty, connection(100, 200), 1000, false)
  history = advance(history, connection(200, 400), 2000, false)
  history = advance(history, connection(200, 400), 2100, true)
  history = advance(history, connection(300, 600), 2500, false)
  history = advance(history, connection(400, 800), 3000, false)
  expect(connectionRateSegments(history.rates)).toHaveLength(2)
})
