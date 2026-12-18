import { expect, test } from 'bun:test'
import { linkSegments, type LinkCheckSample } from '../src/lib/link-check'
const sample = (time: number, latencyMs: number | null) => ({ time, latencyMs }) as LinkCheckSample

test('breaks latency trend segments on failures and gaps while preserving standalone successful samples', () => {
  const values = [sample(0, 10), sample(60_000, 20), sample(120_000, null), sample(240_000, 15), sample(600_000, 30)]
  expect(linkSegments(values, 60)).toEqual([[{ time: 0, value: 10 }, { time: 60_000, value: 20 }], [{ time: 240_000, value: 15 }], [{ time: 600_000, value: 30 }]])
})
test('omits zero values for empty records and does not connect segments across backwards timestamps', () => {
  expect(linkSegments([], 60)).toEqual([])
  expect(linkSegments([sample(1, null)], 60)).toEqual([])
  expect(linkSegments([sample(60_000, 10), sample(0, 20)], 60)).toHaveLength(2)
})
