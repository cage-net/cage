import { expect, test } from 'bun:test'
import { alignFrame, chartFrame, curveY, interpolateFrame, smoothPath, type ChartFrame } from '../src/lib/iperf3-chart'

test('smooth curve passes through sample points without introducing overshoot peaks within intervals', () => {
  const points = [{ x: 0, y: 150 }, { x: 10, y: 30 }, { x: 13, y: 80 }, { x: 25, y: 70 }]
  expect(smoothPath(points)).toContain(' C')
  for (const point of points) expect(curveY(points, point.x)).toBeCloseTo(point.y)
  for (let i = 1; i < points.length; i++) {
    const left = points[i - 1], right = points[i]
    for (let step = 0; step <= 100; step++) {
      const y = curveY(points, left.x + (right.x - left.x) * step / 100)
      expect(y).toBeGreaterThanOrEqual(Math.min(left.y, right.y) - 1e-8)
      expect(y).toBeLessThanOrEqual(Math.max(left.y, right.y) + 1e-8)
    }
  }
})
test('new sample segments grow smoothly from the current endpoint, land on target data, and avoid NaN from an empty start', () => {
  const from: ChartFrame = { ceiling: 100, upload: [{ x: 0, y: 90 }, { x: 10, y: 50 }], download: [] }
  const to: ChartFrame = { ceiling: 200, upload: [{ x: 0, y: 110 }, { x: 10, y: 80 }, { x: 20, y: 40 }], download: [] }
  const aligned = alignFrame(from, to)
  const first = interpolateFrame(aligned, to, 0)
  const middle = interpolateFrame(aligned, to, 0.5)
  expect(first.upload.at(-1)).toEqual({ x: 10, y: 50 })
  expect(middle.upload.at(-1)).toEqual({ x: 15, y: 45 })
  expect(interpolateFrame(aligned, to, 1)).toEqual(to)
  const empty: ChartFrame = { ceiling: 1, upload: [], download: [] }
  const collapsed = interpolateFrame(alignFrame(empty, to), to, 0)
  expect(smoothPath(collapsed.upload)).not.toMatch(/NaN|Infinity/)
})
test('builds curves independently per direction without mutating input data or extending past elapsed time', () => {
  const transfer = { bytes: 10, bitsPerSecond: 100, peerBytes: null, peerBitsPerSecond: null, intervals: [{ startSecs: 0, endSecs: 1, bytes: 10, bitsPerSecond: 100 }] }
  const report = { elapsedSecs: 1, upload: transfer, download: { ...transfer, intervals: [{ ...transfer.intervals[0], bitsPerSecond: 200 }] } }
  const original = JSON.stringify(report)
  const frame = chartFrame(report, 10)
  expect(frame.upload.at(-1)?.x).toBe(60)
  expect(frame.download.at(-1)?.x).toBe(60)
  expect(frame.download[0].y).toBeLessThan(frame.upload[0].y)
  expect(JSON.stringify(report)).toBe(original)
})
