import type { DiagnosticSnapshot, Iperf3Transfer } from './network-diagnostics'

export type ChartPoint = { x: number; y: number }
export type ChartFrame = { upload: ChartPoint[]; download: ChartPoint[]; ceiling: number }
type Report = NonNullable<DiagnosticSnapshot['report']['iperf3']>

export function chartFrame(report: Report, duration: number): ChartFrame {
  const rates = [report.upload, report.download].flatMap((t) => t?.intervals.map((i) => i.bitsPerSecond) ?? [])
  const ceiling = 1e6 * 2 ** Math.ceil(Math.log2(Math.max(1, ...rates.map((r) => r / 1e6))))
  const points = (transfer: Iperf3Transfer | null): ChartPoint[] => {
    if (!transfer?.intervals.length) return []
    const at = (secs: number, bps: number) => ({ x: Math.min(600, secs / duration * 600), y: 160 - bps / ceiling * 150 })
    const intervals = transfer.intervals
    return [at(0, intervals[0].bitsPerSecond),
      ...intervals.map((i) => at((i.startSecs + i.endSecs) / 2, i.bitsPerSecond)),
      at(report.elapsedSecs, intervals.at(-1)!.bitsPerSecond)]
  }
  return { upload: points(report.upload), download: points(report.download), ceiling }
}

/** Monotone Hermite interpolation: smooth through samples without inventing peaks. */
function slopes(points: ChartPoint[]): number[] {
  const delta = points.slice(1).map((p, i) => (p.y - points[i].y) / (p.x - points[i].x))
  return points.map((_, i) => {
    if (i === 0) return delta[0] ?? 0
    if (i === points.length - 1) return delta.at(-1) ?? 0
    const left = delta[i - 1], right = delta[i]
    return left * right > 0 ? 2 * left * right / (left + right) : 0
  })
}
export function smoothPath(points: ChartPoint[]): string {
  points = points.filter((p, i) => i === 0 || p.x > points[i - 1].x)
  if (!points.length) return ''
  const tangent = slopes(points)
  let path = `M${points[0].x},${points[0].y}`
  for (let i = 1; i < points.length; i++) {
    const a = points[i - 1], b = points[i], third = (b.x - a.x) / 3
    path += ` C${a.x + third},${a.y + tangent[i - 1] * third} ${b.x - third},${b.y - tangent[i] * third} ${b.x},${b.y}`
  }
  return path
}
export function curveY(points: ChartPoint[], x: number): number {
  points = points.filter((p, i) => i === 0 || p.x > points[i - 1].x)
  if (!points.length) return 160
  if (x <= points[0].x) return points[0].y
  const i = points.findIndex((p) => p.x >= x)
  if (i < 0) return points.at(-1)!.y
  const a = points[i - 1], b = points[i], width = b.x - a.x
  const t = (x - a.x) / width, tangent = slopes(points)
  return (2 * t ** 3 - 3 * t ** 2 + 1) * a.y + (t ** 3 - 2 * t ** 2 + t) * width * tangent[i - 1]
    + (-2 * t ** 3 + 3 * t ** 2) * b.y + (t ** 3 - t ** 2) * width * tangent[i]
}

/** Align new knots with the visible curve; new samples grow from its endpoint. */
export function alignFrame(from: ChartFrame, to: ChartFrame): ChartFrame {
  const align = (key: 'upload' | 'download') => to[key].map((p) => {
    const x = Math.min(p.x, from[key].at(-1)?.x ?? 0)
    return { x, y: curveY(from[key], x) }
  })
  return { upload: align('upload'), download: align('download'), ceiling: from.ceiling }
}
export function interpolateFrame(from: ChartFrame, to: ChartFrame, progress: number): ChartFrame {
  const lerp = (a: number, b: number) => a + (b - a) * progress
  const points = (key: 'upload' | 'download') => to[key].map((p, i) => ({ x: lerp(from[key][i].x, p.x), y: lerp(from[key][i].y, p.y) }))
  return { upload: points('upload'), download: points('download'), ceiling: lerp(from.ceiling, to.ceiling) }
}
