import type { Connection } from '@/types'

export const CONNECTION_TRAFFIC_WINDOW = 60_000
export type ConnectionRate = { time: number; upload: number; download: number; breakBefore?: boolean }
type Counter = { time: number; upload: number; download: number; gap?: boolean }
export type ConnectionTraffic = { previous: Counter | null; rates: ConnectionRate[]; finished: boolean }
export const emptyConnectionTraffic: ConnectionTraffic = { previous: null, rates: [], finished: false }

/** Computes rates only across consecutive observations; the initial total and the first total after resuming serve only as baselines. */
export function advanceConnectionTraffic(history: ConnectionTraffic, connection: Connection, time: number, suspended: boolean): ConnectionTraffic {
  if (suspended) return { ...history, previous: null }
  if (history.finished) return history
  const previous = history.previous
  const current = { time, upload: connection.uploadBytes, download: connection.downloadBytes }
  const finished = connection.status === 'closed' || connection.status === 'interrupted'
  if (!previous || time <= previous.time || time - previous.time > 3000 || current.upload < previous.upload || current.download < previous.download) {
    return { ...history, previous: { ...current, gap: history.rates.length > 0 }, finished }
  }
  const seconds = (time - previous.time) / 1000
  const point = { time, upload: (current.upload - previous.upload) / seconds, download: (current.download - previous.download) / seconds, ...(previous.gap ? { breakBefore: true } : {}) }
  return { previous: current, rates: [...history.rates.filter((rate) => rate.time >= time - CONNECTION_TRAFFIC_WINDOW), point], finished }
}

/** Leaves gaps for paused or missing sample intervals. */
export function connectionRateSegments(rates: ConnectionRate[]): ConnectionRate[][] {
  const segments: ConnectionRate[][] = []
  for (const rate of rates) {
    const segment = segments.at(-1)
    if (!segment || rate.breakBefore || rate.time - segment.at(-1)!.time > 3000) segments.push([rate])
    else segment.push(rate)
  }
  return segments
}
