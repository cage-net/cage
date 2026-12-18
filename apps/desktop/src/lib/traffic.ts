import type { ConnectionSnapshot } from '@/types'
import { i18n } from './i18n'

/** Number of rate history samples, covering 5 minutes at one sample per second. */
export const RATE_HISTORY = 300

/** How long an idle app stays listed to avoid list churn between samples. */
const APP_IDLE_RETENTION = 3000

export type RateSample = { upload: number; download: number; time?: number }

export type AppRate = {
  key: string
  name: string
  path: string
  identifier: string
  speed: number
  /** Timestamp of the most recent sample with traffic. */
  activeAt: number
}

export type TrafficHistory = {
  rates: RateSample[]
  /** Cumulative sample count used to stabilize bar bucket boundaries. */
  samples: number
  apps: AppRate[]
  /** Cumulative byte count per active connection from the previous sample. */
  bytes: Map<string, number>
  time: number
}

export const emptyTrafficHistory: TrafficHistory = { rates: [], samples: 0, apps: [], bytes: new Map(), time: 0 }

/** Records a snapshot: appends aggregate rates and computes per-app rates from consecutive byte deltas; idle apps are retained at zero rate briefly. */
export function advanceTraffic(history: TrafficHistory, snapshot: ConnectionSnapshot, time: number): TrafficHistory {
  const { stats } = snapshot
  const now = Date.now()
  const rates = snapshot.rateHistory === undefined
    ? mergeRates(history.rates, [{ upload: stats.uploadSpeed, download: stats.downloadSpeed, time: now }], now)
    : mergeRates([], snapshot.rateHistory, snapshot.rateHistory.at(-1)?.time ?? now)
  const seconds = (time - history.time) / 1000
  const bytes = new Map<string, number>()
  const apps = new Map<string, AppRate>()
  for (const connection of snapshot.active) {
    const total = connection.uploadBytes + connection.downloadBytes
    bytes.set(connection.id, total)
    const previous = history.bytes.get(connection.id)
    if (previous === undefined || seconds <= 0) continue
    const delta = Math.max(0, total - previous)
    if (delta === 0) continue
    const key = connection.appIdentifier || connection.appPath || connection.appName
    const app = apps.get(key) ?? {
      key,
      name: connection.appName || connection.appIdentifier || i18n.t('common:labels.unknownApp'),
      path: connection.appPath,
      identifier: connection.appIdentifier,
      speed: 0,
      activeAt: time,
    }
    app.speed += delta / seconds
    apps.set(key, app)
  }
  for (const app of history.apps) {
    if (!apps.has(app.key) && time - app.activeAt < APP_IDLE_RETENTION) apps.set(app.key, { ...app, speed: 0 })
  }
  return {
    rates,
    samples: history.samples + 1,
    apps: [...apps.values()].sort((a, b) => b.speed - a.speed),
    bytes,
    time,
  }
}

/** Deduplicates per second (preferring backend samples), trims to the time window, and leaves gaps across observation interruptions. */
export function mergeRates(previous: RateSample[], incoming: RateSample[], now: number): RateSample[] {
  const samples = new Map<number, RateSample>()
  for (const sample of [...previous, ...incoming]) {
    if (sample.time === undefined || sample.time <= now - RATE_HISTORY * 1000 || sample.time > now) continue
    samples.set(Math.floor(sample.time / 1000), sample)
  }
  return [...samples.values()].sort((a, b) => a.time! - b.time!)
}

/** Bins samples by wall-clock time; falls back to sample index for untimestamped preview data. */
export function rateBars(rates: RateSample[], samples: number, samplesPerBar = 3) {
  const first = samples - rates.length
  const latest = rates.at(-1)?.time
  const newest = latest === undefined ? Math.max(0, Math.floor((samples - 1) / samplesPerBar)) : Math.floor(latest / (samplesPerBar * 1000))
  return Array.from({ length: (RATE_HISTORY / samplesPerBar) }, (_, offset) => {
    const key = newest - (RATE_HISTORY / samplesPerBar) + 1 + offset
    const group = latest === undefined
      ? rates.slice(Math.max(0, key * samplesPerBar - first), Math.max(0, (key + 1) * samplesPerBar - first))
      : rates.filter((sample) => sample.time !== undefined && sample.time >= key * samplesPerBar * 1000 && sample.time < (key + 1) * samplesPerBar * 1000)
    return {
      key,
      sample: group.length === 0 ? null : {
        upload: group.reduce((sum, sample) => sum + sample.upload, 0) / group.length,
        download: group.reduce((sum, sample) => sum + sample.download, 0) / group.length,
      },
    }
  })
}
