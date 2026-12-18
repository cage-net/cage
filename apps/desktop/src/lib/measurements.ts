import type { ProxyLatencyResult, ProxySpeedTest } from './backend'
import type { EndpointNode, ProxyNode } from '@/types'
import { activeLocale, i18n } from './i18n'

import { remoteAddress } from './remote-backends'

const STORAGE_KEY = remoteAddress ? `proxy-measurements:${remoteAddress}` : 'proxy-measurements'

/** Records older than this session start are displayed as historical results. */
export const SESSION_START = Date.now()

type Outbound = ProxyNode | EndpointNode
type Storage = Pick<globalThis.Storage, 'getItem' | 'setItem'>
type Measured<T> = T & { fingerprint: string; testedAt: number }
export type LatencyRecord = Measured<{ result: ProxyLatencyResult }>
export type SpeedRecord = Measured<{ test: ProxySpeedTest | null; error: string | null }>
export type Measurements = { latency: Record<string, LatencyRecord>; speed: Record<string, SpeedRecord> }

function records<T>(value: unknown): Record<string, Measured<T>> {
  if (!value || typeof value !== 'object') return {}
  return Object.fromEntries(Object.entries(value).filter(([, record]) =>
    typeof record?.fingerprint === 'string' && typeof record.testedAt === 'number'))
}

export function loadMeasurements(storage: Storage = localStorage): Measurements {
  try {
    const saved = JSON.parse(storage.getItem(STORAGE_KEY) ?? '{}')
    return { latency: records(saved?.latency), speed: records(saved?.speed) }
  } catch {
    return { latency: {}, speed: {} }
  }
}

/** Prunes removed outbounds when writing; keeps only in-memory results if storage is unavailable. */
export function saveMeasurements(update: (current: Measurements) => Measurements, names: string[], storage: Storage = localStorage) {
  const next = update(loadMeasurements(storage))
  const retained = new Set(names)
  const prune = <T,>(items: Record<string, T>) => Object.fromEntries(Object.entries(items).filter(([name]) => retained.has(name)))
  const pruned = { latency: prune(next.latency), speed: prune(next.speed) }
  try { storage.setItem(STORAGE_KEY, JSON.stringify(pruned)) } catch { /* Storage unavailable. */ }
  return pruned
}

/** Connection parameters for an outbound and its upstream dialer chain; country/region does not affect connectivity. */
export function outboundFingerprint(outbounds: Outbound[], name: string) {
  const byName = new Map(outbounds.map((outbound) => [outbound.name.toLowerCase(), outbound]))
  const chain: unknown[] = []
  const seen = new Set<string>()
  for (let key = name.toLowerCase(); !seen.has(key);) {
    seen.add(key)
    const outbound = byName.get(key)
    if (!outbound) {
      chain.push(key)
      break
    }
    const { country: _country, ...parameters } = outbound as Outbound & { country?: string }
    chain.push(parameters)
    if (!outbound.dialer) break
    key = outbound.dialer.toLowerCase()
  }
  return JSON.stringify(chain)
}

/** Returns a record only if its fingerprint matches the current connection parameters. */
export function currentRecord<T extends { fingerprint: string }>(items: Record<string, T>, outbounds: Outbound[], name: string) {
  const record = items[name]
  return record?.fingerprint === outboundFingerprint(outbounds, name) ? record : undefined
}

const relativeFormatters = new Map<string, Intl.RelativeTimeFormat>()

function relativeFormatter(locale: string) {
  let formatter = relativeFormatters.get(locale)
  if (!formatter) {
    formatter = new Intl.RelativeTimeFormat(locale, { numeric: 'auto' })
    relativeFormatters.set(locale, formatter)
  }
  return formatter
}

export function measuredAgo(time: number, now = Date.now()) {
  const minutes = Math.floor(Math.max(0, now - time) / 60_000)
  if (minutes < 1) return i18n.t('common:time.justNow')
  const relative = relativeFormatter(activeLocale())
  if (minutes < 60) return relative.format(-minutes, 'minute')
  if (minutes < 24 * 60) return relative.format(-Math.floor(minutes / 60), 'hour')
  return relative.format(-Math.floor(minutes / (24 * 60)), 'day')
}
