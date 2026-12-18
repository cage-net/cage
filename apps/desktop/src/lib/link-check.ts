import { i18n } from './i18n'

export type LinkCheckSettings = { enabled: boolean; intervalSeconds: number; url: string; expectedStatus: number; paths: string[] }
export type LinkCheckSample = { time: number; latencyMs: number | null; error: string | null; event: 'unavailable' | 'recovered' | null; failures: number; successes: number; unhealthy: boolean; networkUnavailable: boolean }
export type LinkCheckPath = { id: string; name: string; revision: string; coreVersion: string; selected: boolean; state: string; latest: LinkCheckSample | null; count: number; succeeded: number; recent?: LinkCheckSample[] }
export type LinkCheckSnapshot = { settings: LinkCheckSettings; running: boolean; paused: boolean; storageError: string | null; paths: LinkCheckPath[]; history: LinkCheckSample[]; truncated: boolean; since: number; until: number }
export type LinkCheckRequest = { operation: 'read'; pathId?: string; hours?: number } | { operation: 'configure'; settings: LinkCheckSettings } | { operation: 'run' | 'clear' }

const KNOWN_LINK_STATES = new Set([
  'networkUnavailable', 'unselected', 'checking', 'paused', 'stale', 'unavailable', 'suspect', 'available', 'unknown',
])

export function getLinkStateLabel(state: string): string {
  return KNOWN_LINK_STATES.has(state)
    ? i18n.t(`observability:linkChecks.states.${state}` as never)
    : i18n.t('common:labels.unknown')
}

/** Failures, backward timestamps, and observation gaps all break the trend line. */
export function linkSegments(samples: LinkCheckSample[], intervalSeconds: number) {
  const segments: { time: number; value: number }[][] = []
  let current: { time: number; value: number }[] = []
  let previous: number | null = null
  for (const sample of samples) {
    if (sample.latencyMs === null || (previous !== null && (sample.time <= previous || sample.time - previous > intervalSeconds * 1500))) {
      current = []
    }
    if (sample.latencyMs !== null) {
      if (!current.length) segments.push(current)
      current.push({ time: sample.time, value: sample.latencyMs })
    }
    previous = sample.time
  }
  return segments
}
