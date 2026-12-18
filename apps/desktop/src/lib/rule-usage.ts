import { i18n } from './i18n'
import type { UsageSnapshot, UsageStats, UsageRoute } from './usage'

export type RuleStats = UsageStats & { connected: number; connectFailed: number; cancelled: number; transferErrors: number }
export type RuleUsageRow = RuleStats & { ruleId: string; revision: string; text: string; target: string; route: UsageRoute }
export type RuleUsageQuery = { since?: number; until?: number; ruleId?: string; revision?: string; route?: UsageRoute }
export type RuleUsageRequest = { operation: 'read'; query?: RuleUsageQuery } | { operation: 'configure'; enabled: boolean } | { operation: 'clear' }
export type RuleUsageSnapshot = Omit<UsageSnapshot, 'rows' | 'totals' | 'history'> & { rows: RuleUsageRow[]; totals: RuleUsageRow[]; history: (RuleStats & { time: number })[] }
export type RuleSort = 'hits' | 'traffic' | 'failed'
export function ruleSummary(rows: RuleUsageRow[]): RuleStats {
  return rows.reduce((total, row) => ({ connections: total.connections + row.connections, uploadBytes: total.uploadBytes + row.uploadBytes, downloadBytes: total.downloadBytes + row.downloadBytes, connected: total.connected + row.connected, connectFailed: total.connectFailed + row.connectFailed, cancelled: total.cancelled + row.cancelled, transferErrors: total.transferErrors + row.transferErrors }), { connections: 0, uploadBytes: 0, downloadBytes: 0, connected: 0, connectFailed: 0, cancelled: 0, transferErrors: 0 })
}
export function ruleFailureRate(stats: RuleStats) {
  const decided = stats.connected + stats.connectFailed
  return decided ? stats.connectFailed / decided : null
}
export function ruleVersions(rows: RuleUsageRow[], sort: RuleSort) {
  const groups = new Map<string, { ruleId: string; revision: string; text: string; target: string; rows: RuleUsageRow[] }>()
  for (const row of rows) {
    const key = `${row.ruleId}:${row.revision}`
    const group = groups.get(key) ?? { ruleId: row.ruleId, revision: row.revision, text: row.text || i18n.t('observability:ruleUsage.defaultDirect'), target: row.target, rows: [] }
    group.rows.push(row); groups.set(key, group)
  }
  return [...groups.values()].map((group) => ({ ...group, ...ruleSummary(group.rows), trafficObserved: group.rows.some((row) => row.route === 'proxy' || row.route === 'direct') }))
    .sort((a, b) => (sort === 'hits' ? b.connections - a.connections : sort === 'failed' ? b.connectFailed - a.connectFailed : b.uploadBytes + b.downloadBytes - a.uploadBytes - a.downloadBytes) || b.connections - a.connections || `${a.ruleId}:${a.revision}`.localeCompare(`${b.ruleId}:${b.revision}`))
}
