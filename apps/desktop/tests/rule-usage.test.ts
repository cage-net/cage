import { expect, test } from 'bun:test'
import { ruleFailureRate, ruleSummary, ruleVersions, type RuleUsageRow } from '../src/lib/rule-usage'
const row = (revision: string, route: RuleUsageRow['route'], connections: number, downloadBytes = 0): RuleUsageRow => ({ ruleId: 'same-condition', revision, route, connections, downloadBytes, uploadBytes: 0, text: 'MATCH,DIRECT', target: 'DIRECT', connected: 0, connectFailed: 0, cancelled: 0, transferErrors: 0 })

test('merges routes per revision for the same rule without mixing old revisions by display order', () => {
  const rows = [row('old', 'direct', 2, 17), row('new', 'blocked', 1), row('old', 'observed', 3)]
  const versions = ruleVersions(rows, 'hits')
  expect(versions).toHaveLength(2)
  expect(versions[0].revision).toBe('old')
  expect(versions[0].connections).toBe(5)
  expect(versions[0].downloadBytes).toBe(17)
  expect(versions[1].trafficObserved).toBe(false)
  expect(ruleVersions([...rows].reverse(), 'hits')).toEqual(versions.map((v) => ({ ...v, rows: [...v.rows].reverse() })))
})

test('connect failure rate counts only successes and failures, excluding hits, cancellations, and transfer errors from the denominator', () => {
  expect(ruleFailureRate(ruleSummary([row('v', 'blocked', 9), row('v', 'observed', 99)]))).toBeNull()
  const stats = ruleSummary([{ ...row('v', 'proxy', 100), connected: 8, connectFailed: 2, cancelled: 30, transferErrors: 1 }])
  expect(ruleFailureRate(stats)).toBe(0.2)
  expect(stats.cancelled).toBe(30)
})

test('sorting by failures preserves failure counts and sorting by traffic ignores hit counts', () => {
  const busy = row('busy', 'direct', 99, 10)
  const large = row('large', 'proxy', 1, 100)
  const failed = { ...row('failed', 'proxy', 2), connectFailed: 2 }
  expect(ruleVersions([busy, large, failed], 'traffic')[0].revision).toBe('large')
  expect(ruleVersions([busy, large, failed], 'failed')[0].revision).toBe('failed')
  expect(ruleVersions([busy, large, failed], 'hits')[0].revision).toBe('busy')
})
