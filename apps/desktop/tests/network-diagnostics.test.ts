import { expect, test } from 'bun:test'
import { diagnosticExport, getDiagnosticStageLabel, getDiagnosticTools, mergeDiagnostic, type DiagnosticSnapshot } from '../src/lib/network-diagnostics'
const snapshot = (): DiagnosticSnapshot => ({
  id: 'new', instanceId: 'backend', revision: 1, backend: 'listeners',
  params: { tool: 'http', target: 'https://example.com/path?secret=abc#fragment', family: 'auto', timeoutMs: 5000, attempts: 1, method: 'GET' },
  pathName: 'Direct', state: 'completed', startedAt: 100, finishedAt: 200, error: null,
  report: { stage: 'finished', addresses: ['192.0.2.1'], selectedIp: '192.0.2.1', resolveMs: 1, samples: [] },
})
test('places Path MTU next to Ping and preserves the full probe report on export', () => {
  const diagnosticTools = getDiagnosticTools()
  const pingIndex = diagnosticTools.findIndex((item) => item.value === 'ping')
  expect(pingIndex).toBeGreaterThanOrEqual(0)
  expect(diagnosticTools[pingIndex + 1]).toEqual({ value: 'pathMtu', label: 'Path MTU' })
  expect(getDiagnosticStageLabel('probingMtu')).toBeTruthy()
  const pmtuSnapshot: DiagnosticSnapshot = {
    ...snapshot(),
    params: { tool: 'pathMtu', target: '1.1.1.1', family: 'auto', maxMtu: 1500, timeoutMs: 1500, attempts: 1, method: 'GET' },
    pathName: 'System route',
    report: {
      stage: 'finished',
      addresses: ['1.1.1.1'],
      selectedIp: '1.1.1.1',
      resolveMs: null,
      traceMethod: 'icmp',
      traceOutcome: 'found',
      samples: [],
      pathMtu: {
        minMtu: 68,
        maxMtu: 1500,
        headerBytes: 28,
        currentMtu: null,
        mtu: 1420,
        payloadBytes: 1392,
        reportedMtu: 1420,
        limitingRouter: '192.0.2.1',
        limit: 'routerTooBig',
        outcome: 'found',
        probes: [
          { sequence: 1, mtu: 1500, payloadBytes: 1472, attempts: 1, address: '192.0.2.1', rttMs: 5.2, outcome: 'packetTooBig', reportedMtu: 1420, error: null },
          { sequence: 2, mtu: 1420, payloadBytes: 1392, attempts: 1, address: '1.1.1.1', rttMs: 18.4, outcome: 'succeeded', reportedMtu: null, error: null },
        ],
      },
    },
  }
  const exported = JSON.parse(diagnosticExport(pmtuSnapshot))
  expect(exported.urlRedacted).toBe(false)
  expect(exported.params.target).toBe('1.1.1.1')
  expect(exported.report.pathMtu).toEqual(pmtuSnapshot.report.pathMtu)
})
test('export strips URL query parameters and fragments while preserving evidence without mutating input', () => {
  const original = snapshot(), exported = JSON.parse(diagnosticExport(original))
  expect(exported.params.target).toBe('https://example.com/path')
  expect(exported.report).toEqual(original.report)
  expect(exported.urlRedacted).toBe(true)
  expect(original.params.target).toContain('secret=abc')
})
test('stale tasks and late poll responses do not overwrite newer runs or cancelled terminal states', () => {
  const current = snapshot()
  expect(mergeDiagnostic(current, { ...current, id: 'old', startedAt: 90 })).toBe(current)
  expect(mergeDiagnostic(current, { ...current, state: 'running', finishedAt: null })).toBe(current)
  const cancelled = { ...current, state: 'cancelled' as const }
  expect(mergeDiagnostic(cancelled, { ...current, state: 'running' })).toBe(cancelled)
  const next = { ...current, id: 'next', startedAt: 300, state: 'running' as const }
  expect(mergeDiagnostic(current, next)).toBe(next)
})
