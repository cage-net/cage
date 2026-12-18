import { expect, test } from 'bun:test'
import type { DiagnosticSample, DiagnosticSnapshot } from '../src/lib/network-diagnostics'
import { computeEchModel } from '../src/lib/ech-visual'
import { computeHttpModel, formatTlsVersion } from '../src/lib/http-visual'
import { computePingModel, niceMsCeiling } from '../src/lib/ping-visual'
import { computeTcpModel } from '../src/lib/tcp-visual'

const sample = (sequence: number, overrides: Partial<DiagnosticSample> = {}): DiagnosticSample => ({
  sequence,
  elapsedMs: 20,
  connectMs: null,
  tlsMs: null,
  responseHeadMs: null,
  statusCode: null,
  tlsVersion: null,
  bodyBytes: 0,
  bodyTruncated: false,
  errorKind: null,
  error: null,
  ...overrides,
})

const baseSnapshot = (
  tool: DiagnosticSnapshot['params']['tool'],
  overrides: Partial<DiagnosticSnapshot> = {},
): DiagnosticSnapshot => ({
  id: 'diag-1',
  instanceId: 'inst-1',
  revision: 1,
  backend: 'mock',
  params: {
    tool,
    target: tool === 'http' ? 'https://example.com/health' : 'example.com',
    port: tool === 'tcp' ? 443 : undefined,
    family: 'auto',
    timeoutMs: 2000,
    attempts: tool === 'ping' ? 5 : tool === 'tcp' ? 3 : 1,
    method: 'GET',
  },
  pathName: 'System route',
  state: 'completed',
  startedAt: 1000,
  finishedAt: 2000,
  error: null,
  report: {
    stage: 'finished',
    addresses: ['140.82.112.33'],
    selectedIp: '140.82.112.33',
    resolveMs: 8.5,
    samples: [],
  },
  ...overrides,
})

test('ping visual model distinguishes ok, jitter spike, packet loss, and probing slots and computes the distribution ruler', () => {
  expect(niceMsCeiling(18)).toBe(20)
  expect(niceMsCeiling(42)).toBe(50)
  expect(niceMsCeiling(110)).toBe(200)

  const snap = baseSnapshot('ping', {
    state: 'running',
    finishedAt: null,
    report: {
      stage: 'pinging',
      addresses: ['1.1.1.1'],
      selectedIp: '1.1.1.1',
      resolveMs: null,
      ping: {
        sent: 5,
        received: 3,
        failed: 1,
        pending: 1,
        lossPercent: 25,
        minMs: 12,
        avgMs: 22,
        maxMs: 42,
        stddevMs: 14.1,
        jitterMs: 15,
      },
      samples: [
        sample(1, { elapsedMs: 12 }),
        sample(2, { elapsedMs: 12 }),
        sample(3, { elapsedMs: 2000, errorKind: 'timeout', error: 'No response' }),
        sample(4, { elapsedMs: 42 }),
      ],
    },
  })

  const model = computePingModel(snap)
  expect(model.running).toBe(true)
  expect(model.badgeTone).toBe('running')
  expect(model.slots.map((slot) => slot.status)).toEqual(['ok', 'ok', 'fail', 'ok', 'probing'])
  expect(model.slots[3].isSpike).toBe(false)
  expect(model.ruler).not.toBeNull()
  expect(model.ruler!.dots).toHaveLength(3)
  expect(model.ruler!.minPercent).toBeLessThan(model.ruler!.avgPercent)
  expect(model.ruler!.avgPercent).toBeLessThan(model.ruler!.maxPercent)
})

test('ping reports explicit failure semantics for total timeout and DNS resolution failure', () => {
  const allLost = computePingModel(
    baseSnapshot('ping', {
      report: {
        stage: 'finished',
        addresses: ['1.1.1.1'],
        selectedIp: '1.1.1.1',
        resolveMs: null,
        ping: {
          sent: 3,
          received: 0,
          failed: 3,
          pending: 0,
          lossPercent: 100,
          minMs: null,
          avgMs: null,
          maxMs: null,
          stddevMs: null,
          jitterMs: null,
        },
        samples: [
          sample(1, { errorKind: 'timeout', error: 'No response' }),
          sample(2, { errorKind: 'timeout', error: 'No response' }),
          sample(3, { errorKind: 'timeout', error: 'No response' }),
        ],
      },
    }),
  )
  expect(allLost.badgeText).toBe('All Timed Out')
  expect(allLost.badgeTone).toBe('fail')
  expect(allLost.ruler).toBeNull()

  const dnsFail = computePingModel(
    baseSnapshot('ping', {
      report: {
        stage: 'finished',
        addresses: [],
        selectedIp: null,
        resolveMs: 32,
        samples: [sample(1, { elapsedMs: 32, errorKind: 'resolve', error: 'System resolution failed' })],
      },
    }),
  )
  expect(dnsFail.dnsFailed).toBe(true)
  expect(dnsFail.badgeText).toBe('Resolution Failed')
  expect(dnsFail.fatalError).toBe('System resolution failed')
})

test('HTTP visual model splits cumulative responseHeadMs and identifies the bottleneck phase', () => {
  expect(formatTlsVersion('TLSv1_3')).toBe('TLS 1.3')
  expect(formatTlsVersion('TLSv1_2')).toBe('TLS 1.2')

  const model = computeHttpModel(
    baseSnapshot('http', {
      pathName: 'Direct',
      report: {
        stage: 'finished',
        addresses: ['93.184.216.34'],
        selectedIp: '93.184.216.34',
        resolveMs: 10,
        samples: [
          sample(1, {
            connectMs: 25,
            tlsMs: 35,
            responseHeadMs: 150, // Cumulative from request start: 25 + 35 + 90 (ttfb)
            elapsedMs: 170, // body = 20
            statusCode: 200,
            tlsVersion: 'TLSv1_3',
            bodyBytes: 18432,
            bodyTruncated: false,
          }),
        ],
      },
    }),
  )

  expect(model.totalMs).toBeCloseTo(180, 5)
  expect(model.badgeText).toBe('HTTP 200')
  expect(model.badgeTone).toBe('ok')
  expect(model.tlsLabel).toBe('TLS 1.3')
  expect(model.phases.map((p) => [p.key, p.startMs, p.durationMs, p.status])).toEqual([
    ['dns', 0, 10, 'done'],
    ['connect', 10, 25, 'done'],
    ['tls', 35, 35, 'done'],
    ['ttfb', 70, 90, 'done'],
    ['body', 160, 20, 'done'],
  ])
  expect(model.bottleneck?.key).toBe('ttfb')
  expect(model.bottleneck?.sharePercent).toBe(50)
})

test('HTTP truncates subsequent phases on TLS failure while preserving completed segments', () => {
  const model = computeHttpModel(
    baseSnapshot('http', {
      pathName: 'Direct',
      report: {
        stage: 'finished',
        addresses: ['93.184.216.34'],
        selectedIp: '93.184.216.34',
        resolveMs: 12,
        samples: [
          sample(1, {
            connectMs: 30,
            tlsMs: null,
            responseHeadMs: null,
            elapsedMs: 85,
            errorKind: 'tls',
            error: 'Secure connection failed; check the certificate and target service',
          }),
        ],
      },
    }),
  )

  expect(model.badgeText).toBe('TLS Failed')
  expect(model.badgeTone).toBe('fail')
  expect(model.phases.map((p) => [p.key, p.status, p.durationMs])).toEqual([
    ['dns', 'done', 12],
    ['connect', 'done', 30],
    ['tls', 'failed', 55],
    ['ttfb', 'skipped', null],
    ['body', 'skipped', null],
  ])
})

test('TCP visual model distinguishes open ports, RST refusals, and timeouts', () => {
  const openModel = computeTcpModel(
    baseSnapshot('tcp', {
      report: {
        stage: 'finished',
        addresses: ['140.82.112.33'],
        selectedIp: '140.82.112.33',
        resolveMs: 6,
        samples: [
          sample(1, { connectMs: 18, elapsedMs: 18.2 }),
          sample(2, { connectMs: 22, elapsedMs: 22.1 }),
          sample(3, { connectMs: 20, elapsedMs: 20.0 }),
        ],
      },
    }),
  )
  expect(openModel.badgeText).toBe('Port Open')
  expect(openModel.badgeTone).toBe('ok')
  expect(openModel.avgMs).toBeCloseTo(20, 5)
  expect(openModel.slots.every((slot) => slot.status === 'ok')).toBe(true)

  const refusedModel = computeTcpModel(
    baseSnapshot('tcp', {
      report: {
        stage: 'finished',
        addresses: ['127.0.0.1'],
        selectedIp: '127.0.0.1',
        resolveMs: null,
        samples: [
          sample(1, { elapsedMs: 1.5, errorKind: 'refused', error: 'Connection refused' }),
          sample(2, { elapsedMs: 1.2, errorKind: 'refused', error: 'Connection refused' }),
          sample(3, { elapsedMs: 1.4, errorKind: 'refused', error: 'Connection refused' }),
        ],
      },
    }),
  )
  expect(refusedModel.badgeText).toBe('Connection Refused')
  expect(refusedModel.badgeTone).toBe('warn')
  expect(refusedModel.slots.every((slot) => slot.status === 'refused')).toBe(true)
  expect(refusedModel.summaryNote).toContain('TCP RST')
})

test('ECH visual model outputs dual-lane diagnostics when ECH handshake is blocked while baseline TLS succeeds', () => {
  const blocked = computeEchModel(
    baseSnapshot('ech', {
      pathName: 'Direct',
      report: {
        stage: 'finished',
        addresses: ['192.0.2.10'],
        selectedIp: '192.0.2.10',
        resolveMs: null,
        samples: [],
        ech: {
          target: 'defo.ie',
          interface: 'en0',
          endpoint: '192.0.2.10:443',
          baseline: { status: 'success' },
          ech: { status: 'failed', stage: 'handshake', message: 'Handshake timed out' },
          transparentProxyVerified: false,
        },
      },
    }),
  )

  expect(blocked.headline).toBe('ECH Handshake Blocked')
  expect(blocked.badgeText).toBe('Plain TLS Only')
  expect(blocked.badgeTone).toBe('warn')
  expect(blocked.lanes[0].steps.map((s) => s.status)).toEqual(['ok', 'ok', 'fail'])
  expect(blocked.lanes[1].steps.map((s) => s.status)).toEqual(['shared', 'ok', 'ok'])
  expect(blocked.failureDetail).toBe('Handshake timed out')
})
