import { expect, test } from 'bun:test'
import { createElement } from 'react'
import { renderToStaticMarkup } from 'react-dom/server'
import { ConnectionTiming } from '../src/components/views/connections/ConnectionTiming'
import type { ConnectionTimingSnapshot } from '../src/types'

const stage = (id: number, name: string, startMs: number, durationMs: number, parentId: number | null = null) =>
  ({ id, name, startMs, durationMs, parentId, status: 'completed' as const })

const timing: ConnectionTimingSnapshot = {
  traceId: 1,
  durationMs: 60000,
  truncated: false,
  stages: [
    stage(4, 'first-download', 375, 0),
    stage(3, 'tcp-connect', 10, 30, 1),
    stage(1, 'outbound', 0, 40),
    stage(2, 'first-upload', 0.05, 0),
    stage(5, 'downstream-wait', 40, 335),
  ],
}

const render = (
  value: ConnectionTimingSnapshot,
  closed = false,
  defaultMode: 'compact' | 'detailed' = 'detailed',
  outboundLabel?: string,
) => renderToStaticMarkup(createElement(ConnectionTiming, { timing: value, closed, defaultMode, outboundLabel }))

test('collapsed by default and computes duration and stage percentages up to first downloaded byte', () => {
  const html = renderToStaticMarkup(createElement(ConnectionTiming, { timing }))
  expect(html).toContain('375 ms')
  expect(html).toContain('89%')
  expect(html).toContain('30.0 ms')
  expect(html).toContain('335 ms')
  expect(html).toContain('aria-expanded="false"')
  expect(html).toContain('aria-hidden="true" inert=""')
  expect(html).not.toContain('60.00 s')
})

test('expanded view lists key stages chronologically and folds tiny internal scheduling overhead', () => {
  const cold: ConnectionTimingSnapshot = {
    traceId: 2,
    durationMs: 1078,
    truncated: false,
    stages: [
      stage(1, 'outbound', 0.4, 827.5),
      stage(2, 'connection-lock', 0.4, 0.024, 1),
      stage(3, 'establish', 0.43, 827.5, 1),
      stage(4, 'resolve', 0.43, 597.2, 3),
      stage(5, 'quic-connect', 597.7, 230.2, 3),
      stage(6, 'open-bi', 827.9, 0.004, 1),
      stage(7, 'first-upload', 828.7, 0),
      stage(8, 'downstream-wait', 828.7, 249.3),
      stage(9, 'first-download', 1078, 0),
    ],
  }
  const html = render(cold, false, 'detailed')
  expect(html).toContain('55%')
  expect(html).toContain('aria-expanded="true"')
  const details = html.slice(html.indexOf('aria-hidden="false"'))
  expect(details).toMatch(/>597 ms<[\s\S]*>230 ms<[\s\S]*>249 ms</)
  expect(details).toContain('(+2)')
})

test('merges server measurements into the local timeline and renders nested server details', () => {
  const withRemote: ConnectionTimingSnapshot = {
    traceId: 3,
    durationMs: 312,
    truncated: false,
    stages: [
      stage(1, 'outbound', 1.2, 67.3),
      stage(2, 'tcp-connect', 1.2, 31.2, 1),
      stage(3, 'tls-handshake', 32.4, 36.1, 1),
      stage(4, 'first-upload', 69.2, 0),
      stage(5, 'downstream-wait', 69.2, 242.8),
      stage(6, 'first-download', 312, 0),
    ],
    remote: [{
      traceId: 101,
      durationMs: 196.4,
      truncated: false,
      stages: [
        stage(1, 'outbound', 0, 74.2),
        stage(2, 'resolve', 0, 18.4, 1),
        stage(3, 'tcp-connect', 18.4, 55.8, 1),
        stage(4, 'downstream-wait', 75.0, 121.4),
        stage(5, 'first-download', 196.4, 0),
      ],
    }],
  }
  const html = render(withRemote, false, 'detailed', 'Hong Kong 01')
  expect(html).toContain('196 ms')
  expect(html).toContain('46.4 ms')
  expect(html).toContain('Hong Kong 01')
  expect(html).toContain('18.4 ms')
  expect(html).toContain('55.8 ms')
  expect(html).toContain('121 ms')
})

test('fills missing wait span when compact server timing on a reused connection omits downstream-wait', () => {
  const summaryRemote: ConnectionTimingSnapshot = {
    traceId: 6,
    durationMs: 1220,
    truncated: false,
    stages: [
      stage(1, 'stream-inspect', 0, 0.795),
      stage(2, 'rule', 0.8, 0.069),
      stage(3, 'outbound', 0.87, 0.139),
      stage(4, 'downstream-wait', 1.0, 1219),
      stage(5, 'first-upload', 1.8, 0),
      stage(6, 'first-download', 1220, 0),
    ],
    remote: [{
      traceId: 201,
      durationMs: 1010,
      truncated: false,
      stages: [
        stage(1, 'outbound', 0, 13.4),
        stage(2, 'resolve', 0, 2.2, 1),
        stage(3, 'tcp-connect', 2.2, 11.2, 1),
        stage(4, 'first-upload', 1010, 0),
        stage(5, 'first-download', 1010, 0),
      ],
    }],
  }
  const html = renderToStaticMarkup(createElement(ConnectionTiming, {
    timing: summaryRemote,
    closed: false,
    defaultMode: 'detailed',
    outboundLabel: 'ACCK_QUIC',
    reused: true,
  }))
  expect(html).toContain('209 ms')
  expect(html).toContain('1.01 s')
  expect(html).toContain('997 ms')
})

test('still displays recorded timings after a connection fails', () => {
  const failed: ConnectionTimingSnapshot = {
    traceId: 4,
    durationMs: 2501,
    truncated: false,
    stages: [
      { ...stage(1, 'outbound', 0.9, 2500.1), status: 'failed' },
      stage(2, 'resolve', 0.9, 44.3, 1),
      { ...stage(3, 'tcp-connect', 45.2, 2455.8, 1), status: 'failed' },
    ],
  }
  const failedHtml = render(failed, true, 'compact')
  expect(failedHtml).toContain('2.50 s')
})
