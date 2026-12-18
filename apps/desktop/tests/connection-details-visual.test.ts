import { expect, test } from 'bun:test'
import type { Connection, LinkFeedback } from '../src/types'
import {
  basenameOfPath,
  computeConnectionJourney,
  computeLinkRail,
  computeProcessLineage,
  computeTrafficSplit,
} from '../src/lib/connection-details-visual'

const baseConnection = (overrides: Partial<Connection> = {}): Connection => ({
  id: 'c-1',
  instanceId: 'inst-1',
  runtimeName: 'mock',
  backend: 'macosFlow',
  capabilities: { canClose: true, traffic: true, lifecycle: true },
  transport: 'TCP',
  startTime: 1000,
  duration: 12,
  appName: 'curl',
  appIdentifier: 'com.apple.curl',
  appPath: '/usr/bin/curl',
  targetHost: '140.82.112.33',
  targetPort: 443,
  domain: 'ghcr.io',
  route: 'Proxy',
  routeKind: 'proxy',
  status: 'active',
  statusText: 'Active',
  uploadBytes: 1024,
  downloadBytes: 99_000,
  ...overrides,
})

test('computeTrafficSplit preserves a minimum visible share for tiny directions and handles zero traffic', () => {
  expect(computeTrafficSplit(0, 0).hasTraffic).toBe(false)
  const skewed = computeTrafficSplit(100, 100_000)
  expect(skewed.uploadPercent).toBe(2)
  expect(skewed.downloadPercent).toBe(98)

  const balanced = computeTrafficSplit(500, 500)
  expect(balanced.uploadPercent).toBe(50)
  expect(balanced.downloadPercent).toBe(50)
})

test('computeProcessLineage reverses ancestor processes into a farthest-to-nearest call chain and extracts executable basenames', () => {
  expect(basenameOfPath('C:\\Program Files\\Git\\usr\\bin\\ssh.exe')).toBe('ssh.exe')
  const lineage = computeProcessLineage(
    baseConnection({
      appPath: '/usr/bin/curl',
      appAncestors: [
        '/opt/homebrew/Library/Homebrew/vendor/portable-ruby/3.4.7/bin/ruby',
        '/opt/homebrew/bin/fish',
        '/Applications/Ghostty.app/Contents/MacOS/ghostty',
      ],
    }),
    'curl',
  )
  expect(lineage.hasAncestors).toBe(true)
  expect(lineage.nodes.map((n) => [n.name, n.current])).toEqual([
    ['ghostty', false],
    ['fish', false],
    ['ruby', false],
    ['curl', true],
  ])
})

test('computeConnectionJourney reverses multi-hop proxy chains into actual packet forwarding order', () => {
  const journey = computeConnectionJourney(
    baseConnection({
      outboundName: 'Exit Japan 02',
      matchedRule: 'DOMAIN-SUFFIX,ghcr.io',
      tags: { dev: true, region: 'jp' },
      routeTrace: {
        tagRules: [],
        policy: { name: 'Proxy Select', kind: 'select', selected: 'Exit Japan 02' },
        outbounds: [
          { name: 'Exit Japan 02', protocol: 'cage-wire' },
          { name: 'Relay Hong Kong 01', protocol: 'vless' },
        ],
        complete: true,
      },
    }),
  )
  expect(journey.routeTone).toBe('brand')
  expect(journey.policyName).toBe('Proxy Select')
  expect(journey.outbounds).toEqual([
    { name: 'Relay Hong Kong 01', protocol: 'vless', isFinal: false },
    { name: 'Exit Japan 02', protocol: 'cage-wire', isFinal: true },
  ])
  expect(journey.tags.map((t) => t.display)).toEqual(['dev', 'region=jp'])
})

test('computeLinkRail pinpoints failures on either the client-to-proxy or proxy-to-target segment', () => {
  const targetFail: LinkFeedback = {
    carrier: 'cage-wire',
    clientServer: 'connected',
    requestAccepted: true,
    serverTarget: 'failed',
    targetError: { state: 'failed', stage: 'connect', code: 'timeout', message: 'Target connection timed out' },
  }
  const rail1 = computeLinkRail(targetFail, 'Hong Kong 01')!
  expect(rail1.clientToServer.status).toBe('ok')
  expect(rail1.serverNode.status).toBe('ok')
  expect(rail1.serverToTarget.status).toBe('fail')
  expect(rail1.failedSegment).toBe('serverTarget')
  expect(rail1.serverToTarget.error).toContain('Target connection timed out')

  const transportFail: LinkFeedback = {
    carrier: 'hysteria2',
    clientServer: 'failed',
    requestAccepted: false,
    serverTarget: 'unknown',
    transportError: 'Handshake timed out',
  }
  const rail2 = computeLinkRail(transportFail, 'Singapore 02')!
  expect(rail2.clientToServer.status).toBe('fail')
  expect(rail2.serverNode.status).toBe('skipped')
  expect(rail2.serverToTarget.status).toBe('skipped')
  expect(rail2.failedSegment).toBe('clientServer')
  expect(rail2.clientToServer.error).toBe('Handshake timed out')
})
