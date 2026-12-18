import { expect, test } from 'bun:test'
import type { DiagnosticSnapshot, StunProbe, StunReport } from '../src/lib/network-diagnostics'
import { computeStunModel, splitSocketAddress } from '../src/lib/stun-visual'

const probe = (step: StunProbe['step'], overrides: Partial<StunProbe> = {}): StunProbe => ({
  step,
  destination: '120.55.10.20:3478',
  source: '120.55.10.20:3478',
  mappedAddress: '202.97.33.10:54321',
  responseOrigin: '120.55.10.20:3478',
  otherAddress: '120.55.10.21:3479',
  elapsedMs: 28.4,
  transmissions: 1,
  outcome: 'success',
  errorCode: null,
  ...overrides,
})

const stunSnapshot = (
  tool: 'stun' | 'nat',
  stun: StunReport | null,
  overrides: Partial<DiagnosticSnapshot> = {},
): DiagnosticSnapshot => ({
  id: 'stun-1',
  instanceId: 'inst-1',
  revision: 1,
  backend: 'mock',
  params: {
    tool,
    target: 'stun.miwifi.com',
    port: 3478,
    family: 'ipv4',
    timeoutMs: 3000,
    attempts: tool === 'stun' ? 3 : 1,
    method: 'GET',
  },
  pathName: 'Direct',
  state: 'completed',
  startedAt: 1000,
  finishedAt: 2000,
  error: null,
  report: {
    stage: 'finished',
    addresses: ['120.55.10.20'],
    selectedIp: '120.55.10.20',
    resolveMs: 9.2,
    samples: [],
    stun,
  },
  ...overrides,
})

test('splitSocketAddress splits IPv4 and IPv6 host-port pairs accurately', () => {
  expect(splitSocketAddress('192.168.1.105:54321')).toEqual({
    raw: '192.168.1.105:54321',
    host: '192.168.1.105',
    port: '54321',
  })
  expect(splitSocketAddress('[240e:390::1]:54321')).toEqual({
    raw: '[240e:390::1]:54321',
    host: '240e:390::1',
    port: '54321',
  })
})

test('port-restricted cone NAT highlights the right 3x3 matrix cell and labels filtering timeouts as blocked by NAT', () => {
  const report: StunReport = {
    server: '120.55.10.20:3478',
    localAddress: '192.168.1.105:54321',
    mappedAddress: '202.97.33.10:54321',
    otherAddress: '120.55.10.21:3479',
    mapping: 'endpointIndependent',
    filtering: 'addressAndPortDependent',
    natType: 'portRestrictedCone',
    support: 'supported',
    issue: null,
    probes: [
      probe('binding'),
      probe('changeIpAndPort', { source: null, mappedAddress: null, outcome: 'timeout', elapsedMs: 3000 }),
      probe('changePort', { source: null, mappedAddress: null, outcome: 'timeout', elapsedMs: 3000 }),
      probe('bindingControl'),
      probe('mappingAlternateIp', { destination: '120.55.10.21:3478' }),
      probe('mappingAlternatePort', { destination: '120.55.10.21:3479' }),
      probe('mappingPrimaryAlternatePort', { destination: '120.55.10.20:3479' }),
      probe('verifyChangeIpAndPort', { source: '120.55.10.21:3479' }),
      probe('verifyChangePort', { source: '120.55.10.20:3479' }),
    ],
  }

  const model = computeStunModel(stunSnapshot('nat', report))
  expect(model.headline).toBe('Port-Restricted Cone NAT')
  expect(model.badgeTone).toBe('warn')
  expect(model.translation).toBe('portPreserved')

  const activeCells = model.matrixRows.flatMap((row) => row.cells).filter((cell) => cell.active)
  expect(activeCells).toHaveLength(1)
  expect(activeCells[0].mapping).toBe('endpointIndependent')
  expect(activeCells[0].filtering).toBe('addressAndPortDependent')
  expect(activeCells[0].natType).toBe('portRestrictedCone')

  const filteringGroup = model.natGroups.find((g) => g.id === 'filtering')!
  expect(filteringGroup.items.map((item) => [item.probe.step, item.statusLabel, item.tone])).toEqual([
    ['changeIpAndPort', 'Blocked by NAT', 'blocked'],
    ['changePort', 'Blocked by NAT', 'blocked'],
    ['verifyChangeIpAndPort', 'Verified', 'ok'],
    ['verifyChangePort', 'Verified', 'ok'],
  ])
})

test('symmetric NAT detects port rewriting and changed mapping steps', () => {
  const report: StunReport = {
    server: '120.55.10.20:3478',
    localAddress: '192.168.1.105:54321',
    mappedAddress: '202.97.33.10:61001',
    otherAddress: '120.55.10.21:3479',
    mapping: 'addressAndPortDependent',
    filtering: 'addressAndPortDependent',
    natType: 'symmetric',
    support: 'supported',
    issue: null,
    probes: [
      probe('binding', { mappedAddress: '202.97.33.10:61001' }),
      probe('mappingAlternateIp', { mappedAddress: '202.97.33.10:61002' }),
      probe('mappingAlternatePort', { mappedAddress: '202.97.33.10:61003' }),
    ],
  }

  const model = computeStunModel(stunSnapshot('nat', report))
  expect(model.translation).toBe('portRewritten')
  expect(model.badgeTone).toBe('fail')
  const mappingGroup = model.natGroups.find((g) => g.id === 'mapping')!
  expect(mappingGroup.items.every((item) => item.mappingMatch === 'changed')).toBe(true)
})

test('multi-round STUN binding detects port drift and computes latency statistics', () => {
  const report: StunReport = {
    server: '120.55.10.20:3478',
    localAddress: '192.168.1.105:54321',
    mappedAddress: '202.97.33.10:54329',
    otherAddress: null,
    mapping: null,
    filtering: null,
    natType: null,
    support: 'notTested',
    issue: null,
    probes: [
      probe('binding', { mappedAddress: '202.97.33.10:54321', elapsedMs: 24 }),
      probe('binding', { mappedAddress: '202.97.33.10:54329', elapsedMs: 36 }),
      probe('binding', { mappedAddress: '202.97.33.10:54329', elapsedMs: 30 }),
    ],
  }

  const model = computeStunModel(stunSnapshot('stun', report))
  expect(model.stunAvgMs).toBeCloseTo(30, 5)
  expect(model.stunConsistent).toBe(false)
  expect(model.stunUniqueMapped).toBe(2)
  expect(model.badgeText).toBe('Mapping Changed')
  expect(model.badgeTone).toBe('warn')
  expect(model.stunSlots.map((slot) => slot.status)).toEqual(['ok', 'drifted', 'drifted'])
})
