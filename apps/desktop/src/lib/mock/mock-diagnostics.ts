import { backend } from '../backend'
import type { IpInfo } from '../ip-info'
import type { DnsExitReport, DiagnosticHop, DiagnosticRequest, DiagnosticSnapshot, Iperf3Transfer, StunProbe, StunReport } from '../network-diagnostics'

// Dev preview only: provides mock network diagnostic results and IP geolocation when the URL includes ?mock.
const mocked = import.meta.env.DEV && new URLSearchParams(window.location.search).has('mock')

const info = (overrides: Partial<IpInfo>): IpInfo => ({
  lan: false,
  country: null,
  asn: null,
  organization: null,
  network: null,
  ...overrides,
})

const mockIpInfos: Record<string, IpInfo> = {
  '192.168.1.1': info({ lan: true }),
  '202.97.33.10': info({ country: 'CN', asn: 4134, organization: 'Chinanet', network: '202.97.0.0/16' }),
  '202.97.90.45': info({ country: 'CN', asn: 4134, organization: 'Chinanet', network: '202.97.64.0/18' }),
  '59.43.187.12': info({ country: 'HK', asn: 4809, organization: 'China Telecom CN2', network: '59.43.0.0/16' }),
  '203.208.151.34': info({ country: 'SG', asn: 7473, organization: 'Singtel', network: '203.208.128.0/17' }),
  '129.250.3.18': info({ country: 'JP', asn: 2914, organization: 'NTT Communications', network: '129.250.0.0/16' }),
  '140.82.112.33': info({ country: 'US', asn: 36459, organization: 'GitHub, Inc.', network: '140.82.112.0/20' }),
  '172.69.134.12': info({ country: 'SG', asn: 13335, organization: 'Cloudflare, Inc.', network: '172.69.134.0/24' }),
  '74.125.19.130': info({ country: 'US', asn: 15169, organization: 'Google LLC', network: '74.125.0.0/16' }),
  '103.21.244.8': info({ country: 'HK', asn: 13335, organization: 'Cloudflare, Inc.', network: '103.21.244.0/22' }),
  '203.119.160.15': info({ country: 'JP', asn: 2516, organization: 'KDDI Corporation', network: '203.119.160.0/24' }),
  '185.228.168.9': info({ country: 'NL', asn: 41887, organization: 'CleanBrowsing', network: '185.228.168.0/23' }),
}

const seedDnsQueries = (testId: string, scope: 'system' | 'cage'): DnsExitReport['queries'] => [
  { hostname: `${testId}-a01.t.dnsleak.dev`, recordType: scope === 'cage' ? 'A' : 'System resolver', elapsedMs: 28.4, error: null },
  { hostname: `${testId}-a02.t.dnsleak.dev`, recordType: scope === 'cage' ? 'A' : 'System resolver', elapsedMs: 31.7, error: null },
  { hostname: `${testId}-q01.t.dnsleak.dev`, recordType: scope === 'cage' ? 'AAAA' : 'System resolver', elapsedMs: 34.2, error: null },
  { hostname: `${testId}-a03.t.dnsleak.dev`, recordType: scope === 'cage' ? 'A' : 'System resolver', elapsedMs: 26.9, error: null },
  { hostname: `${testId}-q02.t.dnsleak.dev`, recordType: scope === 'cage' ? 'AAAA' : 'System resolver', elapsedMs: 39.5, error: null },
  { hostname: `${testId}-a04.t.dnsleak.dev`, recordType: scope === 'cage' ? 'A' : 'System resolver', elapsedMs: 30.1, error: null },
]

const seedDnsResolvers: DnsExitReport['resolvers'] = [
  { ip: '172.69.134.12', operator: 'Cloudflare', org: 'Cloudflare, Inc.', country: 'SG', asn: 13335, ecs: null, role: 'resolver', count: 6 },
  { ip: '103.21.244.8', operator: 'Cloudflare', org: 'Cloudflare, Inc.', country: 'Hong Kong', asn: 13335, ecs: null, role: 'resolver', count: 4 },
  { ip: '74.125.19.130', operator: 'Google Public DNS', org: 'Google LLC', country: 'United States', asn: 15169, ecs: '203.208.151.0/24', role: 'resolver', count: 3 },
  { ip: '203.119.160.15', operator: null, org: null, country: 'Unknown Region', asn: null, ecs: null, role: 'resolver', count: 2 },
  { ip: '185.228.168.9', operator: 'CleanBrowsing', org: 'CleanBrowsing', country: 'NL', asn: 41887, ecs: null, role: 'observer', count: 1 },
]

const seedHops: DiagnosticHop[] = [
  {
    ttl: 1,
    reached: false,
    probes: [
      { ip: '192.168.1.1', rttMs: 1.4, upperBound: false, note: null },
      { ip: '192.168.1.1', rttMs: 1.2, upperBound: false, note: null },
      { ip: '192.168.1.1', rttMs: 1.5, upperBound: false, note: null },
    ],
  },
  {
    ttl: 2,
    reached: false,
    probes: [
      { ip: '202.97.33.10', rttMs: 8.6, upperBound: false, note: null },
      { ip: '202.97.33.10', rttMs: 9.1, upperBound: false, note: null },
      { ip: '202.97.33.10', rttMs: 8.9, upperBound: false, note: null },
    ],
  },
  {
    ttl: 3,
    reached: false,
    probes: [
      { ip: '202.97.90.45', rttMs: 16.4, upperBound: false, note: null },
      { ip: '202.97.90.45', rttMs: 17.2, upperBound: false, note: null },
      { ip: null, rttMs: null, upperBound: false, note: null },
    ],
  },
  {
    ttl: 4,
    reached: false,
    probes: [
      { ip: null, rttMs: null, upperBound: false, note: null },
      { ip: null, rttMs: null, upperBound: false, note: null },
      { ip: null, rttMs: null, upperBound: false, note: null },
    ],
  },
  {
    ttl: 5,
    reached: false,
    probes: [
      { ip: '59.43.187.12', rttMs: 34.8, upperBound: false, note: null },
      { ip: '203.208.151.34', rttMs: 52.1, upperBound: false, note: null },
      { ip: null, rttMs: null, upperBound: false, note: null },
    ],
  },
  {
    ttl: 6,
    reached: false,
    probes: [
      { ip: '129.250.3.18', rttMs: 68.5, upperBound: false, note: null },
      { ip: '129.250.3.18', rttMs: 69.2, upperBound: false, note: null },
      { ip: '129.250.3.18', rttMs: 68.9, upperBound: false, note: null },
    ],
  },
  {
    ttl: 7,
    reached: true,
    probes: [
      { ip: '140.82.112.33', rttMs: 164.2, upperBound: false, note: null },
      { ip: '140.82.112.33', rttMs: 163.8, upperBound: false, note: null },
      { ip: '140.82.112.33', rttMs: 165.1, upperBound: false, note: null },
    ],
  },
]

let seq = 1
const now = Date.now()
let snapshots: DiagnosticSnapshot[] = [
  {
    id: 'mock-trace-0',
    instanceId: 'mock',
    revision: 1,
    backend: 'mock',
    params: {
      tool: 'traceroute',
      target: 'github.com',
      family: 'auto',
      maxHops: 30,
      timeoutMs: 1000,
      attempts: 3,
      method: 'GET',
    },
    pathName: 'System route',
    state: 'completed',
    startedAt: now - 15_000,
    finishedAt: now - 11_000,
    error: null,
    report: {
      stage: 'finished',
      addresses: ['140.82.112.33'],
      selectedIp: '140.82.112.33',
      resolveMs: 14.2,
      traceMethod: 'icmp',
      traceOutcome: 'reached',
      hops: seedHops,
      samples: [],
    },
  },
  {
    id: 'mock-dns-leak-0',
    instanceId: 'mock',
    revision: 1,
    backend: 'mock',
    params: {
      tool: 'dnsLeak',
      target: 'dnsleak.dev',
      dnsScope: 'cage',
      family: 'auto',
      timeoutMs: 5000,
      attempts: 3,
      method: 'GET',
    },
    pathName: 'Direct',
    state: 'completed',
    startedAt: now - 12_000,
    finishedAt: now - 9_000,
    error: null,
    report: {
      stage: 'finished',
      addresses: [],
      selectedIp: null,
      resolveMs: null,
      samples: [],
      dnsExit: {
        provider: 'dnsleak.dev',
        scope: 'cage',
        testId: 'mock01ab23',
        expectedQueries: 6,
        observedQueries: 6,
        queries: seedDnsQueries('mock01ab23', 'cage'),
        resolvers: seedDnsResolvers,
        truncated: false,
        issue: null,
      },
    },
  },
]

async function mockDiagnostics(request: DiagnosticRequest): Promise<DiagnosticSnapshot | DiagnosticSnapshot[] | null> {
  switch (request.operation) {
    case 'list':
      return snapshots
    case 'read':
      return snapshots.find((item) => item.id === request.id) ?? null
    case 'cancel':
      snapshots = snapshots.map((item) =>
        item.id === request.id && item.state === 'running'
          ? { ...item, state: 'cancelled', finishedAt: Date.now() }
          : item,
      )
      return snapshots.find((item) => item.id === request.id) ?? null
    case 'clear':
      snapshots = snapshots.filter((item) => item.state === 'running')
      return null
    case 'start': {
      const id = `mock-trace-${seq++}`
      const startedAt = Date.now()
      const created: DiagnosticSnapshot = {
        id,
        instanceId: request.expectedInstance,
        revision: request.expectedRevision,
        backend: 'mock',
        params: request.params,
        pathName: 'System route',
        state: 'running',
        startedAt,
        finishedAt: null,
        error: null,
        report: {
          stage: 'tracing',
          addresses: ['140.82.112.33'],
          selectedIp: '140.82.112.33',
          resolveMs: 11.8,
          traceMethod: 'icmp',
          traceOutcome: null,
          hops: [],
          samples: [],
        },
      }
      snapshots = [...snapshots.filter((item) => item.params.tool !== request.params.tool), created]
      if (request.params.tool === 'pathMtu') {
        const target = request.params.target.trim().toLowerCase()
        const ipv6 = request.params.family === 'ipv6' || target.includes(':')
        const minMtu = ipv6 ? 1280 : 68
        const headerBytes = ipv6 ? 48 : 28
        const maxMtu = Math.max(minMtu, request.params.maxMtu ?? 1500)
        const targetIp = ipv6 ? '2606:4700:4700::1111' : target === '1.1.1.1' ? '1.1.1.1' : '140.82.112.33'
        const routerIp = ipv6 ? '240e:390::1' : '202.97.33.10'
        const blackhole = target.includes('blackhole')
        const directFull = target === '1.1.1.1'
        const bottleneck = ipv6 ? 1452 : 1420
        created.pathName = 'System route'
        created.report = {
          stage: 'probingMtu',
          addresses: [targetIp],
          selectedIp: targetIp,
          resolveMs: target === targetIp ? null : 8.4,
          traceMethod: 'icmp',
          traceOutcome: null,
          hops: [],
          samples: [],
          pathMtu: {
            minMtu,
            maxMtu,
            headerBytes,
            currentMtu: maxMtu,
            mtu: null,
            payloadBytes: null,
            reportedMtu: null,
            limitingRouter: null,
            limit: null,
            outcome: null,
            probes: [],
          },
        }
        type MockMtuStep = {
          delay: number
          done: boolean
          nextMtu: number | null
          mtu: number | null
          reportedMtu: number | null
          limitingRouter: string | null
          limit: 'reachedMax' | 'routerTooBig' | 'localInterface' | 'blackhole' | null
          probe: NonNullable<DiagnosticSnapshot['report']['pathMtu']>['probes'][number]
        }
        const steps: MockMtuStep[] = []
        if (blackhole) {
          const blackholeMtu = Math.min(maxMtu - 1, ipv6 ? 1380 : 1400)
          const sequence = ipv6
            ? [1500, 1280, 1390, 1335, 1363, 1377, 1384, 1381, 1379, 1380]
            : [1500, 68, 784, 1142, 1321, 1410, 1366, 1388, 1399, 1405, 1402, 1400]
          let confirmed: number | null = null
          sequence.forEach((size, index) => {
            const passed = size <= blackholeMtu
            if (passed) confirmed = confirmed === null ? size : Math.max(confirmed, size)
            const done = index === sequence.length - 1
            steps.push({
              delay: (index + 1) * 260,
              done,
              nextMtu: done ? null : sequence[index + 1],
              mtu: confirmed,
              reportedMtu: null,
              limitingRouter: null,
              limit: done ? 'blackhole' : null,
              probe: {
                sequence: index + 1,
                mtu: size,
                payloadBytes: size - headerBytes,
                attempts: passed ? 1 : 2,
                address: passed ? targetIp : null,
                rttMs: passed ? 21.5 + (index % 3) * 1.2 : null,
                outcome: passed ? 'succeeded' : 'timeout',
                reportedMtu: null,
                error: null,
              },
            })
          })
        } else if (directFull || maxMtu <= bottleneck) {
          steps.push({
            delay: 350,
            done: true,
            nextMtu: null,
            mtu: maxMtu,
            reportedMtu: null,
            limitingRouter: null,
            limit: 'reachedMax',
            probe: {
              sequence: 1,
              mtu: maxMtu,
              payloadBytes: maxMtu - headerBytes,
              attempts: 1,
              address: targetIp,
              rttMs: 14.6,
              outcome: 'succeeded',
              reportedMtu: null,
              error: null,
            },
          })
        } else {
          steps.push(
            {
              delay: 380,
              done: false,
              nextMtu: bottleneck,
              mtu: null,
              reportedMtu: bottleneck,
              limitingRouter: routerIp,
              limit: null,
              probe: {
                sequence: 1,
                mtu: maxMtu,
                payloadBytes: maxMtu - headerBytes,
                attempts: 1,
                address: routerIp,
                rttMs: 9.2,
                outcome: 'packetTooBig',
                reportedMtu: bottleneck,
                error: null,
              },
            },
            {
              delay: 820,
              done: true,
              nextMtu: null,
              mtu: bottleneck,
              reportedMtu: bottleneck,
              limitingRouter: routerIp,
              limit: 'routerTooBig',
              probe: {
                sequence: 2,
                mtu: bottleneck,
                payloadBytes: bottleneck - headerBytes,
                attempts: 1,
                address: targetIp,
                rttMs: 24.1,
                outcome: 'succeeded',
                reportedMtu: null,
                error: null,
              },
            },
          )
        }
        const accumulated: NonNullable<DiagnosticSnapshot['report']['pathMtu']>['probes'] = []
        for (const step of steps) {
          accumulated.push(step.probe)
          const probesSnapshot = [...accumulated]
          setTimeout(() => {
            snapshots = snapshots.map((item) => {
              if (item.id !== id || item.state !== 'running') return item
              return {
                ...item,
                state: step.done ? 'completed' : 'running',
                finishedAt: step.done ? Date.now() : null,
                report: {
                  ...item.report,
                  stage: step.done ? 'finished' : 'probingMtu',
                  traceOutcome: step.done ? 'found' : null,
                  pathMtu: {
                    ...item.report.pathMtu!,
                    currentMtu: step.nextMtu,
                    mtu: step.mtu,
                    payloadBytes: step.mtu !== null ? step.mtu - headerBytes : null,
                    reportedMtu: step.reportedMtu,
                    limitingRouter: step.limitingRouter,
                    limit: step.limit,
                    outcome: step.done ? 'found' : null,
                    probes: probesSnapshot,
                  },
                },
              }
            })
          }, step.delay)
        }
        return created
      }
      if (request.params.tool === 'stun') {
        const target = request.params.target.trim().toLowerCase()
        const port = request.params.port ?? 3478
        const ipv6 = request.params.family === 'ipv6' || target.includes(':')
        const serverIp = ipv6 ? '240e:390::3478' : '120.55.10.20'
        const serverAddr = ipv6 ? `[${serverIp}]:${port}` : `${serverIp}:${port}`
        const localAddr = ipv6 ? '[240e:390:1234::1a]:54321' : '192.168.1.105:54321'
        const publicIp = ipv6 ? '240e:390:1234::1a' : '202.97.33.10'
        const attempts = Math.max(1, Math.min(10, request.params.attempts || 3))
        const drift = target.includes('epygi') || target.includes('drift')
        const partialTimeout = target.includes('fitauto') || target.includes('timeout')
        created.pathName = 'Direct'
        created.report = {
          stage: 'stunBinding',
          addresses: [serverIp],
          selectedIp: serverIp,
          resolveMs: 8.6,
          samples: [],
          stun: {
            server: serverAddr,
            localAddress: localAddr,
            mappedAddress: null,
            otherAddress: null,
            mapping: null,
            filtering: null,
            natType: null,
            support: 'notTested',
            issue: null,
            probes: [],
          },
        }
        const accumulated: StunProbe[] = []
        for (let step = 1; step <= attempts; step++) {
          setTimeout(() => {
            const timedOut = partialTimeout && step === 2
            const mappedPort = drift ? 54321 + (step - 1) * 7 : 54321
            const mappedAddr = ipv6 ? `[${publicIp}]:${mappedPort}` : `${publicIp}:${mappedPort}`
            accumulated.push({
              step: 'binding',
              destination: serverAddr,
              source: timedOut ? null : serverAddr,
              mappedAddress: timedOut ? null : mappedAddr,
              responseOrigin: timedOut ? null : serverAddr,
              otherAddress: timedOut || ipv6 ? null : '120.55.10.21:3479',
              elapsedMs: timedOut ? request.params.timeoutMs : 24.5 + (step % 3) * 4.2,
              transmissions: timedOut ? 3 : partialTimeout && step === 3 ? 2 : 1,
              outcome: timedOut ? 'timeout' : 'success',
              errorCode: null,
            })
            const done = step === attempts
            const listSnapshot = [...accumulated]
            const lastOk = [...listSnapshot].reverse().find((p) => p.outcome === 'success')
            snapshots = snapshots.map((item) => {
              if (item.id !== id || item.state !== 'running') return item
              return {
                ...item,
                state: done ? 'completed' : 'running',
                finishedAt: done ? Date.now() : null,
                report: {
                  ...item.report,
                  stage: done ? 'finished' : 'stunBinding',
                  stun: {
                    ...item.report.stun!,
                    mappedAddress: lastOk?.mappedAddress ?? null,
                    otherAddress: lastOk?.otherAddress ?? null,
                    issue: done && !lastOk ? 'bindingFailed' : null,
                    probes: listSnapshot,
                  },
                },
              }
            })
          }, step * 480)
        }
        return created
      }
      if (request.params.tool === 'nat') {
        const target = request.params.target.trim().toLowerCase()
        const port = request.params.port ?? 3478
        const serverIp = '120.55.10.20'
        const otherIp = '120.55.10.21'
        const otherPort = port === 3478 ? 3479 : 3478
        const serverAddr = `${serverIp}:${port}`
        const otherAddr = `${otherIp}:${otherPort}`
        const altIpAddr = `${otherIp}:${port}`
        const altPortAddr = `${serverIp}:${otherPort}`

        const archetype: 'portRestricted' | 'fullCone' | 'restricted' | 'symmetric' | 'unsupported' | 'noNat' =
          target.includes('nonat')
            ? 'noNat'
            : target.includes('stunprotocol') || target.includes('full')
              ? 'fullCone'
              : target.includes('epygi') || target.includes('sym')
                ? 'symmetric'
                : target.includes('voipgate') || target.includes('restricted')
                  ? 'restricted'
                  : target.includes('fitauto') || target.includes('unsupported')
                    ? 'unsupported'
                    : 'portRestricted'

        const localAddr = archetype === 'noNat' ? '202.97.33.10:54321' : '192.168.1.105:54321'
        const baseMapped = archetype === 'symmetric' ? '202.97.33.10:61001' : '202.97.33.10:54321'
        const makeProbe = (
          step: StunProbe['step'],
          destination: string,
          overrides: Partial<StunProbe> = {},
        ): StunProbe => ({
          step,
          destination,
          source: destination,
          mappedAddress: baseMapped,
          responseOrigin: destination,
          otherAddress: archetype === 'unsupported' ? null : otherAddr,
          elapsedMs: 26.4,
          transmissions: 1,
          outcome: 'success',
          errorCode: null,
          ...overrides,
        })

        created.pathName = 'Direct'
        created.report = {
          stage: 'stunBinding',
          addresses: [serverIp],
          selectedIp: serverIp,
          resolveMs: 9.1,
          samples: [],
          stun: {
            server: serverAddr,
            localAddress: localAddr,
            mappedAddress: null,
            otherAddress: null,
            mapping: null,
            filtering: null,
            natType: null,
            support: 'notTested',
            issue: null,
            probes: [],
          },
        }

        type NatMockStep = {
          delay: number
          stage: string
          done: boolean
          probe: StunProbe
          patch: Partial<StunReport>
        }

        const steps: NatMockStep[] = []
        if (archetype === 'unsupported') {
          steps.push({
            delay: 500,
            stage: 'finished',
            done: true,
            probe: makeProbe('binding', serverAddr, { otherAddress: null, elapsedMs: 31.2 }),
            patch: {
              mappedAddress: baseMapped,
              otherAddress: null,
              support: 'unsupported',
              issue: 'missingOtherAddress',
            },
          })
        } else {
          const allowBoth = archetype === 'fullCone' || archetype === 'noNat'
          const allowPort = allowBoth || archetype === 'restricted'
          const finalMapping: StunReport['mapping'] =
            archetype === 'symmetric' ? 'addressAndPortDependent' : 'endpointIndependent'
          const finalFiltering: StunReport['filtering'] = allowBoth
            ? 'endpointIndependent'
            : allowPort
              ? 'addressDependent'
              : 'addressAndPortDependent'
          const finalNatType: StunReport['natType'] =
            archetype === 'noNat'
              ? 'noNat'
              : archetype === 'fullCone'
                ? 'fullCone'
                : archetype === 'restricted'
                  ? 'restrictedCone'
                  : archetype === 'symmetric'
                    ? 'symmetric'
                    : 'portRestrictedCone'

          steps.push(
            {
              delay: 350,
              stage: 'natFiltering',
              done: false,
              probe: makeProbe('binding', serverAddr, { elapsedMs: 24.8 }),
              patch: { mappedAddress: baseMapped, otherAddress: otherAddr, support: 'inconclusive' },
            },
            {
              delay: 800,
              stage: 'natFiltering',
              done: false,
              probe: makeProbe('changeIpAndPort', serverAddr, {
                source: allowBoth ? otherAddr : null,
                mappedAddress: allowBoth ? baseMapped : null,
                responseOrigin: allowBoth ? otherAddr : null,
                outcome: allowBoth ? 'success' : 'timeout',
                elapsedMs: allowBoth ? 29.1 : 1200,
                transmissions: allowBoth ? 1 : 3,
              }),
              patch: {},
            },
            {
              delay: 1250,
              stage: 'stunBinding',
              done: false,
              probe: makeProbe('changePort', serverAddr, {
                source: allowPort ? altPortAddr : null,
                mappedAddress: allowPort ? baseMapped : null,
                responseOrigin: allowPort ? altPortAddr : null,
                outcome: allowPort ? 'success' : 'timeout',
                elapsedMs: allowPort ? 27.4 : 1200,
                transmissions: allowPort ? 1 : 3,
              }),
              patch: {},
            },
            {
              delay: 1600,
              stage: 'natMapping',
              done: false,
              probe: makeProbe('bindingControl', serverAddr, { elapsedMs: 23.5 }),
              patch: {},
            },
            {
              delay: 1950,
              stage: 'natMapping',
              done: false,
              probe: makeProbe('mappingAlternateIp', altIpAddr, {
                mappedAddress: archetype === 'symmetric' ? '202.97.33.10:61002' : baseMapped,
                elapsedMs: 28.9,
              }),
              patch: {},
            },
            {
              delay: 2300,
              stage: 'natMapping',
              done: false,
              probe: makeProbe('mappingAlternatePort', otherAddr, {
                mappedAddress: archetype === 'symmetric' ? '202.97.33.10:61003' : baseMapped,
                elapsedMs: 30.2,
              }),
              patch: { mapping: finalMapping },
            },
            {
              delay: 2650,
              stage: allowBoth ? 'finished' : 'natFiltering',
              done: allowBoth,
              probe: makeProbe('mappingPrimaryAlternatePort', altPortAddr, {
                mappedAddress: archetype === 'symmetric' ? '202.97.33.10:61004' : baseMapped,
                elapsedMs: 26.1,
              }),
              patch: allowBoth
                ? {
                    mapping: finalMapping,
                    filtering: finalFiltering,
                    natType: finalNatType,
                    support: 'supported',
                  }
                : { mapping: finalMapping },
            },
          )
          if (!allowBoth) {
            steps.push({
              delay: 3000,
              stage: allowPort ? 'finished' : 'natFiltering',
              done: allowPort,
              probe: makeProbe('verifyChangeIpAndPort', serverAddr, {
                source: otherAddr,
                responseOrigin: otherAddr,
                elapsedMs: 29.6,
              }),
              patch: allowPort
                ? {
                    mapping: finalMapping,
                    filtering: finalFiltering,
                    natType: finalNatType,
                    support: 'supported',
                  }
                : {},
            })
          }
          if (!allowPort) {
            steps.push({
              delay: 3350,
              stage: 'finished',
              done: true,
              probe: makeProbe('verifyChangePort', serverAddr, {
                source: altPortAddr,
                responseOrigin: altPortAddr,
                elapsedMs: 28.3,
              }),
              patch: {
                mapping: finalMapping,
                filtering: finalFiltering,
                natType: finalNatType,
                support: 'supported',
              },
            })
          }
        }

        const accumulated: StunProbe[] = []
        for (const step of steps) {
          setTimeout(() => {
            accumulated.push(step.probe)
            const listSnapshot = [...accumulated]
            snapshots = snapshots.map((item) => {
              if (item.id !== id || item.state !== 'running') return item
              return {
                ...item,
                state: step.done ? 'completed' : 'running',
                finishedAt: step.done ? Date.now() : null,
                report: {
                  ...item.report,
                  stage: step.stage,
                  stun: {
                    ...item.report.stun!,
                    ...step.patch,
                    probes: listSnapshot,
                  },
                },
              }
            })
          }, step.delay)
        }
        return created
      }
      if (request.params.tool === 'ping') {
        const target = request.params.target.trim().toLowerCase()
        const ipv6 = request.params.family === 'ipv6' || target.includes(':')
        const targetIp = ipv6 ? '2606:4700:4700::1111' : target === '1.1.1.1' ? '1.1.1.1' : '140.82.112.33'
        const attempts = Math.max(1, Math.min(10, request.params.attempts || 10))
        const lossy = target.includes('loss')
        const allTimeout = target.includes('timeout')
        const clean = target === '1.1.1.1'
        created.pathName = 'System route'
        created.report = {
          stage: 'pinging',
          addresses: [targetIp],
          selectedIp: targetIp,
          resolveMs: target === targetIp ? null : 7.8,
          traceMethod: 'icmp',
          traceOutcome: null,
          hops: [],
          samples: [],
          ping: {
            sent: 1,
            received: 0,
            failed: 0,
            pending: 1,
            lossPercent: null,
            minMs: null,
            avgMs: null,
            maxMs: null,
            stddevMs: null,
            jitterMs: null,
          },
        }
        const series = [18.4, 19.2, 17.9, 21.5, 48.6, 18.8, 19.6, 18.1, 20.3, 19.0]
        const accumulated: DiagnosticSnapshot['report']['samples'] = []
        const computeSummary = (sent: number, list: DiagnosticSnapshot['report']['samples']) => {
          const ok = list.filter((item) => item.error === null).map((item) => item.elapsedMs)
          const received = ok.length
          const failed = list.length - received
          const pending = Math.max(0, sent - list.length)
          const avg = ok.length > 0 ? ok.reduce((sum, v) => sum + v, 0) / ok.length : null
          const min = ok.length > 0 ? Math.min(...ok) : null
          const max = ok.length > 0 ? Math.max(...ok) : null
          const stddev =
            avg !== null
              ? Math.sqrt(ok.reduce((sum, v) => sum + (v - avg) ** 2, 0) / ok.length)
              : null
          const diffs: number[] = []
          for (let i = 1; i < list.length; i++) {
            if (list[i - 1].error === null && list[i].error === null) {
              diffs.push(Math.abs(list[i].elapsedMs - list[i - 1].elapsedMs))
            }
          }
          const jitter = diffs.length > 0 ? diffs.reduce((sum, v) => sum + v, 0) / diffs.length : null
          return {
            sent,
            received,
            failed,
            pending,
            lossPercent: list.length > 0 ? (failed / list.length) * 100 : null,
            minMs: min,
            avgMs: avg,
            maxMs: max,
            stddevMs: stddev,
            jitterMs: jitter,
          }
        }
        for (let step = 1; step <= attempts; step++) {
          setTimeout(() => {
            const dropped =
              allTimeout || (lossy && (step === 2 || step === 4 || step === 7)) || (!clean && !lossy && attempts >= 6 && step === 4)
            const rtt = clean ? 14.2 + (step % 3) * 0.7 : series[(step - 1) % series.length]
            accumulated.push({
              sequence: step,
              elapsedMs: dropped ? request.params.timeoutMs : rtt,
              connectMs: null,
              tlsMs: null,
              responseHeadMs: null,
              statusCode: null,
              tlsVersion: null,
              bodyBytes: 0,
              bodyTruncated: false,
              errorKind: dropped ? 'timeout' : null,
              error: dropped ? 'No response' : null,
            })
            const done = step === attempts
            const sentNext = done ? attempts : step + 1
            const listSnapshot = [...accumulated]
            snapshots = snapshots.map((item) => {
              if (item.id !== id || item.state !== 'running') return item
              return {
                ...item,
                state: done ? 'completed' : 'running',
                finishedAt: done ? Date.now() : null,
                report: {
                  ...item.report,
                  stage: done ? 'finished' : 'pinging',
                  samples: listSnapshot,
                  ping: computeSummary(sentNext, listSnapshot),
                },
              }
            })
          }, step * 320)
        }
        return created
      }
      if (request.params.tool === 'tcp') {
        const target = request.params.target.trim().toLowerCase()
        const targetIp = target === '127.0.0.1' ? '127.0.0.1' : '140.82.112.33'
        const attempts = Math.max(1, Math.min(10, request.params.attempts || 3))
        const refused = target.includes('refused')
        const timedOut = target.includes('timeout')
        const flaky = target.includes('flaky')
        created.pathName = 'Direct'
        created.report = {
          stage: 'connecting',
          addresses: [targetIp],
          selectedIp: targetIp,
          resolveMs: target === targetIp ? null : 6.4,
          samples: [],
        }
        const accumulated: DiagnosticSnapshot['report']['samples'] = []
        for (let step = 1; step <= attempts; step++) {
          setTimeout(() => {
            const failKind = refused
              ? 'refused'
              : timedOut || (flaky && step === 2)
                ? 'timeout'
                : null
            const connectMs = failKind ? null : 21.4 + (step % 3) * 3.8
            accumulated.push({
              sequence: step,
              elapsedMs:
                failKind === 'refused'
                  ? 1.8
                  : failKind === 'timeout'
                    ? request.params.timeoutMs
                    : connectMs!,
              connectMs,
              tlsMs: null,
              responseHeadMs: null,
              statusCode: null,
              tlsVersion: null,
              bodyBytes: 0,
              bodyTruncated: false,
              errorKind: failKind,
              error:
                failKind === 'refused'
                  ? 'Connection refused'
                  : failKind === 'timeout'
                    ? 'Connection timed out'
                    : null,
            })
            const done = step === attempts
            const listSnapshot = [...accumulated]
            snapshots = snapshots.map((item) => {
              if (item.id !== id || item.state !== 'running') return item
              return {
                ...item,
                state: done ? 'completed' : 'running',
                finishedAt: done ? Date.now() : null,
                report: {
                  ...item.report,
                  stage: done ? 'finished' : 'connecting',
                  samples: listSnapshot,
                },
              }
            })
          }, step * 450)
        }
        return created
      }
      if (request.params.tool === 'http') {
        const target = request.params.target.trim().toLowerCase()
        const isHttps = target.startsWith('https://')
        const tlsFail = target.includes('tls-fail')
        const statusCode = target.includes('404') ? 404 : target.includes('500') ? 500 : 200
        created.pathName = request.params.proxyId ? 'Demo Proxy' : 'Direct'
        created.report = {
          stage: 'resolving',
          addresses: [],
          selectedIp: null,
          resolveMs: null,
          samples: [],
        }
        const timeline = [
          {
            delay: 400,
            apply: (item: DiagnosticSnapshot): DiagnosticSnapshot => ({
              ...item,
              report: {
                ...item.report,
                stage: 'connecting',
                addresses: ['140.82.112.33'],
                selectedIp: '140.82.112.33',
                resolveMs: 11.4,
              },
            }),
          },
          ...(isHttps
            ? [
                {
                  delay: 950,
                  apply: (item: DiagnosticSnapshot): DiagnosticSnapshot => ({
                    ...item,
                    report: { ...item.report, stage: 'tls' },
                  }),
                },
              ]
            : []),
          ...(!tlsFail
            ? [
                {
                  delay: isHttps ? 1450 : 950,
                  apply: (item: DiagnosticSnapshot): DiagnosticSnapshot => ({
                    ...item,
                    report: { ...item.report, stage: 'response' },
                  }),
                },
              ]
            : []),
          {
            delay: tlsFail ? 1500 : isHttps ? 2100 : 1550,
            apply: (item: DiagnosticSnapshot): DiagnosticSnapshot => ({
              ...item,
              state: 'completed',
              finishedAt: Date.now(),
              report: {
                ...item.report,
                stage: 'finished',
                samples: [
                  tlsFail
                    ? {
                        sequence: 1,
                        elapsedMs: 92.6,
                        connectMs: 28.4,
                        tlsMs: null,
                        responseHeadMs: null,
                        statusCode: null,
                        tlsVersion: null,
                        bodyBytes: 0,
                        bodyTruncated: false,
                        errorKind: 'tls',
                        error: 'TLS handshake failed; check the certificate and target service',
                      }
                    : {
                        sequence: 1,
                        elapsedMs: isHttps ? 186.4 : 134.2,
                        connectMs: 28.4,
                        tlsMs: isHttps ? 41.2 : null,
                        responseHeadMs: isHttps ? 158.6 : 109.5,
                        statusCode,
                        tlsVersion: isHttps ? 'TLSv1_3' : null,
                        bodyBytes: request.params.method === 'HEAD' ? 0 : 18432,
                        bodyTruncated: false,
                        errorKind: null,
                        error: null,
                      },
                ],
              },
            }),
          },
        ]
        for (const step of timeline) {
          setTimeout(() => {
            snapshots = snapshots.map((item) =>
              item.id !== id || item.state !== 'running' ? item : step.apply(item),
            )
          }, step.delay)
        }
        return created
      }
      if (request.params.tool === 'ech') {
        const target = request.params.target.trim().toLowerCase()
        const blocked = target.includes('block')
        const noDiscovery = target.includes('nodiscovery')
        created.pathName = 'Direct'
        created.report = {
          stage: 'probingEch',
          addresses: [],
          selectedIp: null,
          resolveMs: null,
          samples: [],
        }
        setTimeout(() => {
          const address = '192.0.2.10'
          snapshots = snapshots.map((item) => {
            if (item.id !== id || item.state !== 'running') return item
            return {
              ...item,
              state: 'completed',
              finishedAt: Date.now(),
              report: {
                ...item.report,
                stage: 'finished',
                addresses: noDiscovery ? [] : [address],
                selectedIp: noDiscovery ? null : address,
                ech: {
                  target: request.params.target,
                  interface: 'en0',
                  endpoint: noDiscovery ? null : `${address}:443`,
                  baseline: noDiscovery ? null : { status: 'success' },
                  ech: noDiscovery
                    ? { status: 'failed', stage: 'discovery', message: 'No usable ECH configuration found' }
                    : blocked
                      ? { status: 'failed', stage: 'handshake', message: 'Handshake timed out' }
                      : { status: 'success' },
                  transparentProxyVerified: false,
                },
              },
            }
          })
        }, 1100)
        return created
      }
      if (request.params.tool === 'dns') {
        const addresses = ['140.82.112.33', '103.21.244.8']
        created.pathName = 'System DNS'
        created.state = 'completed'
        created.finishedAt = Date.now()
        created.report = {
          stage: 'finished',
          addresses,
          selectedIp: null,
          resolveMs: 11.8,
          samples: [],
          dns: {
            geoIpBuildEpoch: Date.UTC(2026, 8, 29) / 1000,
            siteCategories: ['GITHUB', 'GELOCATION-!CN'],
            addresses: addresses.map((ip) => ({
              ...mockIpInfos[ip],
              ip,
              fakeIp: false,
              geoIpNetwork: ip === addresses[0] ? '140.82.112.0/20' : '103.21.244.0/22',
              geoIpTags: ip === addresses[0] ? [] : ['cloudflare'],
            })),
          },
        }
        return created
      }
      if (request.params.tool === 'egress') {
        const target = request.params.target.trim()
        if (target) {
          const infoMatch = mockIpInfos[target]
          const isV6 = target.includes(':')
          const lan = infoMatch?.lan ?? /^(10\.|127\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|fe80:|fc|fd|::1$)/i.test(target)
          created.pathName = 'Local query'
          created.state = 'completed'
          created.finishedAt = Date.now()
          created.report = {
            stage: 'finished',
            addresses: [target],
            selectedIp: target,
            resolveMs: null,
            samples: [],
            egress: {
              mode: 'lookup',
              local: null,
              ipv4: null,
              ipv6: null,
              lookup: {
                ip: target,
                family: isV6 ? 'ipv6' : 'ipv4',
                lan,
                country: lan ? null : (infoMatch?.country ?? 'US'),
                asn: lan ? null : (infoMatch?.asn ?? 13335),
                organization: lan ? null : (infoMatch?.organization ?? 'Cloudflare, Inc.'),
                network: lan ? null : (infoMatch?.network ?? null),
              },
              networkIdentity: null,
            },
          }
          snapshots = [...snapshots.filter((item) => item.params.tool !== 'egress'), created]
          return created
        }
        created.pathName = 'Direct'
        created.report.addresses = []
        created.report.selectedIp = null
        created.report.resolveMs = null
        created.report.stage = 'probingEgress'
        setTimeout(() => {
          snapshots = snapshots.map((item) =>
            item.id !== id || item.state !== 'running'
              ? item
              : {
                  ...item,
                  state: 'completed',
                  finishedAt: Date.now(),
                  report: {
                    ...item.report,
                    stage: 'finished',
                    egress: {
                      mode: 'local',
                      local: {
                        configuredInterface: null,
                        interface: 'en0',
                        service: 'Wi-Fi',
                        ipv4: '192.168.1.105',
                        ipv6: '240e:390:1234:5678::1a',
                      },
                      ipv4: request.params.family === 'ipv6' ? null : {
                        family: 'ipv4',
                        status: 'ok',
                        publicIp: '202.97.33.10',
                        localIp: '192.168.1.105',
                        interface: 'en0',
                        service: 'Wi-Fi',
                        country: 'CN',
                        region: 'Shanghai',
                        city: 'Shanghai',
                        asn: 4134,
                        organization: 'Chinanet',
                        network: '202.97.0.0/16',
                        serverLocation: 'Hong Kong · HKG',
                        provider: 'speed.cloudflare.com',
                        latencyMs: 38.4,
                        error: null,
                      },
                      ipv6: request.params.family === 'ipv4' ? null : {
                        family: 'ipv6',
                        status: 'ok',
                        publicIp: '240e:390:1234:5678::1a',
                        localIp: '240e:390:1234:5678::1a',
                        interface: 'en0',
                        service: 'Wi-Fi',
                        country: 'CN',
                        region: 'Shanghai',
                        city: 'Shanghai',
                        asn: 4134,
                        organization: 'Chinanet',
                        network: '240e:390::/24',
                        serverLocation: 'Hong Kong · HKG',
                        provider: 'speed.cloudflare.com',
                        latencyMs: 42.1,
                        error: null,
                      },
                      lookup: null,
                      networkIdentity: 'mock-network-1',
                    },
                  },
                },
          )
        }, 300)
        return created
      }
      if (request.params.tool === 'iperf3') {
        const duration = request.params.iperf3?.durationSecs ?? 10
        const direction = request.params.iperf3?.direction ?? 'download'
        const empty = (): Iperf3Transfer => ({ bytes: 0, bitsPerSecond: 0, peerBytes: null, peerBitsPerSecond: null, intervals: [] })
        created.pathName = 'Direct'
        created.report.addresses = [request.params.target]
        created.report.selectedIp = request.params.target
        created.report.resolveMs = null
        created.report.stage = 'connecting'
        created.report.iperf3 = { elapsedSecs: 0, upload: direction !== 'download' ? empty() : null, download: direction !== 'upload' ? empty() : null }
        for (let step = 1; step <= duration * 4; step++) {
          setTimeout(() => {
            snapshots = snapshots.map((item) => {
              if (item.id !== id || item.state !== 'running') return item
              const previous = item.report.iperf3!
              const elapsedSecs = step / 4
              const done = step === duration * 4
              const advance = (transfer: Iperf3Transfer | null, base: number): Iperf3Transfer | null => {
                if (!transfer) return null
                const bitsPerSecond = (base + 25 * Math.sin(step / 3)) * 1e6
                const bytes = Math.round(bitsPerSecond / 8 / 4)
                const total = transfer.bytes + bytes
                return { bytes: total, bitsPerSecond: total * 8 / elapsedSecs,
                  peerBytes: done ? total : null, peerBitsPerSecond: done ? total * 8 / elapsedSecs : null,
                  intervals: [...transfer.intervals, { startSecs: elapsedSecs - 0.25, endSecs: elapsedSecs, bytes, bitsPerSecond }],
                }
              }
              return { ...item, state: done ? 'completed' : 'running', finishedAt: done ? Date.now() : null,
                report: { ...item.report, stage: done ? 'finished' : 'speedTesting', iperf3: {
                  elapsedSecs, upload: advance(previous.upload, 70), download: advance(previous.download, 150),
                } } }
            })
          }, step * 250)
        }
        return created
      }
      if (request.params.tool === 'dnsLeak') {
        const scope = request.params.dnsScope ?? 'system'
        const testId = `mock${String(seq).padStart(6, '0')}`
        const queries = seedDnsQueries(testId, scope)
        created.pathName = 'Direct'
        created.report.addresses = []
        created.report.selectedIp = null
        created.report.resolveMs = null
        created.report.stage = 'dnsLeakCreating'
        created.report.dnsExit = {
          provider: 'dnsleak.dev',
          scope,
          testId: null,
          expectedQueries: 0,
          observedQueries: 0,
          queries: [],
          resolvers: [],
          truncated: false,
          issue: null,
        }
        const steps = [
          { delay: 450, stage: 'dnsLeakResolving', queryCount: 2, observedQueries: 1, resolverCount: 1 },
          { delay: 1100, stage: 'dnsLeakResolving', queryCount: 4, observedQueries: 3, resolverCount: 3 },
          { delay: 1750, stage: 'dnsLeakCollecting', queryCount: queries.length, observedQueries: 5, resolverCount: 4 },
          { delay: 2400, stage: 'finished', queryCount: queries.length, observedQueries: queries.length, resolverCount: seedDnsResolvers.length },
        ]
        for (const step of steps) {
          setTimeout(() => {
            snapshots = snapshots.map((item) => {
              if (item.id !== id || item.state !== 'running') return item
              const done = step.stage === 'finished'
              return {
                ...item,
                state: done ? 'completed' : 'running',
                finishedAt: done ? Date.now() : null,
                report: {
                  ...item.report,
                  stage: step.stage,
                  dnsExit: {
                    ...item.report.dnsExit!,
                    testId,
                    expectedQueries: queries.length,
                    observedQueries: step.observedQueries,
                    queries: queries.slice(0, step.queryCount),
                    resolvers: seedDnsResolvers.slice(0, step.resolverCount),
                  },
                },
              }
            })
          }, step.delay)
        }
        return created
      }
      seedHops.forEach((_, index) => {
        setTimeout(() => {
          snapshots = snapshots.map((item) => {
            if (item.id !== id || item.state !== 'running') return item
            const nextHops = seedHops.slice(0, index + 1)
            const done = index === seedHops.length - 1
            return {
              ...item,
              state: done ? 'completed' : 'running',
              finishedAt: done ? Date.now() : null,
              report: {
                ...item.report,
                stage: done ? 'finished' : 'tracing',
                traceOutcome: done ? 'reached' : null,
                hops: nextHops,
              },
            }
          })
        }, (index + 1) * 550)
      })
      return created
    }
  }
}

export const diagnosticsMocked = mocked
export const diagnosticsCall = mocked ? mockDiagnostics : backend?.networkDiagnostics
export const mockDiagnosticIpInfo = mocked ? async (ip: string) => mockIpInfos[ip] ?? null : undefined
