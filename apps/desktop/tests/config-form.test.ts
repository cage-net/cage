import { expect, test } from 'bun:test'
import {
  changeDnsType,
  changeInboundType,
  cleanDnsServer,
  cleanInbounds,
  cleanSettings,
  dnsServerError,
  inboundsError,
  privacyError,
  settingsError,
  applicationFilterError,
  normalizeApplicationFilter,
} from '../src/lib/config-form'

test('application filter preserves mode and lists and rejects invalid names', () => {
  const next = cleanSettings({ applicationFilter: { mode: 'include', include: [' curl.exe ', '', 'Example.exe'], exclude: ['Other.exe'] } })
  expect(next.applicationFilter).toEqual({ mode: 'include', include: ['curl.exe', 'Example.exe'], exclude: ['Other.exe'] })
  expect(settingsError(next)).toBeNull()
  for (const mode of ['all', 'include', 'exclude']) expect(applicationFilterError({ mode, include: [], exclude: [] })).toBeNull()
  for (const value of [null, [], { mode: 'other' }, { processNames: '*.exe' }, { processNames: ['*.exe'] }, { processNames: ['C:\\app.exe'] }, { exclude: ['*.exe'] }, { bundleIds: [] }]) expect(applicationFilterError(value)).not.toBeNull()
})

test('cleanSettings preserves zero mark, strips empty lines, and supports multiple listen addresses', () => {
  const next = cleanSettings({
    bypassDscp: 0,
    bypassCidr: [' 10.0.0.0/8 ', '', 'fc00::/7'],
    dns: {
      upstream: [{ name: ' DNS ', type: 'udp', server: ' 1.1.1.1 ' }],
      listen: ['127.0.0.1:53', '[::1]:53'],
    },
  })
  expect(next.bypassDscp).toBe(0)
  expect(next.bypassCidr).toEqual(['10.0.0.0/8', 'fc00::/7'])
  expect(next.dns?.upstream[0]).toMatchObject({ name: 'DNS', server: '1.1.1.1', bootstrap: [] })
  expect(settingsError(next)).toBeNull()
})

test('saving DNS settings preserves encrypted listeners and validates ports per transport', () => {
  const tls = { certRef: 'dns' }
  const listen = [
    ' 127.0.0.1:53 ',
    { type: 'dot' as const, address: '[::]:853', tls },
    { type: 'doq' as const, address: '[::]:853', tls, allowPublic: true },
  ]
  const next = cleanSettings({ dns: { listen, upstream: [{ name: 'system', type: 'system' }] } })
  expect(next.dns?.listen).toEqual(['127.0.0.1:53', ...listen.slice(1)])
  expect(settingsError(next)).toBeNull()
  next.dns?.listen.push('[::]:853')
  expect(settingsError(next)).not.toBeNull()
})

test('switching DNS protocol clears mutually exclusive fields and keeps only name and type for system', () => {
  const doh = changeDnsType(
    { name: 'DNS', type: 'udp', server: '1.1.1.1', port: 53, bootstrap: ['1.1.1.1'], outbound: 'Proxy' },
    'doh',
  )
  expect(doh).not.toHaveProperty('server')
  expect(doh).not.toHaveProperty('port')
  expect(doh.bootstrap).toEqual(['1.1.1.1'])
  const dot = changeDnsType({ ...doh, url: 'https://example.com/dns-query' }, 'dot')
  expect(dot).not.toHaveProperty('url')
  expect(dot.port).toBe(853)
  expect(changeDnsType(dot, 'system')).toEqual({ name: 'DNS', type: 'system' })
})

test('disabling optional settings omits DNS and controller from output', () => {
  const next = JSON.parse(JSON.stringify(cleanSettings({ dns: undefined, controller: undefined })))
  expect(next).not.toHaveProperty('dns')
  expect(next).not.toHaveProperty('controller')
  expect(next.bypassDscp).toBe(0)
})

test('DNS routing preserves rules on save and rejects missing or duplicate upstreams and empty matchers', () => {
  const routing = {
    rules: [{ match: { 'domain.suffix': ['google.com'] }, upstream: ['GOOGLE'] }],
    fallback: ['ali'],
  }
  const make = (value: typeof routing) => cleanSettings({ dns: {
    upstream: [
      { name: 'google', type: 'udp', server: '8.8.8.8' },
      { name: 'ali', type: 'udp', server: '223.5.5.5' },
    ],
    routing: value,
  } })
  const next = make(routing)
  expect(next.dns?.routing).toEqual(routing)
  expect(settingsError(next)).toBeNull()
  for (const fallback of [[], ['missing'], ['ali', 'ALI']])
    expect(settingsError(make({ ...routing, fallback }))).not.toBeNull()
  expect(settingsError(make({ ...routing, rules: [{ match: { 'domain.suffix': [] }, upstream: ['google'] }] }))).not.toBeNull()
  expect(settingsError(make({ ...routing, rules: [{ ...routing.rules[0], upstream: ['missing'] }] }))).not.toBeNull()
})

test('rejects invalid CIDRs, empty DNS upstreams, and duplicate server names', () => {
  for (const cidr of ['10.0.0.0', '10.0.0.0/33', '300.0.0.0/8', '::/129', '::/64/1'])
    expect(settingsError(cleanSettings({ bypassCidr: [cidr] }))).not.toBeNull()
  expect(settingsError(cleanSettings({ dns: { upstream: [] } }))).not.toBeNull()
  expect(
    settingsError(
      cleanSettings({
        dns: {
          upstream: [
            { name: 'dns', type: 'system' },
            { name: 'DNS', type: 'system' },
          ],
        },
      }),
    ),
  ).not.toBeNull()
})

test('switching inbound type clears fields from the previous type', () => {
  const tun = changeInboundType(
    { name: 'entry', type: 'transparent', listen: '0.0.0.0:12345', bypassMark: 255 },
    'tun',
  )
  expect(tun).not.toHaveProperty('listen')
  expect(tun).not.toHaveProperty('bypassMark')
  const mixed = changeInboundType(tun, 'mixed')
  for (const field of ['interfaceName', 'bypassInterface', 'bypassMark'])
    expect(mixed).not.toHaveProperty(field)
})

test('VLESS inbound Vision users require TCP + TLS and omit empty flow from config', () => {
  const uuid = '00000000-0000-0000-0000-000000000007'
  const tls = { certificate: 'cert.pem', privateKey: 'key.pem' }
  const [vision] = cleanInbounds([{ name: 'vless', type: 'vless', listen: '0.0.0.0:443', users: [{ uuid, flow: 'xtls-rprx-vision' }], tls }])
  expect(inboundsError([vision])).toBeNull()
  const [plain] = cleanInbounds([{ name: 'vless', type: 'vless', listen: '0.0.0.0:443', users: [{ uuid, flow: '' }], tls }])
  expect(plain.type === 'vless' && plain.users[0]).not.toHaveProperty('flow', '')
  if (vision.type !== 'vless') throw new Error('unexpected inbound type')
  expect(inboundsError([{ ...vision, tls: undefined }])).not.toBeNull()
  expect(inboundsError([{ ...vision, network: 'ws', wsPath: '/' }])).not.toBeNull()
})

test('multi-address inbounds preserve IPv6 and reject duplicate names, equivalent addresses, and invalid TUN egress', () => {
  const next = cleanInbounds([
    { name: ' main ', type: 'mixed', listen: [' 127.0.0.1:1080 ', '', '[::1]:1080'] },
  ])
  expect(next[0]).toEqual({ name: 'main', type: 'mixed', listen: ['127.0.0.1:1080', '[::1]:1080'] })
  expect(inboundsError(next)).toBeNull()
  expect(cleanInbounds([{ name: 'main', type: 'mixed', listen: ['127.0.0.1:1080', ''] }])[0]).toHaveProperty(
    'listen',
    '127.0.0.1:1080',
  )
  expect(inboundsError([...next, { name: 'MAIN', type: 'mixed', listen: '127.0.0.1:1081' }])).not.toBeNull()
  expect(
    inboundsError([{ name: 'main', type: 'mixed', listen: ['[::1]:1080', '[0:0:0:0:0:0:0:1]:1080'] }]),
  ).not.toBeNull()
  expect(
    inboundsError([{ name: 'tun', type: 'tun', interfaceName: 'utun9', bypassInterface: 'utun9' }]),
  ).not.toBeNull()
  expect(inboundsError([{ name: 'tun', type: 'tun', interfaceName: 'utun9', bypassMark: 0 }])).not.toBeNull()
})

test('HTTP / SOCKS5 inbounds support wildcard and interface-specific bind addresses', () => {
  for (const listen of ['0.0.0.0:1080', '[::]:1080', '192.168.1.2:1080', '[fd00::1]:1080', ['127.0.0.1:1080', '0.0.0.0:1081', '[::]:1082']]) {
    expect(inboundsError([{ name: 'main', type: 'mixed', listen }])).toBeNull()
  }
  for (const listen of ['0.0.0.0:0', '[::]:65536', ['0.0.0.0:1080', '0.0.0.0:1080']]) {
    expect(inboundsError([{ name: 'main', type: 'mixed', listen }])).not.toBeNull()
  }
})

test('DNS server validation checks name, protocol, address, port, and bootstrap resolvers', () => {
  const existing = [{ name: 'primary', type: 'system' as const }]
  expect(dnsServerError({ name: '', type: 'system' }, existing)).not.toBeNull()
  expect(dnsServerError({ name: 'PRIMARY', type: 'system' }, existing)).not.toBeNull()
  expect(dnsServerError({ name: 'PRIMARY', type: 'system' }, existing, 0)).toBeNull()
  expect(dnsServerError({ name: 'local', type: 'system' }, existing)).toBeNull()

  for (const url of ['', 'http://example.com', 'https://user:pass@example.com/dns-query']) {
    expect(dnsServerError({ name: 'doh', type: 'doh', url, bootstrap: ['1.1.1.1'] }, existing)).not.toBeNull()
  }
  expect(dnsServerError({ name: 'doh', type: 'doh', url: 'https://example.com/dns-query' }, existing)).not.toBeNull()
  expect(
    dnsServerError(
      { name: 'doh', type: 'doh', url: 'https://example.com/dns-query', bootstrap: ['invalid'] },
      existing,
    ),
  ).not.toBeNull()
  expect(
    dnsServerError(
      { name: 'doh', type: 'doh', url: 'https://example.com/dns-query', bootstrap: ['1.1.1.1'] },
      existing,
    ),
  ).toBeNull()

  expect(dnsServerError({ name: 'udp', type: 'udp', server: '' }, existing)).not.toBeNull()
  expect(dnsServerError({ name: 'udp', type: 'udp', server: '1.1.1.1', port: 0 }, existing)).not.toBeNull()
  expect(dnsServerError({ name: 'udp', type: 'udp', server: '1.1.1.1', port: 53 }, existing)).toBeNull()

  const cleaned = cleanDnsServer({
    name: '  doh-node  ',
    type: 'doh',
    url: ' https://example.com/dns-query ',
    bootstrap: [' 1.1.1.1 ', ''],
    serverName: ' example.com ',
    outbound: ' DIRECT ',
  })
  expect(cleaned).toEqual({
    name: 'doh-node',
    type: 'doh',
    url: 'https://example.com/dns-query',
    bootstrap: ['1.1.1.1'],
    serverName: 'example.com',
    outbound: 'DIRECT',
  })
})

test('DNS routing cleans multi-line matchers and preserves rule and upstream order', () => {
  const next = cleanSettings({ dns: {
    upstream: [{ name: 'primary', type: 'system' }, { name: 'secondary', type: 'system' }],
    routing: {
      fallback: ['secondary', 'primary'],
      rules: [
        { match: { 'domain.name': [' example.com ', '', ' api.example.com '] }, upstream: ['secondary', 'primary'] },
        { match: { 'domain.geo': [' cn '] }, upstream: ['primary'] },
      ],
    },
  } })
  expect(next.dns?.routing).toEqual({
    fallback: ['secondary', 'primary'],
    rules: [
      { match: { 'domain.name': ['example.com', 'api.example.com'] }, upstream: ['secondary', 'primary'] },
      { match: { 'domain.geo': ['cn'] }, upstream: ['primary'] },
    ],
  })
  expect(settingsError(next)).toBeNull()
  const empty = cleanSettings({ dns: { ...next.dns!, routing: { fallback: ['primary'], rules: [{ match: { 'domain.name': [' ', ''] }, upstream: ['primary'] }] } } })
  expect(settingsError(empty)).not.toBeNull()
})

test('bypassPorts accepts only valid integer arrays', () => {
  expect(settingsError(cleanSettings({ bypassPorts: [1, 443, 65535] }))).toBeNull()
  for (const port of [0, -1, 65536, 1.5, '443']) {
    expect(settingsError(cleanSettings({ bypassPorts: [port] as number[] }))).not.toBeNull()
  }
})

test('Cage Cable inbound cleaning and validation enforce direct TLS, plaintext CDN, and PSK constraints', () => {
  const uuid = '00000000-0000-0000-0000-000000000007'
  const psk = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
  const tls = { certificate: 'cert.pem', privateKey: 'key.pem' }
  const created = changeInboundType({ name: 'cable', type: 'mixed', listen: '127.0.0.1:1080' }, 'cage-cable')
  expect(created).toMatchObject({ type: 'cage-cable', access: 'direct', listen: '127.0.0.1:443' })

  const [direct] = cleanInbounds([{
    name: ' cable ',
    type: 'cage-cable',
    listen: '0.0.0.0:443',
    access: 'direct',
    serviceId: ' edge.example.com ',
    path: ' ',
    users: [{ uuid: ` ${uuid} `, password: ` ${psk} ` }],
    tls,
  }])
  expect(direct).toMatchObject({ name: 'cable', serviceId: 'edge.example.com', path: undefined })
  expect(inboundsError([direct])).toBeNull()
  if (direct.type !== 'cage-cable') throw new Error('unexpected inbound type')
  expect(inboundsError([{ ...direct, tls: undefined }])).not.toBeNull()
  expect(inboundsError([{ ...direct, access: 'cdn', tls: undefined }])).toBeNull()
  expect(inboundsError([{ ...direct, users: [{ uuid, password: '' }] }])).not.toBeNull()
})

test('Cage Wire inbound cleaning and validation enforce required serviceId, TLS, PSK, and rotated key constraints', () => {
  const uuid = '00000000-0000-0000-0000-000000000007'
  const psk = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA'
  const prevPsk = 'BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB'
  const tls = { certificate: 'cert.pem', privateKey: 'key.pem' }
  const created = changeInboundType({ name: 'wire', type: 'mixed', listen: '127.0.0.1:1080' }, 'cage-wire')
  expect(created).toMatchObject({ type: 'cage-wire', listen: '127.0.0.1:443', serviceId: '' })

  const [cleaned] = cleanInbounds([{
    name: ' wire ',
    type: 'cage-wire',
    listen: '0.0.0.0:443',
    serviceId: ' wire.example.com ',
    authHeader: ' x-wire-auth ',
    users: [{ uuid: ` ${uuid} `, password: ` ${psk} `, previousPsk: ` ${prevPsk} ` }],
    tls,
  }])
  expect(cleaned).toMatchObject({
    name: 'wire',
    serviceId: 'wire.example.com',
    authHeader: 'x-wire-auth',
    users: [{ uuid, password: psk, previousPsk: prevPsk }],
  })
  expect(inboundsError([cleaned])).toBeNull()
  if (cleaned.type !== 'cage-wire') throw new Error('unexpected inbound type')
  expect(inboundsError([{ ...cleaned, serviceId: '' }])).not.toBeNull()
  expect(inboundsError([{ ...cleaned, serviceId: 'wire.example.com:443' }])).not.toBeNull()
  expect(inboundsError([{ ...cleaned, tls: undefined }])).not.toBeNull()
  expect(inboundsError([{ ...cleaned, users: [{ uuid, password: '' }] }])).not.toBeNull()
  expect(inboundsError([{ ...cleaned, users: [{ uuid, password: psk, previousPsk: psk }] }])).not.toBeNull()
  expect(inboundsError([{ ...cleaned, ktls: { mode: 'on', pipeSizeKiB: 2 } }])).not.toBeNull()
})

test('Fake IP cleans lists and CIDR ranges on save and validates only when enabled', () => {
  type FakeIp = NonNullable<NonNullable<Parameters<typeof cleanSettings>[0]['dns']>['fakeIp']>
  const make = (fakeIp: FakeIp) => cleanSettings({ dns: { upstream: [{ name: 'system', type: 'system' }], fakeIp } })
  const next = make({ enabled: true, mode: 'exclude', geosite: ['cn', ' ', 'private'], inet4Range: ' 198.18.0.0/15 ', inet6Range: '' })
  expect(next.dns?.fakeIp).toMatchObject({ geosite: ['cn', 'private'], inet4Range: '198.18.0.0/15', inet6Range: undefined })
  expect(settingsError(next)).toBeNull()
  for (const fakeIp of [{ inet4Range: '198.18.0.0/31' }, { inet4Range: 'fc00::/18' }, { inet6Range: 'fc00::/121' }, { ttl: 0 }])
    expect(settingsError(make({ enabled: true, ...fakeIp }))).not.toBeNull()
  expect(settingsError(make({ enabled: false, ttl: 0 }))).toBeNull()
})

test('privacy settings validate object shape, fields, and blockStun type', () => {
  expect(privacyError(undefined)).toBeNull()
  expect(privacyError({})).toBeNull()
  expect(privacyError({ blockStun: true })).toBeNull()
  expect(privacyError({ blockStun: false })).toBeNull()
  for (const value of [null, [], 'true', { blockStun: 'true' }, { blockStun: null }, { unknown: true }]) {
    expect(privacyError(value)).not.toBeNull()
  }
})

test('remote inbound editing validates authentication and certificates', () => {
  const vless = { name: 'server', type: 'vless' as const, listen: '127.0.0.1:443', users: [{ uuid: 'f81c4f7a-3b5d-4e9a-8c21-0abcdef01234' }] }
  expect(inboundsError([vless])).toBeNull()
  expect(cleanInbounds([vless])[0]).toEqual(vless)
  expect(inboundsError([{ ...vless, users: [] }])).not.toBeNull()
  expect(inboundsError([{ ...vless, users: [...vless.users, ...vless.users] }])).not.toBeNull()
  expect(inboundsError([{ ...vless, type: 'tuic' }])).not.toBeNull()
})
