import { expect, test } from 'bun:test'
import { defaultPort, draftToEndpoint, emptyEndpointDraft, endpointDraftFrom, parseWireGuardConfig, switchEndpointType, switchWarpTransport } from '../src/lib/endpoints'
import type { EndpointDraft } from '../src/lib/endpoints'
import { generatePrivateKey, publicKeyOf } from '../src/lib/x25519'
import type { EndpointNode } from '../src/types'

const KEY = 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA='

test('parses wg-quick config: takes first address per family, strips search domains from DNS, and defaults keepalive when omitted', () => {
  const fields = parseWireGuardConfig(`
[Interface]
PrivateKey = ${KEY}
Address = 10.0.0.2/32, 10.0.0.3/32
Address = fd00::2/128
DNS = 10.0.0.1, example.internal, fd00::1
MTU = 1380

[Peer] # Server
PublicKey = ${KEY}
PresharedKey = ${KEY}
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = [2001:db8::1]:51821
`)
  expect(fields).toEqual({
    type: 'wireguard',
    server: '2001:db8::1',
    port: '51821',
    privateKey: KEY,
    peerPublicKey: KEY,
    preSharedKey: KEY,
    ipv4: '10.0.0.2',
    ipv6: 'fd00::2',
    dns: '10.0.0.1, fd00::1',
    mtu: '1380',
    keepalive: '25',
    reserved: '',
  })
})

test('wg-quick rejects multiple or missing peers and endpoints without a port, and allows disabling keepalive', () => {
  const head = `[Interface]\nPrivateKey = ${KEY}\nAddress = 10.0.0.2/32\n`
  const peer = `[Peer]\nPublicKey = ${KEY}\nEndpoint = wg.test:51820\n`
  expect(typeof parseWireGuardConfig(head + peer + peer)).toBe('string')
  expect(typeof parseWireGuardConfig(head + peer.replace(':51820', ''))).toBe('string')
  expect(typeof parseWireGuardConfig(head)).toBe('string')
  expect(parseWireGuardConfig(`${head}${peer}PersistentKeepalive = off\n`)).toMatchObject({ keepalive: '0', server: 'wg.test' })
})

const draft = (changes: Partial<EndpointDraft>): EndpointDraft => ({
  ...emptyEndpointDraft('wireguard'),
  name: 'wg',
  server: 'wg.test',
  privateKey: KEY,
  peerPublicKey: KEY,
  ipv4: '10.0.0.2',
  ...changes,
})

test('WireGuard draft omits defaults on export and round-trips both reserved-byte formats', () => {
  expect(JSON.parse(JSON.stringify(draftToEndpoint(draft({}))))).toEqual({
    name: 'wg', type: 'wireguard', server: 'wg.test', privateKey: KEY, peerPublicKey: KEY, ipv4: '10.0.0.2',
  })
  for (const [text, reserved] of [['1, 2, 3', [1, 2, 3]], ['[1,2,3]', [1, 2, 3]], ['AQID', 'AQID']] as const) {
    const endpoint = draftToEndpoint(draft({ reserved: text, dns: '10.0.0.1 fd00::1' })) as EndpointNode
    expect(endpoint).toMatchObject({ reserved, dns: ['10.0.0.1', 'fd00::1'] })
    expect(draftToEndpoint(endpointDraftFrom(endpoint))).toEqual(endpoint)
  }
  for (const text of ['1, 2', '1, 2, 256', '1, 2, x', 'AQIDBA==']) {
    expect(typeof draftToEndpoint(draft({ reserved: text }))).toBe('string')
  }
  expect(typeof draftToEndpoint(draft({ ipv4: '' }))).toBe('string')
})

test('switching new endpoint type updates untouched port and MTU to the new type defaults', () => {
  const warp = { ...emptyEndpointDraft('warp'), name: 'x' }
  expect(switchEndpointType(warp, 'wireguard')).toMatchObject({ name: 'x', port: '51820', mtu: '1420' })
  expect(switchEndpointType({ ...warp, port: '8443' }, 'wireguard')).toMatchObject({ port: '8443', mtu: '1420' })
})

test('switching WARP to WireGuard transport updates untouched port to 2408 and omits default port on export', () => {
  const warp = { ...emptyEndpointDraft('warp'), name: 'warp', acceptTerms: true }
  const wireguard = switchWarpTransport(warp, 'wireguard')
  expect(wireguard.port).toBe('2408')
  const endpoint = draftToEndpoint(wireguard) as EndpointNode
  expect(JSON.parse(JSON.stringify(endpoint))).toEqual({ name: 'warp', type: 'warp', transport: 'wireguard', acceptTerms: true })
  expect(defaultPort(endpoint)).toBe(2408)
  expect(endpointDraftFrom(endpoint).port).toBe('2408')
  expect(switchWarpTransport(wireguard, 'h3').port).toBe('443')
  expect(draftToEndpoint({ ...wireguard, port: '443' })).toMatchObject({ port: 443 })
  expect(switchWarpTransport({ ...warp, port: '8443' }, 'wireguard').port).toBe('8443')
})

test('X25519 public key derivation matches RFC 7748 test vectors and clamps generated private keys', () => {
  const hex = (text: string) => btoa(String.fromCharCode(...text.match(/../g)!.map((byte) => parseInt(byte, 16))))
  expect(publicKeyOf(hex('77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a')))
    .toBe(hex('8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a'))
  expect(publicKeyOf(hex('5dab087e624a8a4b79e17f8b83800ee66f3bb1292618b6fd1c2f8b27ff88e0eb')))
    .toBe(hex('de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f'))
  const key = Uint8Array.from(atob(generatePrivateKey()), (char) => char.charCodeAt(0))
  expect([key.length, key[0] & 7, key[31] & 0xc0]).toEqual([32, 0, 0x40])
  expect(publicKeyOf('AQID')).toBeNull()
})
