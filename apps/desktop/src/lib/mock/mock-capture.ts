import { backend } from '../backend'
import type { CaptureMessage, CaptureRecord, CaptureRequest, CaptureSettings, CaptureStatus, TunnelMessage } from '../tls-capture'

// Use mock TLS capture records in dev preview when the URL includes ?mock.
const mocked = import.meta.env.DEV && new URLSearchParams(window.location.search).has('mock')

const message = (headers: [string, string][], preview = ''): CaptureMessage => ({ headers, trailers: [], bodyBase64: '', bodyBytes: new TextEncoder().encode(preview).length, truncated: false, complete: true, preview })
const json = (value: unknown) => JSON.stringify(value)
function mockMessages(): TunnelMessage[] {
  const at = Date.now() - 9_000
  const text = (offset: number, upload: boolean, value: string, extra: Partial<TunnelMessage> = {}): TunnelMessage => ({ at: at + offset, upload, kind: 'text', bytes: value.length, text: value, truncated: false, ...extra })
  return [
    text(0, true, json({ type: 'response.create', input: [{ role: 'user', content: 'Sample request' }] })),
    text(180, false, json({ type: 'response.created', id: 'resp_01' })),
    text(620, false, json({ type: 'response.output_text.delta', delta: 'Sample' })),
    { at: at + 800, upload: true, kind: 'ping', bytes: 0, truncated: false },
    { at: at + 812, upload: false, kind: 'pong', bytes: 0, truncated: false },
    { at: at + 1_400, upload: false, kind: 'binary', bytes: 4, bodyBase64: 'AAECAw==', truncated: false },
    text(2_100, false, 'x'.repeat(64), { bytes: 40_960, truncated: true }),
  ]
}
const seeds: Partial<CaptureRecord>[] = [
  { host: 'api.example.com', path: '/responses', method: 'GET', status: 101, protocol: 'HTTP/1.1', request: message([['host', 'api.example.com'], ['connection', 'upgrade'], ['upgrade', 'websocket'], ['authorization', 'Bearer example-token'], ['x-request-id', '92c6cc0d-6d6c-46e0-b20b-13d04f81e297']]), response: message([['upgrade', 'websocket'], ['connection', 'Upgrade'], ['sec-websocket-accept', 'qN5/0znQ+0RfzufKPJ1ViYv6+6k=']]), tunnel: { kind: 'websocket', target: null, state: 'active', uploadBytes: 18_204, downloadBytes: 96_512, finishedAt: null, messages: mockMessages(), messageCount: 7, droppedMessages: 0 } },
  { host: 'api.example.com', path: '/v1/models?limit=20&cursor=abc%20def', method: 'GET', status: 200, protocol: 'HTTP/2', request: message([[':authority', 'api.example.com'], ['accept', 'application/json'], ['user-agent', 'Cage-Preview/1.0']]), response: message([['content-type', 'application/json; charset=utf-8'], ['cache-control', 'no-store']], json({ data: [{ id: 'alpha', owned: true }, { id: 'beta', owned: false }], next: null })) },
  { host: 'api.example.com', path: '/v1/session', method: 'POST', status: 401, protocol: 'HTTP/2', request: message([['content-type', 'application/json'], ['accept', 'application/json']], json({ device: 'preview' })), response: message([['content-type', 'application/json']], json({ error: 'invalid_token' })) },
  { host: 'accounts.example.org', path: '/login', method: 'POST', status: 302, protocol: 'HTTP/1.1', request: message([['content-type', 'application/x-www-form-urlencoded']], 'user=preview&remember=1'), response: message([['location', '/home']]) },
  { host: 'static.example.net', path: '/assets/app.8f3c1.js', method: 'GET', status: 200, protocol: 'HTTP/2', request: message([['accept', '*/*']]), response: { ...message([['content-type', 'text/javascript'], ['content-encoding', 'br']], 'export const ready = true\n'), bodyBytes: 65_536, truncated: true } },
  { host: 'static.example.net', path: '/assets/app.8f3c1.css', method: 'GET', status: 304, protocol: 'HTTP/2', request: message([['accept', 'text/css']]), response: message([['content-type', 'text/css']]) },
  { host: 'cdn.example.net', path: '/images/hero.webp', method: 'GET', status: 200, protocol: 'HTTP/2', request: message([['accept', 'image/webp']]), response: { ...message([['content-type', 'image/webp']]), bodyBytes: 48_120 } },
  { host: 'status.example.io', path: '/health', method: 'GET', status: 503, protocol: 'HTTP/1.1', request: message([['accept', 'text/html']]), response: message([['content-type', 'text/html']], '<h1>Service Unavailable</h1>') },
  { host: 'pinned.example.com', path: '', method: '', status: null, protocol: 'TLS', error: 'Root certificate not trusted by client' },
  { host: 'api.example.com', path: '/v1/stream', method: 'POST', status: null, protocol: 'HTTP/2', request: message([['content-type', 'application/json']], json({ stream: true })), response: { ...message([]), complete: false } },
]

let settings: CaptureSettings = { enabled: true, mode: 'include', include: ['*.example.com', 'static.example.net'], exclude: [] }
let version = 1
let certificate: CaptureStatus['certificate'] = { fingerprint: 'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99', notBefore: Date.UTC(2026, 0, 1), notAfter: Date.UTC(2036, 0, 1), algorithm: 'ECDSA P-256' }
let records: CaptureRecord[] = seeds.map((seed, index) => ({ id: `mock-${index}`, connectionId: index % 6, instanceId: 'mock', startedAt: Date.now() - index * 4_300, host: '', port: 443, method: '', path: '', protocol: '', status: null, request: message([]), response: message([]), error: null, saved: index === 2, ...seed }))

async function mockCapture(request: CaptureRequest): Promise<unknown> {
  switch (request.operation) {
    case 'status': return { version, settings, certificate, bodyLimit: 65_536, recordLimit: 128, activeConnections: 2 } satisfies CaptureStatus
    case 'list': return records.map((record) => ({ ...record, tunnel: record.tunnel && { ...record.tunnel, messages: undefined }, request: { ...record.request, headers: record.request.headers.filter(([key]) => key === 'content-type') }, response: { ...record.response, headers: record.response.headers.filter(([key]) => key === 'content-type') } }))
    case 'read': return records.find((record) => record.id === request.id)
    case 'save': records = records.map((record) => record.id === request.id ? { ...record, saved: true } : record); return null
    case 'delete': records = records.filter((record) => record.id !== request.id); return null
    case 'clear': records = []; return null
    case 'configure': settings = request.settings; version++; return null
    case 'removeCertificate': certificate = null; version++; return null
    case 'export': return { content: json(records.find((record) => record.id === request.id)), extension: request.format }
    default: return null
  }
}

export const captureMocked = mocked
export const captureCall = mocked ? mockCapture : backend?.tlsCapture
