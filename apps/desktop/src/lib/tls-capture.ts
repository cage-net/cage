import { i18n } from './i18n'

export type CaptureSettings = { enabled: boolean; mode: 'include' | 'exclude'; include: string[]; exclude: string[] }
export type CaptureStatus = { version: number; settings: CaptureSettings; certificate: { fingerprint: string; notBefore: number; notAfter: number; algorithm: string } | null; bodyLimit: number; recordLimit: number; activeConnections: number }
export type CaptureMessage = { preview?: string | null; previewNote?: string | null; headers: [string, string][]; trailers: [string, string][]; bodyBase64: string; bodyBytes: number; truncated: boolean; complete: boolean }
export type TunnelMessage = { at: number; upload: boolean; kind: 'text' | 'binary' | 'close' | 'ping' | 'pong'; bytes: number; text?: string; bodyBase64?: string; truncated: boolean; note?: string }
export type CaptureTunnel = { kind: 'websocket' | 'connect'; target: string | null; state: 'opening' | 'active' | 'closed' | 'failed' | 'interrupted'; uploadBytes: number; downloadBytes: number; finishedAt: number | null; messages?: TunnelMessage[]; messageCount?: number; droppedMessages?: number; messagesIncomplete?: boolean }
export function getTunnelStateLabel(state: CaptureTunnel['state']): string {
  return i18n.t(`connections:http.tunnelState.${state}`)
}
export const captureAddress = (record: CaptureRecord) => record.method === 'CONNECT' ? `${record.host} → ${record.path}` : `${record.host}${record.path}`
export type CaptureRecord = { id: string; connectionId: number; instanceId: string; startedAt: number; host: string; port: number; method: string; path: string; protocol: string; status: number | null; request: CaptureMessage; response: CaptureMessage; error: string | null; saved: boolean; tunnel?: CaptureTunnel }
export type CaptureRequest =
  | { operation: 'status' | 'list' | 'clear' }
  | { operation: 'configure'; settings: CaptureSettings; expectedVersion: number }
  | { operation: 'generate' | 'rebuild' | 'removeCertificate'; expectedVersion: number }
  | { operation: 'exportCertificate'; der: boolean }
  | { operation: 'read' | 'save' | 'delete'; id: string }
  | { operation: 'export'; id: string; format: 'json' | 'har' }
export function bodyText(message: CaptureMessage): string {
  if (message.preview !== undefined) return message.preview ?? ''
  if (!message.bodyBase64) return ''
  const bytes = Uint8Array.from(atob(message.bodyBase64), (c) => c.charCodeAt(0))
  const encoding = message.headers.find(([name]) => name.toLowerCase() === 'content-encoding')?.[1]
  if (encoding && encoding !== 'identity') return i18n.t('connections:http.body.encodedNotice', { encoding })
  try { return new TextDecoder('utf-8', { fatal: true }).decode(bytes) } catch { return i18n.t('connections:http.body.binaryNotice') }
}
export const headerValue = (message: CaptureMessage, name: string) => message.headers.find(([key]) => key.toLowerCase() === name)?.[1]

export type CaptureKind = 'https' | 'websocket' | 'connect'
export type ContentCategory = 'json' | 'form' | 'xml' | 'js' | 'css' | 'document' | 'media' | 'other'
export type CaptureVersion = 'h1' | 'h2'
export type StatusGroup = '1xx' | '2xx' | '3xx' | '4xx' | '5xx' | 'failed'
export type CaptureFilters = { kind: CaptureKind | null; content: ContentCategory | null; version: CaptureVersion | null; status: StatusGroup | null }
export const noCaptureFilters: CaptureFilters = { kind: null, content: null, version: null, status: null }

export const captureKind = (record: CaptureRecord): CaptureKind => record.tunnel?.kind ?? 'https'

function typeCategory(contentType: string | undefined): ContentCategory {
  const type = contentType?.split(';')[0].trim().toLowerCase() ?? ''
  if (/^(image|audio|video|font)\//.test(type)) return 'media'
  if (type.includes('json')) return 'json'
  if (type === 'application/x-www-form-urlencoded' || type.startsWith('multipart/')) return 'form'
  if (type === 'text/html' || type === 'application/xhtml+xml' || type === 'text/plain' || type === 'application/pdf') return 'document'
  if (type.includes('xml')) return 'xml'
  if (type.includes('javascript') || type.includes('ecmascript')) return 'js'
  if (type === 'text/css') return 'css'
  return 'other'
}

/** Categorizes form-submission requests as "form"; all others are categorized by response Content-Type. */
export function contentCategory(record: CaptureRecord): ContentCategory {
  if (typeCategory(headerValue(record.request, 'content-type')) === 'form') return 'form'
  return typeCategory(headerValue(record.response, 'content-type'))
}

export function statusGroup(record: CaptureRecord): StatusGroup | null {
  if (record.status !== null) return record.status >= 100 && record.status < 600 ? `${Math.floor(record.status / 100)}xx` as StatusGroup : null
  return record.error ? 'failed' : null
}

const captureVersion = (record: CaptureRecord): CaptureVersion | null => record.protocol === 'HTTP/2' ? 'h2' : record.protocol === 'HTTP/1.1' ? 'h1' : null

export function captureUrl(record: CaptureRecord) {
  if (record.method === 'CONNECT' || !record.method) return `${record.host}:${record.port}`
  const port = record.port === 443 ? '' : `:${record.port}`
  return `${record.tunnel?.kind === 'websocket' ? 'wss' : 'https'}://${record.host}${port}${record.path}`
}

export function matchesCapture(record: CaptureRecord, filters: CaptureFilters, search: string) {
  if (filters.kind && captureKind(record) !== filters.kind) return false
  if (filters.content && contentCategory(record) !== filters.content) return false
  if (filters.version && captureVersion(record) !== filters.version) return false
  if (filters.status && statusGroup(record) !== filters.status) return false
  const query = search.trim().toLowerCase()
  return !query || `${captureUrl(record)} ${record.method} ${record.status ?? ''}`.toLowerCase().includes(query)
}

export function queryParams(path: string): [string, string][] {
  const start = path.indexOf('?')
  if (start < 0) return []
  return [...new URLSearchParams(path.slice(start + 1).split('#')[0])]
}

/** Pretty-prints JSON bodies; returns all other bodies unchanged. */
export function formatBody(text: string, message: CaptureMessage) {
  if (typeCategory(headerValue(message, 'content-type')) !== 'json') return text
  try { return JSON.stringify(JSON.parse(text), null, 2) } catch { return text }
}

/** Returns raw text for text messages, or space-separated hex bytes for binary messages. */
export function messageContent(message: TunnelMessage) {
  if (message.text !== undefined) return message.text
  if (!message.bodyBase64) return ''
  return Array.from(atob(message.bodyBase64), (char) => char.charCodeAt(0).toString(16).padStart(2, '0')).join(' ')
}

/** Pretty-prints JSON messages; returns all other messages unchanged. */
export function formatMessage(message: TunnelMessage) {
  const content = messageContent(message)
  if (message.kind !== 'text' || !/^\s*[[{]/.test(content)) return content
  try { return JSON.stringify(JSON.parse(content), null, 2) } catch { return content }
}

const reasons: Record<number, string> = { 101: 'Switching Protocols', 200: 'OK', 201: 'Created', 202: 'Accepted', 204: 'No Content', 206: 'Partial Content', 301: 'Moved Permanently', 302: 'Found', 303: 'See Other', 304: 'Not Modified', 307: 'Temporary Redirect', 308: 'Permanent Redirect', 400: 'Bad Request', 401: 'Unauthorized', 403: 'Forbidden', 404: 'Not Found', 405: 'Method Not Allowed', 408: 'Request Timeout', 409: 'Conflict', 413: 'Content Too Large', 422: 'Unprocessable Content', 429: 'Too Many Requests', 500: 'Internal Server Error', 502: 'Bad Gateway', 503: 'Service Unavailable', 504: 'Gateway Timeout' }
export const statusReason = (status: number) => reasons[status] ?? ''

export function rawMessage(record: CaptureRecord, side: 'request' | 'response') {
  const message = record[side]
  const start = side === 'request' ? `${record.method} ${record.path} ${record.protocol}` : `${record.protocol} ${record.status ?? ''} ${record.status === null ? '' : statusReason(record.status)}`.trim()
  const headers = message.headers.map(([key, value]) => `${key}: ${value}`).join('\n')
  const body = bodyText(message)
  return `${start}\n${headers}${body ? `\n\n${body}` : ''}`
}

export function curlCommand(record: CaptureRecord) {
  const quote = (value: string) => `'${value.replaceAll("'", `'\\''`)}'`
  const skipped = new Set(['host', 'content-length', 'connection', 'upgrade'])
  const headers = record.request.headers.filter(([key]) => !key.startsWith(':') && !skipped.has(key.toLowerCase()))
  const body = bodyText(record.request)
  return ['curl', ...(record.method === 'GET' ? [] : ['-X', record.method]), quote(captureUrl(record)), ...headers.flatMap(([key, value]) => ['-H', quote(`${key}: ${value}`)]), ...(body ? ['--data-raw', quote(body)] : [])].join(' ')
}

export function downloadCapture(content: string | Uint8Array, filename: string, type: string) {
  const blob = new Blob([typeof content === 'string' ? content : content.slice().buffer as ArrayBuffer], { type })
  const url = URL.createObjectURL(blob), link = document.createElement('a')
  link.href = url; link.download = filename; link.click()
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}
