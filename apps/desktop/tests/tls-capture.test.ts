import { expect, test } from 'bun:test'
import { captureUrl, contentCategory, curlCommand, formatBody, formatMessage, matchesCapture, messageContent, noCaptureFilters, queryParams, statusGroup, type CaptureMessage, type CaptureRecord } from '../src/lib/tls-capture'

const message = (headers: [string, string][] = [], preview = ''): CaptureMessage => ({ headers, trailers: [], bodyBase64: '', bodyBytes: preview.length, truncated: false, complete: true, preview })
const record = (patch: Partial<CaptureRecord> = {}): CaptureRecord => ({ id: '1', connectionId: 1, instanceId: 'a', startedAt: 0, host: 'example.com', port: 443, method: 'GET', path: '/', protocol: 'HTTP/2', status: 200, request: message(), response: message(), error: null, saved: false, ...patch })

test('categorizes form submissions as form and classifies others by response content type', () => {
  expect(contentCategory(record({ request: message([['Content-Type', 'application/x-www-form-urlencoded']]), response: message([['content-type', 'application/json']]) }))).toBe('form')
  expect(contentCategory(record({ response: message([['content-type', 'application/problem+json; charset=utf-8']]) }))).toBe('json')
  expect(contentCategory(record({ response: message([['content-type', 'image/svg+xml']]) }))).toBe('media')
  expect(contentCategory(record({ response: message([['content-type', 'application/xhtml+xml']]) }))).toBe('document')
  expect(contentCategory(record())).toBe('other')
})

test('groups handshake failures without a status code as failed and leaves in-flight requests ungrouped', () => {
  expect(statusGroup(record({ status: null, error: 'Handshake failed' }))).toBe('failed')
  expect(statusGroup(record({ status: null }))).toBeNull()
  expect(statusGroup(record({ status: 101 }))).toBe('1xx')
})

test('reconstructs capture URLs based on tunnel type and port', () => {
  expect(captureUrl(record({ path: '/a?b=1' }))).toBe('https://example.com/a?b=1')
  expect(captureUrl(record({ port: 8443 }))).toBe('https://example.com:8443/')
  expect(captureUrl(record({ tunnel: { kind: 'websocket', target: null, state: 'active', uploadBytes: 0, downloadBytes: 0, finishedAt: null } }))).toBe('wss://example.com/')
  expect(captureUrl(record({ method: '', path: '' }))).toBe('example.com:443')
})

test('combines all filter criteria and performs case-insensitive search', () => {
  const row = record({ path: '/Login', status: 404, protocol: 'HTTP/1.1' })
  expect(matchesCapture(row, { ...noCaptureFilters, status: '4xx', version: 'h1' }, 'login')).toBe(true)
  expect(matchesCapture(row, { ...noCaptureFilters, status: '4xx', version: 'h2' }, '')).toBe(false)
  expect(matchesCapture(row, noCaptureFilters, 'absent')).toBe(false)
})

test('displays query parameters using decoded values', () => {
  expect(queryParams('/a?x=1%202&y=%E4%B8%AD#frag')).toEqual([['x', '1 2'], ['y', '中']])
  expect(queryParams('/a')).toEqual([])
})

test('escapes single quotes in cURL commands and strips non-replayable headers', () => {
  const command = curlCommand(record({ method: 'POST', request: message([[':authority', 'example.com'], ['host', 'example.com'], ['x-note', "it's"]], '{"a":1}') }))
  expect(command).toBe(`curl -X POST 'https://example.com/' -H 'x-note: it'\\''s' --data-raw '{"a":1}'`)
})

test('preserves raw text for truncated JSON instead of dropping content on parse failure', () => {
  const json = message([['content-type', 'application/json']])
  expect(formatBody('{"a":1}', json)).toBe('{\n  "a": 1\n}')
  expect(formatBody('{"a":', json)).toBe('{"a":')
})

test('formats binary messages as hex and keeps non-JSON text unchanged', () => {
  const base = { at: 0, upload: true, bytes: 0, truncated: false }
  expect(messageContent({ ...base, kind: 'binary', bodyBase64: 'AAr/' })).toBe('00 0a ff')
  expect(formatMessage({ ...base, kind: 'text', text: '{"a":1}' })).toBe('{\n  "a": 1\n}')
  expect(formatMessage({ ...base, kind: 'text', text: '{"a":' })).toBe('{"a":')
})
