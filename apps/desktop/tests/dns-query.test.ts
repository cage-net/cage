import { expect, test } from 'bun:test'
import { http } from '../src/lib/backend'

test('WebUI dnsQuery uses the type field and omits it when no record type is specified', async () => {
  const originalFetch = globalThis.fetch
  const calls: Array<{ url: string; method?: string; body?: string }> = []
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    calls.push({
      url: String(input),
      method: init?.method,
      body: typeof init?.body === 'string' ? init.body : undefined,
    })
    return new Response(JSON.stringify({ answer: 'Query: baidu.com. A\nStatus: NoError\n' }), {
      status: 200,
      headers: { 'Content-Type': 'application/json' },
    })
  }) as typeof fetch

  try {
    await http.dnsQuery?.('baidu.com', 'A')
    await http.dnsQuery?.('baidu.com')
    await http.dnsQuery?.('baidu.com', '')
  } finally {
    globalThis.fetch = originalFetch
  }

  expect(calls).toEqual([
    { url: '/api/v1/dns/query', method: 'POST', body: '{"name":"baidu.com","type":"A"}' },
    { url: '/api/v1/dns/query', method: 'POST', body: '{"name":"baidu.com"}' },
    { url: '/api/v1/dns/query', method: 'POST', body: '{"name":"baidu.com"}' },
  ])
})
