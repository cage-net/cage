import { expect, test } from 'bun:test'
import { latencySegments, niceMax, runSpeedTestBatch } from '../src/lib/speedtest'
import type { Backend, ProxySpeedTest } from '../src/lib/backend'
import type { ProxyConfig } from '../src/types'

const config = { proxies: [{ name: 'A' }, { name: 'B' }], rules: [], inbounds: [] } as ProxyConfig
const snapshot = (name: string, phase: ProxySpeedTest['phase'] = 'connecting') => ({
  id: name, name, phase, running: phase === 'connecting',
}) as ProxySpeedTest
function harness() {
  const events: string[] = []
  const results: string[] = []
  let stopped = false
  const backend: Pick<Backend, 'startProxySpeedTest' | 'proxySpeedTestStatus' | 'stopProxySpeedTest'> = {
    async startProxySpeedTest(_, name) { events.push(`start:${name}`); return snapshot(name) },
    async proxySpeedTestStatus(id) { events.push(`status:${id}`); return snapshot(id, 'complete') },
    async stopProxySpeedTest(id) { events.push(`stop:${id}`) },
  }
  const run = (names?: string[]) => runSpeedTestBatch({ backend, config, names, stopped: () => stopped,
    onResult: (_, value) => { results.push(`${value.name}:${value.phase}`) },
    onError: (index) => { events.push(`error:${index}`) }, onActive: () => {}, wait: async () => {},
  })
  return { backend, events, results, run, stop: () => { stopped = true } }
}

test('starts the next proxy only after the current proxy completes', async () => {
  const h = harness()
  expect(await h.run()).toBe(true)
  expect(h.events).toEqual(['start:A', 'status:A', 'start:B', 'status:B'])
  expect(h.results).toEqual(['A:connecting', 'A:complete', 'B:connecting', 'B:complete'])
})

test('continues the queue when a single proxy test fails', async () => {
  const h = harness()
  h.backend.proxySpeedTestStatus = async (id) => snapshot(id, id === 'A' ? 'failed' : 'complete')
  expect(await h.run()).toBe(true)
  expect(h.events).toEqual(['start:A', 'start:B'])
  expect(h.results).toContain('A:failed')
  expect(h.results).toContain('B:complete')
})

test('cancels the current proxy and skips the next when stopped while start is still pending', async () => {
  const h = harness()
  h.backend.startProxySpeedTest = async (_, name) => { h.events.push(`start:${name}`); h.stop(); return snapshot(name) }
  h.backend.proxySpeedTestStatus = async (id) => snapshot(id, 'cancelled')
  expect(await h.run()).toBe(false)
  expect(h.events).toEqual(['start:A', 'stop:A'])
})

test('cancels the current proxy and aborts the queue when status polling fails', async () => {
  const h = harness()
  h.backend.proxySpeedTestStatus = async () => { throw 'Unable to reach background service' }
  await expect(h.run()).rejects.toThrow('Unable to reach background service')
  expect(h.events).toEqual(['start:A', 'stop:A', 'error:0'])
})

test('records the error and continues to the next proxy when one proxy fails to start', async () => {
  const h = harness()
  h.backend.startProxySpeedTest = async (_, name) => {
    h.events.push(`start:${name}`)
    if (name === 'A') throw 'Connection failed'
    return snapshot(name)
  }
  expect(await h.run()).toBe(true)
  expect(h.events).toEqual(['start:A', 'error:0', 'start:B', 'status:B'])
})


test('single-proxy speed test starts only the selected proxy while keeping the full config for upstream chains', async () => {
  const h = harness()
  h.backend.startProxySpeedTest = async (received, name) => {
    expect(received).toBe(config)
    expect(received.proxies).toHaveLength(2)
    h.events.push(`start:${name}`)
    return snapshot(name)
  }
  expect(await h.run(['B'])).toBe(true)
  expect(h.events).toEqual(['start:B', 'status:B'])
  expect(h.results).toEqual(['B:connecting', 'B:complete'])
})

test('breaks latency polyline segments on failed samples', () => {
  expect(latencySegments([10, 20, null, 30, null, null, 40, 50])).toEqual([[0, 1], [3], [6, 7]])
  expect(latencySegments([null, null])).toEqual([])
})

test('rounds the Y-axis ceiling up to nice tick steps', () => {
  expect([0, 9, 10, 11, 180, 251, 715, 999].map(niceMax)).toEqual([1, 10, 10, 15, 200, 300, 800, 1000])
})
