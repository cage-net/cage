import { expect, test } from 'bun:test'
import { draftFrom, draftToProxy } from '../src/lib/proxies'
import { parseSettings, toEngineConfig } from '../src/lib/settings'
import type { ProxyNode } from '../src/types'

const node: ProxyNode = { name: 'Node', type: 'socks5', server: 'localhost', port: 1080, tags: [] }

test('preserves multiplier across draft and config round-trips while omitting unset values', () => {
  for (const multiplier of [undefined, 0, 0.5, 1, 2.5]) {
    const saved = draftToProxy(draftFrom({ ...node, multiplier })) as ProxyNode
    expect(saved.multiplier).toBe(multiplier)
    const restored = parseSettings(JSON.parse(JSON.stringify(toEngineConfig({ proxies: [saved], rules: [] }))))
    expect(restored.proxies[0].multiplier).toBe(multiplier)
  }
})

test('rejects negative and invalid multipliers', () => {
  for (const multiplier of ['-1', 'NaN', 'Infinity', 'abc']) {
    expect(typeof draftToProxy({ ...draftFrom(node), multiplier })).toBe('string')
  }
})
