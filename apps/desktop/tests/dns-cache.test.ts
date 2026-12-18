import { expect, test } from 'bun:test'
import { cleanSettings, settingsError } from '../src/lib/config-form'
import { parseSettings, toEngineConfig } from '../src/lib/settings'

const upstream = [{ name: 'system', type: 'system' as const }]

test('v1 DNS cache capacity survives form and config persistence boundaries, including explicit 0', () => {
  for (const cacheCapacity of [0, 100, 2048]) {
    const decoded = parseSettings({ dns: { upstreams: upstream, cacheCapacity } })
    expect(decoded.dns?.cacheCapacity).toBe(cacheCapacity)
    const exported = toEngineConfig(decoded)
    expect(exported.dns?.cacheCapacity).toBe(cacheCapacity)
    expect(exported.tweak).toBeUndefined()
  }
})

test('DNS cache capacity must be an integer between 0 and 1000000', () => {
  const make = (cacheCapacity?: number) => cleanSettings({ dns: { upstream, cacheCapacity } })
  for (const value of [undefined, 0, 4096, 1000000]) expect(settingsError(make(value))).toBeNull()
  for (const value of [-1, 1.5, 1000001]) expect(settingsError(make(value))).not.toBeNull()
})
