import { expect, test } from 'bun:test'
import {
  activeProfile,
  isReadOnlyProfile,
  nextCopyProfileName,
  type LocalProfile,
  type LocalProfiles,
} from '../src/lib/profiles'
import { trayProfiles } from '../src/lib/tray-bridge'
import type { ProxyConfig } from '../src/types'

const baseConfig: ProxyConfig = {
  bypassDscp: 0,
  bypassPorts: [],
  inbounds: [{ name: 'local', type: 'mixed', listen: '127.0.0.1:7890' }],
  proxies: [],
  endpoints: [],
  rules: ['FINAL,DIRECT'],
  ruleSets: [],
}

function makeProfile(overrides: Partial<LocalProfile> = {}): LocalProfile {
  return {
    id: 'p1',
    name: 'Default Profile',
    revision: 1,
    config: baseConfig,
    ...overrides,
  }
}

test('isReadOnlyProfile and trayProfiles map read-only and active states accurately', () => {
  const ro = makeProfile({
    id: 'p2',
    name: 'Company Read-Only',
    sync: {
      target: { provider: 'gist', gistId: 'abc' },
      access: { mode: 'readOnly' },
    },
  })
  const rw = makeProfile({ id: 'p1', name: 'Default Profile' })
  const set: LocalProfiles = { activeProfileId: 'p2', profiles: [rw, ro] }

  expect(isReadOnlyProfile(ro)).toBe(true)
  expect(isReadOnlyProfile(rw)).toBe(false)
  expect(activeProfile(set)?.id).toBe('p2')

  expect(trayProfiles(set)).toEqual([
    { id: 'p1', name: 'Default Profile', active: false },
    { id: 'p2', name: 'Company Read-Only', active: true, readOnly: true },
  ])
})

test('nextCopyProfileName avoids collisions with existing profile names', () => {
  const existing = [
    makeProfile({ id: '1', name: 'Work' }),
    makeProfile({ id: '2', name: 'Work copy' }),
    makeProfile({ id: '3', name: 'Work copy 2' }),
  ]
  expect(nextCopyProfileName('Work', existing, 'copy')).toBe('Work copy 3')
  expect(nextCopyProfileName('Home', existing, 'copy')).toBe('Home copy')
})
