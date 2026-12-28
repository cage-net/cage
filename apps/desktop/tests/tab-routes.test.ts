import { expect, test } from 'bun:test'
import {
  SETTINGS_TABS,
  parseLegacyTab,
  pickEnum,
  tabToPath,
  validateConnectionsSearch,
  validateLogsSearch,
  validateQualitySearch,
} from '../src/lib/tab-routes'

test('tabToPath and parseLegacyTab cover valid and invalid tabs', () => {
  expect(tabToPath('overview')).toBe('/')
  expect(tabToPath('flows')).toBe('/logs')
  expect(tabToPath('http-records')).toBe('/http-records')
  expect(tabToPath('profiles')).toBe('/profiles')
  expect(tabToPath('providers')).toBe('/providers')
  expect(tabToPath('dns')).toBe('/dns')
  expect(tabToPath('scripts')).toBe('/scripts')
  expect(tabToPath('about')).toBe('/about')
  expect(tabToPath('system')).toBe('/system')

  expect(parseLegacyTab('profiles')).toBe('profiles')
  expect(parseLegacyTab('proxies')).toBe('proxies')
  expect(parseLegacyTab('dns')).toBe('dns')
  expect(parseLegacyTab('about')).toBe('about')
  expect(parseLegacyTab('system')).toBe('system')
  expect(parseLegacyTab('unknown-tab')).toBeNull()
  expect(parseLegacyTab(123)).toBeNull()

  expect(pickEnum('network', SETTINGS_TABS)).toBe('network')
  expect(pickEnum('data', SETTINGS_TABS)).toBe('data')
  expect(pickEnum('system', SETTINGS_TABS)).toBeUndefined()
})

test('route search validation strips invalid sub-tabs and platform-unavailable tabs', () => {
  expect(validateConnectionsSearch({ tab: 'dns', app: 'com.apple.Safari' })).toEqual({
    tab: 'dns',
    app: 'com.apple.Safari',
  })
  for (const app of ['', 42]) {
    expect(validateConnectionsSearch({ tab: 'unknown', app })).toEqual({
      tab: undefined,
      app: undefined,
    })
  }

  expect(validateQualitySearch({ tab: 'bogus', focus: 'hk-1' })).toEqual({
    tab: undefined,
    focus: 'hk-1',
  })

  expect(validateLogsSearch({ tab: 'runtime' }, true)).toEqual({ tab: 'runtime' })
  expect(validateLogsSearch({ tab: 'runtime' }, false)).toEqual({ tab: undefined })
})
