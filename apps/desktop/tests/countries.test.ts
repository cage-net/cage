import { describe, expect, test } from 'bun:test'
import { COUNTRY_OPTIONS, countryFromCode, countryMatches, normalizeNodeLabel } from '../src/lib/countries'
import { setLocale } from '../src/lib/i18n'
import { draftFrom, draftToProxy, emptyDraft } from '../src/lib/proxies'
import type { ProxyNode, ProxyType } from '../src/types'

describe('countries and regions', () => {
  test('extracts flag emojis from node names into country code and keeps the remaining label', () => {
    expect(normalizeNodeLabel('🇸🇬 【亚洲】新加坡02 | Vless')).toEqual({ name: '【亚洲】新加坡02 | Vless', country: 'SG' })
    expect(normalizeNodeLabel('日本01 🇯🇵')).toEqual({ name: '日本01', country: 'JP' })
    expect(normalizeNodeLabel('🇭🇰香港')).toEqual({ name: '香港', country: 'HK' })
    expect(normalizeNodeLabel('🇸🇬️ 新加坡 🇸🇬')).toEqual({ name: '新加坡', country: 'SG' })
  })

  test('prefers explicit country code and falls back to localized region name for flag-only names', async () => {
    expect(normalizeNodeLabel('🇸🇬 Node', 'jp')).toEqual({ name: 'Node', country: 'JP' })
    expect(normalizeNodeLabel('🇸🇬 Node', 'ZZ')).toEqual({ name: 'Node', country: 'SG' })
    expect(normalizeNodeLabel('🇸🇬')).toEqual({ name: 'Singapore', country: 'SG' })
    await setLocale('zh-CN')
    try {
      expect(normalizeNodeLabel('🇸🇬')).toEqual({ name: '新加坡', country: 'SG' })
    } finally {
      await setLocale('en')
    }
  })

  test('leaves plain names, non-flag emojis, and invalid flags unchanged without guessing by place name', () => {
    for (const name of ['日本01', '  Plain Node  ', '🏳️‍🌈 Node', '🚀 Node', '🇿🇿 Node', '🇯 Node']) {
      expect(normalizeNodeLabel(name)).toEqual({ name, country: undefined })
    }
    expect(normalizeNodeLabel('Plain Node', 'US')).toEqual({ name: 'Plain Node', country: 'US' })
  })

  test('matches countries by Chinese name, English name, and ISO code', () => {
    for (const query of ['日本', 'japan', ' jp ']) {
      expect(COUNTRY_OPTIONS.filter((country) => countryMatches(country, query)).map((country) => country.code)).toEqual(['JP'])
    }
    expect(countryFromCode('hk')?.code).toBe('HK')
    expect(COUNTRY_OPTIONS.filter((country) => countryMatches(country, 'Nonexistent Region'))).toEqual([])
  })

  for (const type of ['socks5', 'tuic', 'vless'] as ProxyType[]) {
    test(`${type} preserves country on edit and clone, omitting the field when cleared`, () => {
      const draft = { ...emptyDraft(type), name: 'Test Proxy', server: 'localhost', country: 'jp' }
      const proxy = draftToProxy(draft) as ProxyNode
      expect(proxy.country).toBe('JP')
      expect(draftFrom(proxy).country).toBe('JP')
      expect((draftToProxy({ ...draftFrom(proxy), name: 'Cloned Proxy' }) as ProxyNode).country).toBe('JP')
      const cleared = draftToProxy({ ...draftFrom(proxy), country: '' })
      expect(JSON.parse(JSON.stringify(cleared))).not.toHaveProperty('country')
      const { country: _country, ...legacy } = proxy
      expect(draftFrom(legacy).country).toBe('')
    })
  }

  test('rejects saving an invalid country code', () => {
    expect(typeof draftToProxy({ ...emptyDraft('socks5'), name: 'Test Proxy', server: 'localhost', country: 'ZZ' })).toBe('string')
  })
})
