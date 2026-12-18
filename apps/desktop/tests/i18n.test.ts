import { describe, expect, test } from 'bun:test'
import {
  activeLocale,
  formatBackendMessage,
  parseLocalePreference,
  resolveLocale,
  resolveSystemLocale,
  setLocale,
} from '../src/lib/i18n'
import {
  eventRouteKind,
  localizeConnectionStatus,
  localizeLogEventResult,
  localizeLogEventStatus,
  normalizeAppName,
} from '../src/lib/connection-route'
import { parseDnsLookupAnswer } from '../src/lib/dns-status-bars'

describe('i18n locale resolution', () => {
  test('parses stored locale preference safely', () => {
    expect(parseLocalePreference(null)).toBe('system')
    expect(parseLocalePreference('')).toBe('system')
    expect(parseLocalePreference('system')).toBe('system')
    expect(parseLocalePreference('en')).toBe('en')
    expect(parseLocalePreference('en-US')).toBe('en')
    expect(parseLocalePreference('zh')).toBe('zh-CN')
    expect(parseLocalePreference('zh-CN')).toBe('zh-CN')
    expect(parseLocalePreference('zh-Hans-CN')).toBe('zh-CN')
    expect(parseLocalePreference('fr-FR')).toBe('system')
  })

  test('resolves system languages in priority order with English fallback', () => {
    expect(resolveSystemLocale(['zh-Hans-CN', 'en-US'])).toBe('zh-CN')
    expect(resolveSystemLocale(['en-GB', 'zh-CN'])).toBe('en')
    expect(resolveSystemLocale(['ja-JP', 'zh-TW'])).toBe('zh-CN')
    expect(resolveSystemLocale(['ja-JP', 'de-DE'])).toBe('en')
    expect(resolveSystemLocale([])).toBe('en')
  })

  test('explicit preference overrides system languages', () => {
    expect(resolveLocale('en', ['zh-CN'])).toBe('en')
    expect(resolveLocale('zh-CN', ['en-US'])).toBe('zh-CN')
    expect(resolveLocale('system', ['zh-CN'])).toBe('zh-CN')
    expect(resolveLocale('system', ['fr-FR'])).toBe('en')
  })

  test('switches active locale dynamically and loads zh-CN bundle on demand', async () => {
    await setLocale('zh-CN')
    expect(activeLocale()).toBe('zh-CN')
    await setLocale('en')
    expect(activeLocale()).toBe('en')
  })

  test('formats structured backend message codes with interpolation and fallback', async () => {
    try {
      await setLocale('en')
      expect(formatBackendMessage('runtime.proxyEnabled', undefined, 'fallback')).toBe('Proxy is active.')
      expect(
        formatBackendMessage('updater.versionTooOld', { minimumVersion: '0.2.0' }, 'fallback'),
      ).toContain('0.2.0')
      expect(formatBackendMessage('unknown.code', undefined, 'raw fallback')).toBe('raw fallback')
      expect(formatBackendMessage(null, undefined, 'plain')).toBe('plain')

      await setLocale('zh-CN')
      expect(formatBackendMessage('runtime.proxyEnabled', undefined, 'fallback')).toBe('代理已开启。')
      expect(
        formatBackendMessage('updater.versionTooOld', { minimumVersion: '0.2.0' }, 'fallback'),
      ).toBe('当前版本过旧（需先升级至 0.2.0），请手动下载新版本安装包。')
      expect(
        formatBackendMessage('service.listenFailed', { address: '127.0.0.1:9090', detail: 'in use' }, 'fallback'),
      ).toBe('监听 127.0.0.1:9090 失败：in use')
      expect(
        formatBackendMessage('auth.wrongPassword', undefined, 'fallback'),
      ).toBe('管理密码不正确。')
    } finally {
      await setLocale('en')
    }
  })

  test('localizes structured connection/log events and preserves legacy Chinese sentinel compatibility', async () => {
    try {
      await setLocale('en')
      expect(eventRouteKind({ route: 'Proxy', routeKind: 'proxy' })).toBe('proxy')
      expect(eventRouteKind({ route: '代理' })).toBe('proxy')
      expect(eventRouteKind({ route: '直连' })).toBe('direct')
      expect(eventRouteKind({ route: '放行' })).toBe('pass')
      expect(eventRouteKind({ route: '阻断' })).toBe('reject')
      expect(eventRouteKind({ route: '系统' })).toBe('system')
      expect(eventRouteKind({ route: 'DNS' })).toBe('dns')

      expect(normalizeAppName('未知应用')).toBe('')
      expect(normalizeAppName('Safari')).toBe('Safari')

      expect(localizeConnectionStatus({ statusCode: 'connected', statusText: 'Connected' })).toBe('Connected')
      expect(localizeConnectionStatus({ statusText: '已建立' })).toBe('Connected')
      expect(localizeConnectionStatus({ statusText: '记录中断' })).toBe('Interrupted')
      expect(localizeConnectionStatus({ statusText: '连接失败' })).toBe('Connect Failed')

      expect(localizeLogEventStatus({ statusCode: 'dnsTimeout', status: 'Query timed out' })).toBe('Query timed out')
      expect(localizeLogEventStatus({ status: '连接超时' })).toBe('Timed out')
      expect(
        localizeLogEventResult({ resultCode: 'dnsErrorCode', resultParams: { code: '9' }, result: 'DNS error (code 9)' }),
      ).toBe('DNS error (code 9)')
      expect(localizeLogEventResult({ result: '域名不存在' })).toBe('Non-existent domain (NXDOMAIN)')
      expect(localizeLogEventResult({ result: 'DNS 错误（代码 9）' })).toBe('DNS error (code 9)')
      expect(localizeLogEventResult({ result: '丢包 42' })).toBe('Dropped 42 packets')

      await setLocale('zh-CN')
      expect(localizeConnectionStatus({ statusCode: 'connected', statusText: 'Connected' })).toBe('已建立')
      expect(localizeConnectionStatus({ statusCode: 'interrupted', statusText: 'Interrupted' })).toBe('记录中断')
      expect(localizeLogEventStatus({ statusCode: 'dnsTimeout', status: 'Query timed out' })).toBe('查询超时')
      expect(
        localizeLogEventResult({ resultCode: 'droppedPackets', resultParams: { count: '42' }, result: 'Dropped 42 packets' }),
      ).toBe('丢包 42')
      expect(localizeLogEventResult({ result: 'Non-existent domain (NXDOMAIN)' })).toBe('域名不存在')
    } finally {
      await setLocale('en')
    }
  })

  test('parses both English and legacy Chinese DNS lookup answers', () => {
    const enAnswer = parseDnsLookupAnswer('Query: example.com. A\nStatus: No Error\nResponse truncated\nexample.com. 60 IN A 1.2.3.4\n')
    expect(enAnswer).toEqual({
      query: 'example.com. A',
      status: 'No Error',
      truncated: true,
      empty: false,
      records: ['example.com. 60 IN A 1.2.3.4'],
    })

    const zhAnswer = parseDnsLookupAnswer('查询：example.com. A\n状态：No Error\n无应答记录\n')
    expect(zhAnswer).toEqual({
      query: 'example.com. A',
      status: 'No Error',
      truncated: false,
      empty: true,
      records: [],
    })
  })
})
