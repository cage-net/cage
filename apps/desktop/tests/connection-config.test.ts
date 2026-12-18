import { expect, test } from 'bun:test'
import type { Connection, Settings } from '../src/types'
import { applicationFilterPatch, applicationIdentifierCondition, bypassPatch, hostCidr, processName, quickRule, rulePatch } from '../src/lib/connection-config'
import { trayQuickRulePatch, type TrayQuickRule } from '../src/lib/tray-bridge'

const settings: Settings = { proxies: [], rules: ['PROCESS-NAME,service.exe,PASS', 'DOMAIN,old.example,DIRECT', 'MATCH,REJECT'] }

test('uses matching application identity and omits quick config for unknown identities', () => {
  expect(applicationIdentifierCondition({ backend: 'macosFlow', appIdentifier: 'com.example.App' } as Connection)).toEqual({ kind: 'signing', value: 'com.example.App' })
  const helper = { backend: 'macosFlow', appIdentifier: 'com.example.App', application: { signing_id: 'com.example.App.helper', owner_bundle_id: 'com.example.App' } } as Connection
  expect(applicationIdentifierCondition(helper)).toEqual({ kind: 'owner', value: 'com.example.App' })
  expect(quickRule({ kind: 'owner', value: 'com.example.App' }, 'com.example.App', 'DIRECT', false)).toBe('OWNER-BUNDLE-ID,com.example.App,DIRECT')
  expect(applicationIdentifierCondition({ appIdentifier: 'com.example.App', application: { bundle_id: 'com.example.App' } } as Connection)).toEqual({ kind: 'bundle', value: 'com.example.App' })
  expect(applicationIdentifierCondition({ appIdentifier: '/usr/bin/curl' } as Connection)).toBeUndefined()
  expect(applicationIdentifierCondition({ backend: 'macosFlow', appIdentifier: 'unknown' } as Connection)).toBeUndefined()
})

test('matches application paths literally, covering app bundle processes without false prefix matches', () => {
  const path = { kind: 'path' as const, value: '/Applications/Example (Beta).app' }
  const rule = quickRule(path, path.value, 'DIRECT', false)
  const regex = new RegExp(rule.slice('PROCESS-PATH-REGEX,'.length, -',DIRECT'.length))
  expect(regex.test('/Applications/Example (Beta).app/Contents/MacOS/Example')).toBe(true)
  expect(regex.test('/Applications/Example (Beta).app2/Contents/MacOS/Example')).toBe(false)
  expect(regex.test('/Applications/Example Beta.app/Contents/MacOS/Example')).toBe(false)
  const executable = String.raw`C:\Tools\a+b.exe`
  const fileRule = quickRule({ kind: 'path', value: executable }, executable, 'DIRECT', false)
  const fileRegex = new RegExp(fileRule.slice('PROCESS-PATH-REGEX,'.length, -',DIRECT'.length))
  expect(fileRegex.test(executable)).toBe(true)
  expect(fileRegex.test(`${executable}.old`)).toBe(false)
})

test('switches application filter mode, removes the process from the opposite list, and preserves other entries', () => {
  const current: Settings = { ...settings, applicationFilter: { mode: 'exclude', include: ['Other.exe'], exclude: ['Example.exe', 'Third.exe'] } }
  expect(applicationFilterPatch(current, 'example.exe', 'include', true).applicationFilter).toEqual({ mode: 'include', include: ['Other.exe', 'example.exe'], exclude: ['Third.exe'] })
  expect(applicationFilterPatch(current, 'Example.exe', 'include', false).applicationFilter).toEqual({ mode: 'include', include: ['Other.exe', 'Example.exe'], exclude: ['Third.exe'] })
  expect(applicationFilterPatch({ ...current, applicationFilter: { mode: 'all', include: ['Other.exe'], exclude: [] } }, 'Example.exe', 'exclude', true).applicationFilter).toEqual({ mode: 'exclude', include: ['Other.exe'], exclude: ['Example.exe'] })
  expect(() => applicationFilterPatch(current, 'example.exe', 'exclude', true)).toThrow()
  expect(() => applicationFilterPatch(current, '/usr/bin/curl', 'include', false)).toThrow()
})

test('derives process name only from executable identity and defaults single IPs to host CIDRs', () => {
  expect(processName({ application: { executable: 'C:\\Program Files\\Example\\Example.exe' } } as Connection)).toBe('Example.exe')
  expect(processName({ application: { executable: '/Applications/Example.app/Contents/MacOS/Example' } } as Connection)).toBe('Example')
  expect(processName({ appName: 'Example', appPath: '/Applications/Example.app' } as Connection)).toBeUndefined()
  expect(hostCidr('203.0.113.8')).toBe('203.0.113.8/32')
  expect(hostCidr('2001:db8::1')).toBe('2001:db8::1/128')
  expect(hostCidr('example.com')).toBeUndefined()
})

test('routing rules support exact domains, suffixes, and dual-stack CIDRs while rejecting injection and invalid CIDRs', () => {
  const domain = { kind: 'domain' as const, value: 'api.example.com' }
  expect(quickRule(domain, domain.value, 'DIRECT', false)).toBe('DOMAIN,api.example.com,DIRECT')
  expect(quickRule(domain, domain.value, 'Proxy A', true)).toBe('DOMAIN-SUFFIX,api.example.com,Proxy A')
  expect(quickRule({ kind: 'ip', value: '' }, '2001:db8::/64', 'REJECT', false)).toBe('IP-CIDR6,2001:db8::/64,REJECT')
  expect(() => quickRule(domain, 'example.com\nMATCH', 'DIRECT', false)).toThrow()
  expect(() => quickRule({ kind: 'ip', value: '' }, '203.0.113.8/33', 'DIRECT', false)).toThrow()
})

test('adding standard rules preserves NetFilter process prefix and rejects duplicates or conflicting policies', () => {
  const rule = 'DOMAIN,new.example,DIRECT'
  expect(rulePatch(settings, rule, true).rules).toEqual([settings.rules[0], rule, ...settings.rules.slice(1)])
  expect(rulePatch(settings, rule, false).rules?.[0]).toBe(rule)
  expect(rulePatch(settings, 'PROCESS-NAME,Example.exe,DIRECT', true).rules?.[0]).toBe('PROCESS-NAME,Example.exe,DIRECT')
  expect(() => rulePatch(settings, 'DOMAIN,old.example,DIRECT', true)).toThrow()
  expect(() => rulePatch(settings, 'DOMAIN,old.example,REJECT', true)).toThrow()
})

test('tray quick rules append conditions by match scope and modify only the target rule set', () => {
  const other = { name: 'Other Rule Set', rules: ['DOMAIN,other.example'] }
  const target = { name: 'Target Rule Set', rules: ['DOMAIN,old.example'] }
  let current = { ...settings, ruleSets: [other, target] }
  const requests: TrayQuickRule[] = [
    { ruleSet: target.name, kind: 'domain', value: 'api.example.com', suffix: true },
    { ruleSet: target.name, kind: 'domain', value: 'api.example.com', suffix: false },
    { ruleSet: target.name, kind: 'ip', value: '203.0.113.8' },
    { ruleSet: target.name, kind: 'ip', value: '2001:db8::1' },
    { ruleSet: target.name, kind: 'owner', value: 'com.example.App' },
  ]
  for (const request of requests) {
    const patch = trayQuickRulePatch(current, request, false)
    expect(patch.rules).toBeUndefined()
    current = { ...current, ...patch }
  }
  expect(current.ruleSets).toEqual([other, {
    name: target.name,
    rules: [
      ...target.rules,
      'DOMAIN-SUFFIX,api.example.com',
      'DOMAIN,api.example.com',
      'IP-CIDR,203.0.113.8/32',
      'IP-CIDR6,2001:db8::1/128',
      'OWNER-BUNDLE-ID,com.example.App',
    ],
  }])
  expect(() => trayQuickRulePatch(current, requests[0], false)).toThrow()
  expect(() => trayQuickRulePatch(settings, requests[0], false)).toThrow()
})

test('process bypass preserves allowlist mode with platform casing and switches all-mode to denylist while keeping allowlist', () => {
  const process = { kind: 'process' as const, value: 'example.exe' }
  const included: Settings = { ...settings, applicationFilter: { mode: 'include', include: ['Example.exe', 'Other.exe'], exclude: ['Third.exe'] } }
  expect(bypassPatch(included, process, process.value, true).applicationFilter).toEqual({ mode: 'include', include: ['Other.exe'], exclude: ['Third.exe'] })
  expect(() => bypassPatch(included, process, process.value, false)).toThrow()
  expect(bypassPatch({ ...included, applicationFilter: { mode: 'all', include: ['Other.exe'], exclude: ['Third.exe'] } }, process, process.value, true).applicationFilter).toEqual({ mode: 'exclude', include: ['Other.exe'], exclude: ['Third.exe', 'example.exe'] })
  expect(bypassPatch({ ...included, applicationFilter: { mode: 'all', include: [], exclude: ['Example.exe'] } }, process, process.value, true).applicationFilter).toEqual({ mode: 'exclude', include: [], exclude: ['Example.exe'] })
  expect(() => bypassPatch({ ...settings, applicationFilter: { mode: 'exclude', include: [], exclude: ['Example.exe'] } }, process, process.value, true)).toThrow()
})

test('CIDR bypass preserves existing entries and rejects duplicate or invalid CIDRs', () => {
  const current = { ...settings, bypassCidr: ['10.0.0.0/8'] }
  expect(bypassPatch(current, { kind: 'ip', value: '' }, '203.0.113.8/32', true)).toEqual({ bypassCidr: ['10.0.0.0/8', '203.0.113.8/32'] })
  expect(() => bypassPatch(current, { kind: 'ip', value: '' }, '10.0.0.0/8', true)).toThrow()
  expect(() => bypassPatch(current, { kind: 'ip', value: '' }, 'example.com', true)).toThrow()
})
