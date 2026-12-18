import { expect, test } from 'bun:test'
import { formatRow, inlineScriptFields, mapRuleDetection, parseRow, quoteInlineScript, ruleEntries, setRuleEnabled, storedRuleLines } from '../src/lib/rules'
import { countRules, ruleLines, type Settings } from '../src/types'
import { parseSettings, toEngineConfig } from '../src/lib/settings'
import { classificationFilters, rulePatch, ruleSetReferenced } from '../src/lib/connection-config'
import { countReferences, renameReferences } from '../src/lib/proxies'

test('persists proxy group and rule set icons across config round-trips and omits the field when reset', () => {
  const settings: Settings = {
    proxies: [],
    rules: [],
    proxyGroups: [{ name: 'Work', icon: 'briefcase-business', type: 'select', source: 'all' }],
    ruleSets: [{ id: 'media', name: 'Streaming', icon: 'film', rules: ['DOMAIN-SUFFIX,example.com'] }],
  }
  const restored = parseSettings(JSON.parse(JSON.stringify(toEngineConfig(settings))))
  expect(restored.proxyGroups?.[0].icon).toBe('briefcase-business')
  expect(restored.ruleSets?.[0].icon).toBe('film')
  expect(restored.ruleSets?.[0].id).toBe('media')

  const reset = JSON.parse(JSON.stringify(toEngineConfig({
    ...settings,
    proxyGroups: settings.proxyGroups?.map((group) => ({ ...group, icon: undefined })),
    ruleSets: settings.ruleSets?.map((set) => ({ ...set, icon: undefined })),
  })))
  expect(reset.groups[0]).not.toHaveProperty('icon')
  expect(reset.ruleSets[0]).not.toHaveProperty('icon')
})

test('preserves classifier tag conditions verbatim, including delimiters inside quotes', () => {
  const rules = [
    'TAG,browser,DIRECT',
    'TAG,app="chrome",REJECT',
    'TAG,note="a,b)\\\"",DIRECT',
    'TAG,app="chrome",DIRECT',
    'AND,((TAG,browser),(DOMAIN-KEYWORD,github)),PROXY',
  ]
  for (const line of rules) {
    const row = parseRow(line)!
    expect(row.kind).toBe('raw')
    expect(formatRow(row)).toBe(line)
    expect(formatRow(parseRow(setRuleEnabled(line, false))!)).toBe(setRuleEnabled(line, false))
  }
  const classifier = [{
    when: { type: 'and' as const, conditions: ['RULE-SET,bilibili', { type: 'dst.port', value: 443 }] },
    set: { 'target:service': 'bilibili' },
  }]
  const saved = toEngineConfig({ proxies: [], rules, classifier })
  const restored = parseSettings(JSON.parse(JSON.stringify(saved)))
  expect(restored.rules).toEqual(rules)
  expect(restored.classifier).toEqual(classifier)
})

test('maps rule detection results back to visible rows and preserves classification tags', () => {
  const result = mapRuleDetection([
    '# comment', '# disabled: MATCH,REJECT', 'DOMAIN,example.com,PASS', 'TAG,browser,DIRECT',
  ], {
    decision: { type: 'direct' }, mode: 'rule', matchedIndex: 1, matches: [false, true],
    tags: { browser: true },
  })
  expect(result.value.matchedIndex).toBe(2)
  expect(result.value.matches).toEqual([false, false, true])
  expect(result.value.tags).toEqual({ browser: true })
})

test('disabling and re-enabling simple, compound, and rule-set rules preserves original text without stacking markers', () => {
  for (const line of ['domain.suffix,example.com,DIRECT', 'AND,((DOMAIN,a),(DST-PORT,443)),REJECT', 'RULE-SET,web,DIRECT', '  MATCH,REJECT  ']) {
    const disabled = setRuleEnabled(line, false)
    expect(setRuleEnabled(disabled, false)).toBe(disabled)
    expect(setRuleEnabled(disabled, true)).toBe(line)
    expect(parseRow(disabled)?.enabled).toBe(false)
    expect(ruleLines([disabled])).toEqual([])
  }
  expect(parseRow('# plain comment')?.kind).toBe('comment')
  const row = parseRow('# disabled: domain.suffix,example.com,DIRECT')!
  expect(formatRow({ ...row, ...{ policy: 'REJECT' } })).toBe('# disabled: domain.suffix,example.com,REJECT')
})

test('saving and reloading preserves comments, blank lines, disabled rules, and order while extracting active rules', () => {
  const rules = ['# comment', '', '# disabled: MATCH,REJECT', 'DOMAIN,example.com,DIRECT', 'MATCH,REJECT']
  const saved = toEngineConfig({ proxies: [], rules })
  expect(saved.rules).toEqual(rules)
  expect(parseSettings(JSON.parse(JSON.stringify(saved))).rules).toEqual(rules)
  expect(storedRuleLines(rules.join('\n'))).toEqual(rules)
  expect(ruleLines(rules)).toEqual(rules.slice(3))
  expect(countRules(rules)).toBe(2)
  expect(ruleEntries(rules).map(({ enabled, line }) => [enabled, line])).toEqual([[false, 2], [true, 3], [true, 4]])
})

test('quick-add preserves disabled items, comments, and process prefix while including disabled items in duplicate and reference checks', () => {
  const settings: Settings = { proxies: [], rules: ['# comment', '# disabled: MATCH,REJECT', 'PROCESS-NAME,a.exe,PASS', '', 'MATCH,DIRECT'] }
  expect(rulePatch(settings, 'DOMAIN,new.example,DIRECT', true).rules).toEqual([...settings.rules.slice(0, 4), 'DOMAIN,new.example,DIRECT', 'MATCH,DIRECT'])
  expect(() => rulePatch(settings, 'MATCH,REJECT', false)).toThrow()
  expect(ruleSetReferenced({ ...settings, rules: ['# disabled: RULE-SET,web,DIRECT'] }, 'web')).toBe(true)
  const rules = ['# disabled: DOMAIN,a,node', '# DOMAIN,a,node']
  expect(countReferences(rules, 'node')).toBe(1)
  expect(renameReferences(rules, 'node', 'new')).toEqual(['# disabled: DOMAIN,a,new', '# DOMAIN,a,node'])
})

test('counts outbound references for rules with no-resolve while preserving options and whitespace', () => {
  const rule = ' # disabled: IP-CIDR,10.0.0.0/8,  Home  ,no-resolve '
  expect(countReferences([rule], 'home')).toBe(1)
  expect(countReferences([rule], 'no-resolve')).toBe(0)
  expect(renameReferences([rule], 'home', 'Work')).toEqual([rule.replace('Home', 'Work')])
})

test('maps detection results back to list indices skipping disabled rules while preserving subsequent matches and default policy', async () => {
  const { mapRuleDetection } = await import('../src/lib/rules')
  const rules = ['# comment', '# disabled: MATCH,REJECT', 'DOMAIN,a,DIRECT', '# disabled: RULE-SET,web,DIRECT', 'MATCH,REJECT']
  const result = mapRuleDetection(rules, { decision: { type: 'direct' }, matchedIndex: 0, matches: [true, true] })
  expect(result.value.matchedIndex).toBe(1)
  expect(result.value.matches).toEqual([false, true, false, true])
  expect(result.rules.map((rule) => rule.enabled)).toEqual([false, true, false, true])
  expect(mapRuleDetection(rules, { decision: { type: 'direct' }, matchedIndex: null, matches: [false, false] }).value.matchedIndex).toBeNull()
})

test('disabled inline script rules round-trip between text and rows while preserving quotes, backslashes, and newlines', () => {
  const value = String.raw`["a,b)", /\.example$/].some(
  pattern => String(pattern).includes(flow.domain ?? "")
)`
  const rule = `# disabled: script.inline,"${value.replaceAll('"', '""')}",node`
  const lines = ['# comment', rule, 'MATCH,DIRECT']
  const row = parseRow(rule)!
  expect(row).toEqual({ kind: 'simple', token: 'script.inline', value, policy: 'node', extra: '', enabled: false })
  expect(formatRow(row)).toBe(rule)
  expect(storedRuleLines(lines.join('\r\n'))).toEqual(lines)
  expect(ruleLines(lines.join('\n'))).toEqual(['MATCH,DIRECT'])
  expect(renameReferences(lines.join('\n'), 'node', 'other')).toBe(
    ['# comment', rule.replace(/,node$/, ',other'), 'MATCH,DIRECT'].join('\n'),
  )
})

test('extracts only real inline script fields from compound rules while preserving other scripts and rule-set references', () => {
  const first = 'flow.domain === "(RULE-SET,fake)"'
  const second = 'false ||\n true'
  const rule = `AND,((TAG,note="(script.inline,\\"label\\")"),(PROCESS-PATH-REGEX,^(x,y){1,2}$),(script.inline,${quoteInlineScript(first)}),(NOT,((script.inline,${quoteInlineScript(second)}))),(rule.set,real)),DIRECT`
  const scripts = inlineScriptFields(rule)
  expect(scripts.map(({ value }) => value)).toEqual([first, second])
  expect(storedRuleLines(rule + '\nMATCH,PASS')).toEqual([rule, 'MATCH,PASS'])
  const { start, end } = scripts[1]
  const edited = rule.slice(0, start) + quoteInlineScript('true') + rule.slice(end)
  expect(inlineScriptFields(edited).map(({ value }) => value)).toEqual([first, 'true'])
  const settings: Settings = { proxies: [], rules: [rule] }
  expect(ruleSetReferenced(settings, 'real')).toBe(true)
  expect(ruleSetReferenced(settings, 'fake')).toBe(false)
})

test('classifier reuses rule set IDs and connection queries support multiple dimensions', () => {
  const settings: Settings = {
    proxies: [],
    rules: [],
    ruleSets: [{ id: 'video', name: 'Video Services', rules: ['DOMAIN-SUFFIX,bilibili.com'] }],
    classifier: [{
      when: { type: 'and', conditions: [{ type: 'rule.set', value: ['video'] }, 'DST-PORT,443'] },
      set: { 'target:category': 'video' },
    }],
  }
  expect(ruleSetReferenced(settings, 'Video Services')).toBe(true)
  expect(classificationFilters('client:app="Chrome Beta" target:category=video browser=true')).toEqual([
    ['client:app', 'Chrome Beta'], ['target:category', 'video'], ['browser', true],
  ])
  expect(classificationFilters('Chrome Beta')).toBeNull()
})
