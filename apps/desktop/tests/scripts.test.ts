import { expect, test } from 'bun:test'
import { saveScript, scriptDraftError, scriptReferences } from '../src/lib/scripts'
import type { NamedScript, RuleSet, Settings } from '../src/types'

const script: NamedScript = { name: 'Workplace', id: 'work', code: 'function match() { return true }' }

test('finds direct and indirect script references, preserving disabled state and skipping tags and inline script strings', () => {
  const conditions: RuleSet = { name: 'Office', rules: ['OR,((script.ref,LOCAL/work),(script.ref,Workplace))'] }
  const settings: Settings = {
    proxies: [], ruleSets: [conditions, { name: 'Workplace', rules: ['DOMAIN,work.example'] }], scripts: [script],
    rules: [
      '# comment',
      '# disabled: AND,((DOMAIN,example.com),(script.ref,work)),REJECT',
      'rule.set,Office,DIRECT',
      'rule.set,Workplace,DIRECT',
      'TAG,note="(script.ref,Workplace)",REJECT',
      'script.inline,"flow.domain === ""(script.ref,Workplace)""",REJECT',
    ],
  }
  const references = scriptReferences(settings)(script)
  expect(references.map(({ set, via, number, enabled }) => [set?.name, via?.name, number, enabled])).toEqual([
    [undefined, undefined, 1, false], ['Office', undefined, 1, true], [undefined, 'Office', 2, true],
  ])
})

test('resolves script names for remote rule sets within their own provider scope', () => {
  const remote = { ...script, name: 'source/work', displayName: 'Workplace', providerId: 'source' }
  const conditions: RuleSet = { name: 'source/sets', providerId: 'source', rules: ['script.ref,Workplace'] }
  const settings: Settings = { proxies: [], rules: ['RULE-SET,source/sets,DIRECT'], scripts: [script] }
  const references = scriptReferences(settings, [conditions], [remote])
  expect(references(script)).toEqual([])
  expect(references(remote).map(({ set, via }) => [set?.name, via?.name])).toEqual([
    ['source/sets', undefined], [undefined, 'source/sets'],
  ])
})

test('renaming a script updates live references while preserving IDs, comments, and disabled prefixes', () => {
  const next = { ...script, name: 'OnDuty' }
  const settings: Settings = {
    proxies: [], scripts: [script], ruleSets: [{ name: 'Office', rules: ['script.ref, Workplace '] }],
    rules: ['# script.ref,Workplace,PASS', '# disabled: AND,((script.ref, Workplace ),(script.ref,local/work)),DIRECT'],
  }
  expect(saveScript(settings, next, script)).toEqual({
    scripts: [next],
    rules: ['# script.ref,Workplace,PASS', '# disabled: AND,((script.ref, OnDuty ),(script.ref,local/work)),DIRECT'],
    ruleSets: [{ name: 'Office', rules: ['script.ref, OnDuty '] }],
  })
  const unkeyed = { ...script, id: undefined }
  expect(saveScript({ proxies: [], rules: ['script.ref,local/Workplace,PASS'], scripts: [unkeyed] },
    { ...unkeyed, name: 'OnDuty' }, unkeyed).rules).toEqual(['script.ref,local/OnDuty,PASS'])
  expect(scriptDraftError({ ...next, name: 'OTHER' }, [script, { name: 'Misc', id: 'other', code: 'function match() { return true }' }], script))
    .not.toBeNull()
})
