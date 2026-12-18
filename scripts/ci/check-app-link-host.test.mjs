import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { resolve, dirname } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const read = (rel) => readFileSync(resolve(root, rel), 'utf8')

test('universal link host is injected via CAGE_APP_LINK_HOST across Rust and macOS signing without hardcoding', () => {
  const rust = read('crates/config/subscription/src/app_link.rs')
  assert.match(rust, /option_env!\("CAGE_APP_LINK_HOST"\)/, 'app_link.rs must read CAGE_APP_LINK_HOST at build time')
  assert.doesNotMatch(
    rust.split('#[cfg(test)]')[0],
    /links\.cage\.example/,
    'app_link.rs production code must not hardcode a universal link host',
  )

  const macosSign = read('scripts/release/sign-macos.mjs')
  assert.match(macosSign, /process\.env\.CAGE_APP_LINK_HOST/, 'sign-macos.mjs must read CAGE_APP_LINK_HOST')
  assert.doesNotMatch(macosSign, /links\.cage\.example/, 'sign-macos.mjs must not hardcode a universal link host')
})
