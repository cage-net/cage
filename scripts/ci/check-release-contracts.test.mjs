import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { test } from 'node:test'
import {
  checkReleaseContracts,
  parseStrictSemver,
  toOpenWrtApkVersion,
  validateSigningPolicy,
  validateUpdateConfig,
} from './check-release-contracts.mjs'

test('strict SemVer parser accepts canonical v1 formats and rejects malformed prereleases', () => {
  assert.deepEqual(parseStrictSemver('1.0.0'), { raw: '1.0.0', core: '1.0.0', major: 1, minor: 0, patch: 0, prerelease: null })
  assert.deepEqual(parseStrictSemver('1.2.3-rc.1'), { raw: '1.2.3-rc.1', core: '1.2.3', major: 1, minor: 2, patch: 3, prerelease: { kind: 'rc', num: 1 } })
  for (const bad of ['v1.0.0', '01.0.0', '1.0.0-rc..1', '1.0.0-rc.0', '1.0.0-01', '1.0.0-preview.1', '1.0']) {
    assert.equal(parseStrictSemver(bad), null, bad)
  }
})

test('OpenWrt APK version mapping preserves ordering semantics', () => {
  assert.equal(toOpenWrtApkVersion('1.0.0'), '1.0.0-r0')
  assert.equal(toOpenWrtApkVersion('1.0.0-alpha.1'), '1.0.0_alpha1-r0')
  assert.equal(toOpenWrtApkVersion('1.0.0-beta.2'), '1.0.0_beta2-r0')
  assert.equal(toOpenWrtApkVersion('1.0.0-rc.10'), '1.0.0_rc10-r0')
})

test('validateUpdateConfig rejects non-443 built-in sources, bad keys, and unknown defaultSource', () => {
  const pub = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')
  const valid = {
    schema: 1,
    defaultSource: 'auto',
    sources: [{
      id: 'github',
      label: 'GitHub',
      kind: 'github-releases',
      feedUrl: 'https://github.com/org/cage/releases/latest/download/release.json',
      assetPrefix: 'https://github.com/org/cage/releases/download/',
      redirectHosts: ['objects.githubusercontent.com'],
    }],
    publicKeys: [{ id: '2026-v1', algorithm: 'ed25519', status: 'active', publicKey: pub }],
    windowsPublishers: [],
  }
  assert.equal(validateUpdateConfig(valid).activeKeyCount, 1)
  assert.throws(() => validateUpdateConfig({
    ...valid,
    sources: [{ ...valid.sources[0], feedUrl: 'https://github.com:8443/org/cage/releases/latest/download/release.json' }],
  }), /default HTTPS port 443/)
  assert.throws(() => validateUpdateConfig({
    ...valid,
    publicKeys: [{ id: 'k1', algorithm: 'ed25519', status: 'active', publicKey: 'bad' }],
  }), /32-byte base64/)
  assert.throws(() => validateUpdateConfig({ ...valid, defaultSource: 'missing' }), /Unknown defaultSource/)

  const neutral = {
    schema: 1,
    defaultSource: 'auto',
    sources: [],
    publicKeys: [],
    windowsPublishers: [],
  }
  assert.deepEqual(validateUpdateConfig(neutral), { activeKeyCount: 0, sourceCount: 0, configured: false })
  assert.throws(() => validateUpdateConfig(neutral, { requireSources: true }), /at least one update source/)
  assert.throws(() => validateUpdateConfig({ ...neutral, publicKeys: valid.publicKeys }), /at least one update source/)
})

test('validateSigningPolicy rejects unknown osSigning levels', () => {
  assert.throws(() => validateSigningPolicy({
    schema: 1,
    channels: {
      stable: { requireActiveUpdateKey: true, minimumOsSigning: { 'windows-x86_64': 'bogus' } },
      prerelease: { requireActiveUpdateKey: false, minimumOsSigning: {} },
      'dry-run': { requireActiveUpdateKey: false, minimumOsSigning: {} },
    },
  }), /Invalid minimumOsSigning/)
})

test('repository release contracts pass end-to-end', () => {
  const result = checkReleaseContracts()
  assert.ok(result.assets >= 10)
})
