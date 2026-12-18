import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { test } from 'node:test'
import { planRelease } from './plan.mjs'

const pub = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')
const baseUpdateConfig = {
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

const contracts = { version: '1.2.0', core: '1.2.0', apkVersion: '1.2.0-r0', assets: 14 }

test('push on valid stable v* tag enables production stable channel with release apkVersion', () => {
  const plan = planRelease({
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF: 'refs/tags/v1.2.0',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v1.2.0',
  }, { contracts, updateConfig: baseUpdateConfig })
  assert.equal(plan.isProductionPush, true)
  assert.equal(plan.channel, 'stable')
  assert.equal(plan.apkVersion, '1.2.0-r0')
  assert.equal(plan.enableUpdates, '1')
  assert.equal(plan.selected.length, 5)
})

test('push on valid prerelease tag selects prerelease channel and maps apkVersion', () => {
  const plan = planRelease({
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF: 'refs/tags/v1.2.0-rc.2',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v1.2.0-rc.2',
  }, { contracts: { ...contracts, version: '1.2.0-rc.2' }, updateConfig: { ...baseUpdateConfig, publicKeys: [] } })
  assert.equal(plan.isProductionPush, true)
  assert.equal(plan.channel, 'prerelease')
  assert.equal(plan.apkVersion, '1.2.0_rc2-r0')
})

test('workflow_dispatch even when run on an existing v* tag is ALWAYS dry-run', () => {
  for (const env of [
    { GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_REF: 'refs/heads/main', GITHUB_REF_TYPE: 'branch', GITHUB_REF_NAME: 'main', INPUT_PLATFORMS: 'linux-x86_64' },
    { GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_REF: 'refs/tags/v1.2.0', GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: 'v1.2.0', INPUT_PLATFORMS: 'all' },
    { GITHUB_EVENT_NAME: 'workflow_dispatch', GITHUB_REF: 'refs/tags/v1.2.0-rc.1', GITHUB_REF_TYPE: 'tag', GITHUB_REF_NAME: 'v1.2.0-rc.1', INPUT_PLATFORMS: 'macos-aarch64' },
  ]) {
    const plan = planRelease(env, { contracts, updateConfig: { ...baseUpdateConfig, publicKeys: [] } })
    assert.equal(plan.isProductionPush, false)
    assert.equal(plan.channel, 'dry-run')
    assert.equal(plan.tag, '')
    assert.match(plan.apkVersion, /^1\.2\.0_git\d+~[0-9a-f]{12}-r0$/)
  }
})

test('stable push fails fast when release/update.json lacks an active public key or tag mismatches repo version', () => {
  assert.throws(() => planRelease({
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF: 'refs/tags/v1.2.0',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v1.2.0',
  }, { contracts, updateConfig: { ...baseUpdateConfig, publicKeys: [] } }), /active Ed25519 public key/)

  assert.throws(() => planRelease({
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF: 'refs/tags/v1.2.1',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v1.2.1',
  }, { contracts, updateConfig: baseUpdateConfig }), /does not match repository version/)

  assert.throws(() => planRelease({
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF: 'refs/tags/experiment/foo',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'experiment/foo',
  }, { contracts, updateConfig: baseUpdateConfig }), /not eligible/)
})

test('stable push synthesizes update config from GITHUB_REPOSITORY and CAGE_UPDATE_PUBLIC_KEYS', () => {
  const plan = planRelease({
    GITHUB_EVENT_NAME: 'push',
    GITHUB_REF: 'refs/tags/v1.2.0',
    GITHUB_REF_TYPE: 'tag',
    GITHUB_REF_NAME: 'v1.2.0',
    GITHUB_REPOSITORY: 'example/cage',
    CAGE_UPDATE_PUBLIC_KEYS: JSON.stringify([
      { id: '2026-v1', algorithm: 'ed25519', status: 'active', publicKey: pub },
    ]),
  }, { contracts })
  assert.equal(plan.channel, 'stable')
  assert.equal(plan.enableUpdates, '1')
  assert.equal(plan.activeKeyCount, 1)
})
