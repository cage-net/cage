import assert from 'node:assert/strict'
import { generateKeyPairSync } from 'node:crypto'
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { resolveUpdateConfig } from './render-update-config.mjs'

const pub = generateKeyPairSync('ed25519').publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')
const spki = 'a'.repeat(64)

test('repo default release/update.json resolves as an unconfigured neutral template', () => {
  const res = resolveUpdateConfig({})
  assert.equal(res.source, 'repo-default')
  assert.equal(res.configured, false)
  assert.equal(res.activeKeyCount, 0)
  assert.equal(res.sourceCount, 0)
})

test('synthesizes GitHub Releases source, keys, mirrors, and Windows publishers from CI variables', () => {
  const res = resolveUpdateConfig({
    GITHUB_REPOSITORY: 'example/cage',
    CAGE_UPDATE_PUBLIC_KEYS: JSON.stringify([
      { id: '2026-v1', algorithm: 'ed25519', status: 'active', publicKey: pub },
    ]),
    CAGE_UPDATE_MIRRORS: 'https://dl.example.com/cage, https://cdn.example.com/cage/',
    CAGE_WINDOWS_PUBLISHERS: JSON.stringify([
      { name: 'Example Publisher', spkiSha256: spki },
    ]),
  })
  assert.equal(res.source, 'env')
  assert.equal(res.configured, true)
  assert.equal(res.activeKeyCount, 1)
  assert.equal(res.sourceCount, 3)
  assert.equal(res.config.sources[0].feedUrl, 'https://github.com/example/cage/releases/latest/download/release.json')
  assert.equal(res.config.sources[0].assetPrefix, 'https://github.com/example/cage/releases/download/')
  assert.equal(res.config.sources[1].id, 'mirror-1')
  assert.equal(res.config.sources[2].baseUrl, 'https://cdn.example.com/cage/')
  assert.equal(res.config.windowsPublishers[0].spkiSha256, spki)
})

test('CAGE_UPDATE_CONFIG file override and CAGE_UPDATE_CONFIG_JSON override take precedence', t => {
  const dir = mkdtempSync(join(tmpdir(), 'cage-update-cfg-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const cfgPath = join(dir, 'custom-update.json')
  const custom = {
    schema: 1,
    defaultSource: 'github',
    sources: [{
      id: 'github',
      label: 'GitHub Releases',
      kind: 'github-releases',
      feedUrl: 'https://github.com/custom/cage/releases/latest/download/release.json',
      assetPrefix: 'https://github.com/custom/cage/releases/download/',
      redirectHosts: ['objects.githubusercontent.com'],
    }],
    publicKeys: [{ id: 'custom-v1', algorithm: 'ed25519', status: 'active', publicKey: pub }],
    windowsPublishers: [],
  }
  writeFileSync(cfgPath, JSON.stringify(custom))

  const fromFile = resolveUpdateConfig({ CAGE_UPDATE_CONFIG: cfgPath, GITHUB_REPOSITORY: 'ignored/repo' })
  assert.equal(fromFile.source, 'file')
  assert.equal(fromFile.config.publicKeys[0].id, 'custom-v1')

  const fromJson = resolveUpdateConfig({ CAGE_UPDATE_CONFIG_JSON: JSON.stringify(custom) })
  assert.equal(fromJson.source, 'env-json')
  assert.equal(fromJson.config.sources[0].feedUrl, custom.sources[0].feedUrl)
})

test('rejects invalid repository slug or public keys without any update source', () => {
  assert.throws(() => resolveUpdateConfig({
    CAGE_RELEASE_REPOSITORY: 'not a repo',
  }), /Invalid repository identifier/)

  assert.throws(() => resolveUpdateConfig({
    CAGE_UPDATE_PUBLIC_KEYS: JSON.stringify([
      { id: '2026-v1', algorithm: 'ed25519', status: 'active', publicKey: pub },
    ]),
  }), /at least one update source/)
})
