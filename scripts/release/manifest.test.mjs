// Tests for Schema v1 release manifest, identity-bound checksum inventory, and shared test vectors.
import assert from 'node:assert/strict'
import { createHash, generateKeyPairSync, sign, verify } from 'node:crypto'
import { mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { test } from 'node:test'
import { parseStrictSemver } from '../ci/check-release-contracts.mjs'
import { buildReleaseArtifacts, compareSemver, verifyReleaseEnvelope } from './manifest.mjs'

const keys = generateKeyPairSync('ed25519')
const publicKeyBase64 = keys.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')
const retiringKeys = generateKeyPairSync('ed25519')
const retiringPublicBase64 = retiringKeys.publicKey.export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')

const testUpdateConfig = {
  schema: 1,
  defaultSource: 'auto',
  sources: [
    {
      id: 'github',
      label: 'GitHub Releases',
      kind: 'github-releases',
      feedUrl: 'https://github.com/example/cage/releases/latest/download/release.json',
      assetPrefix: 'https://github.com/example/cage/releases/download/',
      redirectHosts: ['objects.githubusercontent.com'],
    },
  ],
  publicKeys: [
    { id: '2026-v1', algorithm: 'ed25519', status: 'active', publicKey: publicKeyBase64 },
    { id: '2025-old', algorithm: 'ed25519', status: 'retiring', publicKey: retiringPublicBase64 },
  ],
  windowsPublishers: [],
}

const COMMIT = 'a'.repeat(40)

function createFixture(t, { version = '1.2.0', channel = 'stable', winSigning = 'none', macSigning = 'ad-hoc' } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'cage-manifest-v1-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const assets = join(dir, 'assets')
  const receipts = join(dir, 'receipts')
  mkdirSync(assets)
  mkdirSync(receipts)

  const winBytes = Buffer.from('setup-binary-payload')
  const macBytes = Buffer.from('macos-app-tar-gz-bytes')
  writeFileSync(join(assets, 'cage-windows-x86_64-setup.exe'), winBytes)
  writeFileSync(join(assets, 'cage-macos-aarch64-app.tar.gz'), macBytes)

  writeFileSync(join(receipts, 'receipt-windows-x86_64.json'), JSON.stringify({
    schema: 1,
    stage: 'sign',
    platform: 'windows-x86_64',
    target: 'x86_64-pc-windows-msvc',
    version,
    runtimeProtocol: 1,
    channel,
    commit: COMMIT,
    osSigning: winSigning,
    assets: [{
      file: 'cage-windows-x86_64-setup.exe',
      size: winBytes.length,
      sha256: createHash('sha256').update(winBytes).digest('hex'),
      role: 'desktop',
      format: 'windows-setup-exe',
      updatable: true,
      osSigning: winSigning,
    }],
  }))

  writeFileSync(join(receipts, 'receipt-macos-aarch64.json'), JSON.stringify({
    schema: 1,
    stage: 'sign',
    platform: 'macos-aarch64',
    target: 'aarch64-apple-darwin',
    version,
    runtimeProtocol: 1,
    channel,
    commit: COMMIT,
    osSigning: macSigning,
    assets: [{
      file: 'cage-macos-aarch64-app.tar.gz',
      size: macBytes.length,
      sha256: createHash('sha256').update(macBytes).digest('hex'),
      role: 'desktop',
      format: 'macos-app-tar-gz',
      updatable: true,
      osSigning: macSigning,
    }],
  }))

  return { dir, assets, receipts }
}

const baseEnv = {
  GITHUB_REF_NAME: 'v1.2.0',
  GITHUB_SHA: COMMIT,
  CAGE_RELEASE_REPOSITORY: 'example/cage',
  CAGE_UPDATE_SIGNING_KEY: keys.privateKey.export({ type: 'pkcs8', format: 'pem' }),
  CAGE_UPDATE_SIGNING_KEY_ID: '2026-v1',
  CAGE_PUBLISHED_AT: '2026-12-08T12:00:00Z',
  CAGE_RELEASE_SEQ: '42',
}

test('one macOS receipt signs independent update entries for both desktop variants', t => {
  const { assets, receipts } = createFixture(t)
  const path = join(receipts, 'receipt-macos-aarch64.json')
  const receipt = JSON.parse(readFileSync(path, 'utf8'))
  const file = 'cage-macos-aarch64-app-no-extension.tar.gz'
  const bytes = Buffer.from('no-extension archive')
  const sha256 = createHash('sha256').update(bytes).digest('hex')
  writeFileSync(join(assets, file), bytes)
  receipt.assets.push({ ...receipt.assets[0], file, sha256, size: bytes.length })
  writeFileSync(path, JSON.stringify(receipt))
  const out = buildReleaseArtifacts(baseEnv, assets, receipts, { updateConfig: testUpdateConfig })
  const { payload } = verifyReleaseEnvelope(out.manifestText, testUpdateConfig, {
    expectedChannel: 'stable', nowMs: Date.parse('2026-12-10T00:00:00Z'), minReleaseSeq: 42,
  })
  const full = payload.platforms['macos-aarch64']
  const lite = payload.platforms['macos-aarch64-no-extension']
  assert.equal(full.file, receipt.assets[0].file)
  assert.equal(full.sha256, receipt.assets[0].sha256)
  assert.equal(lite.sha256, sha256)
  assert.equal(lite.file, file)
  assert.equal(lite.url, `https://github.com/example/cage/releases/download/v1.2.0/${file}`)
})

test('builds signed Schema v1 release.json, release-checksums.json, SHA256SUMS, and SHA256SUMS.sig', t => {
  const { assets, receipts } = createFixture(t)
  const out = buildReleaseArtifacts(
    { ...baseEnv, CAGE_UPDATE_MIRROR_BASES: 'https://dl.example.com/cage/' },
    assets,
    receipts,
    { updateConfig: testUpdateConfig },
  )

  assert.equal(out.channel, 'stable')
  assert.equal(out.manifestFileName, 'release.json')
  assert.ok(out.sha256sumsSigText)

  // Verify SHA256SUMS sorting and formatting (no ./ prefix, LF only).
  assert.ok(!out.sha256sumsText.includes('./'))
  const sumLines = out.sha256sumsText.trim().split('\n')
  assert.equal(sumLines.length, 2)
  assert.ok(sumLines[0].endsWith('  cage-macos-aarch64-app.tar.gz'))
  assert.ok(sumLines[1].endsWith('  cage-windows-x86_64-setup.exe'))

  // Verify identity-bound checksums + Ed25519 signature over raw release-checksums.json bytes.
  const checksumsBytes = Buffer.from(out.checksumsText, 'utf8')
  const checksums = JSON.parse(out.checksumsText)
  assert.equal(checksums.schema, 1)
  assert.equal(checksums.tag, 'v1.2.0')
  assert.equal(checksums.commit, COMMIT)
  assert.equal(checksums.releaseSeq, 42)
  assert.equal(checksums.sha256sumsSha256, createHash('sha256').update(out.sha256sumsText).digest('hex'))

  const sigObj = JSON.parse(out.sha256sumsSigText)
  assert.equal(sigObj.schema, 1)
  assert.equal(sigObj.keyId, '2026-v1')
  assert.equal(sigObj.payloadSha256, createHash('sha256').update(checksumsBytes).digest('hex'))
  assert.ok(verify(null, checksumsBytes, keys.publicKey, Buffer.from(sigObj.signature, 'base64')))

  // Verify Schema v1 release.json envelope via verifier.
  const verified = verifyReleaseEnvelope(out.manifestText, testUpdateConfig, {
    expectedChannel: 'stable',
    nowMs: Date.parse('2026-12-10T00:00:00Z'),
    minReleaseSeq: 42,
  })
  assert.equal(verified.payload.version, '1.2.0')
  assert.equal(verified.payload.releaseSeq, 42)
  assert.deepEqual(
    verified.payload.platforms['windows-x86_64'].mirrors,
    ['https://dl.example.com/cage/v1.2.0/cage-windows-x86_64-setup.exe'],
  )
})

test('defaults missing or blank minimum versions and validates explicit values', t => {
  const { assets, receipts } = createFixture(t)
  const build = env => buildReleaseArtifacts(env, assets, receipts, { updateConfig: testUpdateConfig })
  for (const [env, expected] of [
    [baseEnv, '0.0.0'],
    [{ ...baseEnv, CAGE_UPDATE_MINIMUM_VERSION: '' }, '0.0.0'],
    [{ ...baseEnv, CAGE_UPDATE_MINIMUM_VERSION: '  \t ' }, '0.0.0'],
    [{ ...baseEnv, CAGE_UPDATE_MINIMUM_VERSION: ' 1.1.0 ' }, '1.1.0'],
  ]) {
    const verified = verifyReleaseEnvelope(build(env).manifestText, testUpdateConfig, {
      expectedChannel: 'stable',
      nowMs: Date.parse('2026-12-10T00:00:00Z'),
      minReleaseSeq: 42,
    })
    assert.equal(verified.payload.minimumVersion, expected)
  }
  assert.throws(
    () => build({ ...baseEnv, CAGE_UPDATE_MINIMUM_VERSION: 'invalid' }),
    /CAGE_UPDATE_MINIMUM_VERSION must be valid SemVer/,
  )
})

test('prerelease never emits release.json and may run without signing key per policy', t => {
  const { assets, receipts } = createFixture(t, { version: '1.2.0-rc.1', channel: 'prerelease' })
  const withKey = buildReleaseArtifacts(
    { ...baseEnv, GITHUB_REF_NAME: 'v1.2.0-rc.1' },
    assets,
    receipts,
    { updateConfig: testUpdateConfig },
  )
  assert.equal(withKey.channel, 'prerelease')
  assert.equal(withKey.manifestFileName, 'release-prerelease.json')

  const withoutKey = buildReleaseArtifacts(
    { ...baseEnv, GITHUB_REF_NAME: 'v1.2.0-rc.1', CAGE_UPDATE_SIGNING_KEY: '', CAGE_UPDATE_SIGNING_KEY_ID: '' },
    assets,
    receipts,
    { updateConfig: testUpdateConfig },
  )
  assert.equal(withoutKey.manifestFileName, null)
  assert.equal(withoutKey.sha256sumsSigText, null)
})

test('compareSemver orders stable and prerelease versions by SemVer precedence and numeric sequence', () => {
  assert.equal(compareSemver('1.2.0', '1.2.0'), 0)
  assert.equal(compareSemver('1.2.0-rc.2', '1.2.0-rc.2'), 0)
  assert.ok(compareSemver('1.2.0-rc.2', '1.2.0-rc.1') > 0)
  assert.ok(compareSemver('1.2.0-rc.1', '1.2.0-rc.2') < 0)
  assert.ok(compareSemver('1.2.0-rc.10', '1.2.0-rc.2') > 0)
  assert.ok(compareSemver('1.2.0-rc.2', '1.2.0-rc.10') < 0)
  assert.ok(compareSemver('1.2.0-alpha.10', '1.2.0-beta.1') < 0)
  assert.ok(compareSemver('1.2.0-beta.10', '1.2.0-rc.1') < 0)
  assert.ok(compareSemver('1.2.0-rc.1', '1.2.0-alpha.99') > 0)
  assert.ok(compareSemver('1.2.0', '1.2.0-rc.10') > 0)
  assert.ok(compareSemver('1.2.0-rc.10', '1.2.0') < 0)
  assert.ok(compareSemver('1.2.1-alpha.1', '1.2.0') > 0)

  const ordered = [
    '1.2.0-alpha.1',
    '1.2.0-alpha.2',
    '1.2.0-alpha.10',
    '1.2.0-beta.1',
    '1.2.0-beta.2',
    '1.2.0-beta.10',
    '1.2.0-rc.1',
    '1.2.0-rc.2',
    '1.2.0-rc.10',
    '1.2.0',
    '1.2.1-alpha.1',
    '1.2.1',
  ]
  const parsed = ordered.map(v => parseStrictSemver(v))
  for (let i = 0; i < ordered.length; i += 1) {
    for (let j = 0; j < ordered.length; j += 1) {
      const expectedSign = Math.sign(i - j)
      const cmpStr = compareSemver(ordered[i], ordered[j])
      const cmpParsed = compareSemver(parsed[i], parsed[j])
      assert.ok(Number.isFinite(cmpStr), `string comparison ${ordered[i]} vs ${ordered[j]} must be finite`)
      assert.ok(Number.isFinite(cmpParsed), `parsed comparison ${ordered[i]} vs ${ordered[j]} must be finite`)
      assert.equal(Math.sign(cmpStr), expectedSign, `${ordered[i]} vs ${ordered[j]}`)
      assert.equal(Math.sign(cmpParsed), expectedSign, `parsed ${ordered[i]} vs ${ordered[j]}`)
    }
  }

  assert.throws(() => compareSemver('1.2.0-rc.0', '1.2.0-rc.1'), /Invalid SemVer/)
  assert.throws(
    () => compareSemver(
      { major: 1, minor: 2, patch: 0, prerelease: { kind: 'nightly', num: 1 } },
      parseStrictSemver('1.2.0-rc.1'),
    ),
    /Invalid SemVer prerelease/,
  )
  assert.throws(
    () => compareSemver(
      { major: 1, minor: 2, patch: 0, prerelease: { kind: 'rc', num: 0 } },
      parseStrictSemver('1.2.0-rc.1'),
    ),
    /Invalid SemVer prerelease/,
  )
})

test('rejects minimumVersion > version for prereleases in both buildReleaseArtifacts and verifyReleaseEnvelope', t => {
  const nowMs = Date.parse('2026-12-10T00:00:00Z')
  const resignWithOverrides = (envelopeText, overrides) => {
    const envelope = JSON.parse(envelopeText)
    const payload = { ...JSON.parse(Buffer.from(envelope.payload, 'base64').toString('utf8')), ...overrides }
    const payloadBytes = Buffer.from(JSON.stringify(payload), 'utf8')
    return JSON.stringify({
      schema: 1,
      keyId: '2026-v1',
      payload: payloadBytes.toString('base64'),
      signature: sign(null, payloadBytes, keys.privateKey).toString('base64'),
    })
  }

  // Valid prerelease builds (minimumVersion <= version) must succeed and verify.
  for (const [version, minimumVersion] of [
    ['1.2.0-rc.10', '1.2.0-rc.2'],
    ['1.2.0-rc.10', '1.2.0-rc.10'],
    ['1.2.0-rc.1', '1.2.0-beta.5'],
  ]) {
    const { assets, receipts } = createFixture(t, { version, channel: 'prerelease' })
    const out = buildReleaseArtifacts(
      { ...baseEnv, GITHUB_REF_NAME: `v${version}`, CAGE_UPDATE_MINIMUM_VERSION: minimumVersion },
      assets,
      receipts,
      { updateConfig: testUpdateConfig },
    )
    assert.equal(out.manifestFileName, 'release-prerelease.json')
    const verified = verifyReleaseEnvelope(out.manifestText, testUpdateConfig, {
      expectedChannel: 'prerelease',
      nowMs,
      minReleaseSeq: 42,
    })
    assert.equal(verified.payload.version, version)
    assert.equal(verified.payload.minimumVersion, minimumVersion)
  }

  // Build a baseline valid prerelease envelope to test verifyReleaseEnvelope independently.
  const baseFixture = createFixture(t, { version: '1.2.0-rc.2', channel: 'prerelease' })
  const baseline = buildReleaseArtifacts(
    { ...baseEnv, GITHUB_REF_NAME: 'v1.2.0-rc.2', CAGE_UPDATE_MINIMUM_VERSION: '1.2.0-rc.1' },
    baseFixture.assets,
    baseFixture.receipts,
    { updateConfig: testUpdateConfig },
  )
  // Sanity-check re-signing helper produces a valid envelope when minimumVersion <= version.
  const resignedValid = resignWithOverrides(baseline.manifestText, {
    version: '1.2.0-rc.10',
    minimumVersion: '1.2.0-rc.2',
  })
  assert.equal(
    verifyReleaseEnvelope(resignedValid, testUpdateConfig, {
      expectedChannel: 'prerelease',
      nowMs,
      minReleaseSeq: 42,
    }).payload.minimumVersion,
    '1.2.0-rc.2',
  )

  // Invalid cases (minimumVersion > version) must fail in BOTH buildReleaseArtifacts and verifyReleaseEnvelope.
  for (const [version, minimumVersion] of [
    ['1.2.0-rc.1', '1.2.0-rc.2'],
    ['1.2.0-rc.2', '1.2.0-rc.10'],
    ['1.2.0-alpha.5', '1.2.0-beta.1'],
    ['1.2.0-beta.5', '1.2.0-rc.1'],
    ['1.2.0-rc.1', '1.2.0'],
  ]) {
    const { assets, receipts } = createFixture(t, { version, channel: 'prerelease' })
    assert.throws(
      () => buildReleaseArtifacts(
        { ...baseEnv, GITHUB_REF_NAME: `v${version}`, CAGE_UPDATE_MINIMUM_VERSION: minimumVersion },
        assets,
        receipts,
        { updateConfig: testUpdateConfig },
      ),
      /must not be newer/,
      `buildReleaseArtifacts should reject minimumVersion=${minimumVersion} > version=${version}`,
    )

    const invalidEnvelope = resignWithOverrides(baseline.manifestText, { version, minimumVersion })
    assert.throws(
      () => verifyReleaseEnvelope(invalidEnvelope, testUpdateConfig, {
        expectedChannel: 'prerelease',
        nowMs,
        minReleaseSeq: 42,
      }),
      /Invalid minimumVersion/,
      `verifyReleaseEnvelope should reject minimumVersion=${minimumVersion} > version=${version}`,
    )
  }
})

test('fails closed on half-configured keys, retiring key, policy violations, and stray files', t => {
  const { assets, receipts } = createFixture(t)
  assert.throws(
    () => buildReleaseArtifacts({ ...baseEnv, CAGE_UPDATE_SIGNING_KEY_ID: '' }, assets, receipts, { updateConfig: testUpdateConfig }),
    /Configure both/,
  )
  assert.throws(
    () => buildReleaseArtifacts(
      { ...baseEnv, CAGE_UPDATE_SIGNING_KEY: retiringKeys.privateKey.export({ type: 'pkcs8', format: 'pem' }), CAGE_UPDATE_SIGNING_KEY_ID: '2025-old' },
      assets,
      receipts,
      { updateConfig: testUpdateConfig },
    ),
    /status 'active'/,
  )
  assert.throws(
    () => buildReleaseArtifacts({ ...baseEnv, CAGE_UPDATE_MINIMUM_VERSION: '1.2.1' }, assets, receipts, { updateConfig: testUpdateConfig }),
    /must not be newer/,
  )
  assert.throws(
    () => buildReleaseArtifacts({ ...baseEnv, CAGE_UPDATE_MINIMUM_VERSION: '1.2.0-rc.1' }, assets, receipts, { updateConfig: testUpdateConfig }),
    /must not be a prerelease/,
  )

  const strictPolicy = {
    schema: 1,
    channels: {
      stable: { requireActiveUpdateKey: true, minimumOsSigning: { 'windows-x86_64': 'authenticode', 'macos-aarch64': 'ad-hoc' } },
    },
  }
  assert.throws(
    () => buildReleaseArtifacts(baseEnv, assets, receipts, { updateConfig: testUpdateConfig, signingPolicy: strictPolicy }),
    /does not satisfy/,
  )

  writeFileSync(join(assets, 'unexpected.bin'), 'rogue')
  assert.throws(
    () => buildReleaseArtifacts(baseEnv, assets, receipts, { updateConfig: testUpdateConfig }),
    /assets directory mismatch/,
  )
})

test('all shared Schema v1 cross-language test vectors match expectations', () => {
  const vectorsPath = resolve('release/test-vectors/update-v1/vectors.json')
  const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8'))
  const nowMs = Date.parse(vectors.nowUtc)
  assert.ok(vectors.cases.length >= 10)
  for (const tc of vectors.cases) {
    if (tc.expectValid) {
      const verified = verifyReleaseEnvelope(tc.envelope, vectors.updateConfig, {
        expectedChannel: 'stable',
        nowMs,
        minReleaseSeq: tc.minReleaseSeq,
      })
      assert.equal(verified.payload.schema, 1, tc.name)
    } else {
      assert.throws(
        () => verifyReleaseEnvelope(tc.envelope, vectors.updateConfig, {
          expectedChannel: 'stable',
          nowMs,
          minReleaseSeq: tc.minReleaseSeq,
        }),
        `Expected vector '${tc.name}' to fail`,
      )
    }
  }
})

test('five versioned SDK archives are signed downloads outside desktop updates', t => {
  const { assets, receipts } = createFixture(t)
  const build = () => buildReleaseArtifacts({ ...baseEnv, CAGE_REQUIRE_SDK: 'true' },
    assets, receipts, { updateConfig: testUpdateConfig })
  assert.throws(build, /Missing SDK release receipt/)
  const entries = ['android.zip', 'ios.zip', 'linux.tar.gz', 'macos.tar.gz', 'windows.zip'].map(suffix => {
    const file = `libcage-v1.2.0-${suffix}`
    const bytes = Buffer.from(file)
    writeFileSync(join(assets, file), bytes)
    return { file, role: 'sdk', size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex'),
      osSigning: 'none', updatable: false }
  })
  const receipt = { schema: 1, platform: 'sdk', version: '1.2.0', commit: COMMIT, assets: entries }
  const save = () => writeFileSync(join(receipts, 'receipt-sdk.json'), JSON.stringify(receipt))
  save()
  const result = build()
  const payload = Buffer.from(JSON.parse(result.manifestText).payload, 'base64').toString()
  for (const { file } of entries) {
    assert.ok(JSON.parse(result.checksumsText).files.some(asset => asset.file === file))
    assert.ok(result.sha256sumsText.includes(file))
    assert.ok(!payload.includes(file))
  }
  entries.pop()
  save()
  assert.throws(build, /Invalid SDK release inventory/)
})
