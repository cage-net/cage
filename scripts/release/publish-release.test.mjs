// Tests for atomic GitHub Release publishing, upload ordering, idempotency, and monotonic latest.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { copyFileSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { publishGitHubRelease, shouldPromoteLatest } from './publish-release.mjs'

function makeAssetsDir(t, { channel = 'stable', tag = 'v1.2.0' } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'cage-publish-test-'))
  t.after(() => rmSync(dir, { recursive: true, force: true }))
  const bin = Buffer.from('binary-asset')
  const binSha = createHash('sha256').update(bin).digest('hex')
  writeFileSync(join(dir, 'cage-windows-x86_64-setup.exe'), bin)
  const sums = `${binSha}  cage-windows-x86_64-setup.exe\n`
  writeFileSync(join(dir, 'SHA256SUMS'), sums)
  writeFileSync(join(dir, 'release-checksums.json'), JSON.stringify({
    schema: 1,
    repository: 'example/cage',
    tag,
    commit: 'a'.repeat(40),
    channel,
    releaseSeq: 10,
    publishedAt: '2026-12-08T00:00:00Z',
    sha256sumsSha256: createHash('sha256').update(sums).digest('hex'),
    files: [{ file: 'cage-windows-x86_64-setup.exe', size: bin.length, sha256: binSha, osSigning: 'none' }],
  }))
  if (channel === 'stable') {
    writeFileSync(join(dir, 'SHA256SUMS.sig'), '{"schema":1}')
    writeFileSync(join(dir, 'release.json'), '{"schema":1}')
  } else {
    writeFileSync(join(dir, 'release-prerelease.json'), '{"schema":1}')
  }
  return dir
}

test('shouldPromoteLatest enforces strict monotonic stable SemVer promotion', () => {
  const existing = [
    { tagName: 'v1.2.0', isDraft: false, isPrerelease: false },
    { tagName: 'v2.0.0-rc.1', isDraft: false, isPrerelease: true },
    { tagName: 'v3.0.0', isDraft: true, isPrerelease: false },
  ]
  assert.equal(shouldPromoteLatest('1.2.1', existing), true)
  assert.equal(shouldPromoteLatest('1.2.0', existing), false)
  assert.equal(shouldPromoteLatest('1.1.9', existing), false)
  assert.equal(shouldPromoteLatest('1.3.0-rc.1', existing), false)
})

test('uploads release.json strictly last and promotes latest only when newer than existing stable', t => {
  const dir = makeAssetsDir(t, { channel: 'stable', tag: 'v1.2.0' })
  const calls = []
  const gh = (args, { allowFailure = false } = {}) => {
    calls.push(args)
    if (args[1] === 'view') {
      if (allowFailure) return { status: 1, stdout: '', stderr: 'not found' }
    }
    if (args[1] === 'list') {
      return { status: 0, stdout: JSON.stringify([{ tagName: 'v1.1.0', isDraft: false, isPrerelease: false }]) }
    }
    return { status: 0, stdout: '', stderr: '' }
  }

  const res = publishGitHubRelease({ assetsDir: dir, tag: 'v1.2.0', channel: 'stable', repo: 'example/cage', gh })
  assert.equal(res.status, 'published')
  assert.equal(res.promotedLatest, true)

  const uploads = calls.filter(c => c[1] === 'upload').map(c => c[3])
  assert.ok(uploads[uploads.length - 1].endsWith('release.json'), 'release.json must be uploaded last')
  const edit = calls.find(c => c[1] === 'edit')
  assert.ok(edit.includes('--draft=false'))
  assert.ok(edit.includes('--latest'))
})

test('backfill older stable release sets --latest=false', t => {
  const dir = makeAssetsDir(t, { channel: 'stable', tag: 'v1.1.5' })
  const calls = []
  const gh = (args, { allowFailure = false } = {}) => {
    calls.push(args)
    if (args[1] === 'view' && allowFailure) return { status: 1, stdout: '', stderr: 'not found' }
    if (args[1] === 'list') return { status: 0, stdout: JSON.stringify([{ tagName: 'v1.2.0', isDraft: false, isPrerelease: false }]) }
    return { status: 0, stdout: '', stderr: '' }
  }
  const res = publishGitHubRelease({ assetsDir: dir, tag: 'v1.1.5', channel: 'stable', repo: 'example/cage', gh })
  assert.equal(res.promotedLatest, false)
  const edit = calls.find(c => c[1] === 'edit')
  assert.ok(edit.includes('--latest=false'))
})

test('prerelease forces --prerelease --latest=false and rejects release.json', t => {
  const dir = makeAssetsDir(t, { channel: 'prerelease', tag: 'v1.3.0-rc.1' })
  const calls = []
  const gh = (args, { allowFailure = false } = {}) => {
    calls.push(args)
    if (args[1] === 'view' && allowFailure) return { status: 1, stdout: '', stderr: 'not found' }
    return { status: 0, stdout: '', stderr: '' }
  }
  const res = publishGitHubRelease({ assetsDir: dir, tag: 'v1.3.0-rc.1', channel: 'prerelease', repo: 'example/cage', gh })
  assert.equal(res.promotedLatest, false)
  const edit = calls.find(c => c[1] === 'edit')
  assert.ok(edit.includes('--prerelease'))
  assert.ok(edit.includes('--latest=false'))

  writeFileSync(join(dir, 'release.json'), '{}')
  assert.throws(
    () => publishGitHubRelease({ assetsDir: dir, tag: 'v1.3.0-rc.1', channel: 'prerelease', repo: 'example/cage', gh }),
    /must NEVER publish release\.json/,
  )
})

test('already-published release verifies full byte inventory and exits without calling edit', t => {
  const dir = makeAssetsDir(t, { channel: 'stable', tag: 'v1.2.0' })
  const calls = []
  const assetNames = ['SHA256SUMS', 'SHA256SUMS.sig', 'cage-windows-x86_64-setup.exe', 'release-checksums.json', 'release.json']
  const gh = (args) => {
    calls.push(args)
    if (args[1] === 'view') {
      return {
        status: 0,
        stdout: JSON.stringify({ isDraft: false, isPrerelease: false, assets: assetNames.map(name => ({ name })) }),
      }
    }
    if (args[1] === 'download') {
      const targetDir = args[args.indexOf('--dir') + 1]
      for (const name of assetNames) copyFileSync(join(dir, name), join(targetDir, name))
      return { status: 0, stdout: '', stderr: '' }
    }
    return { status: 0, stdout: '', stderr: '' }
  }

  const res = publishGitHubRelease({ assetsDir: dir, tag: 'v1.2.0', channel: 'stable', repo: 'example/cage', gh })
  assert.equal(res.status, 'already-published')
  assert.equal(calls.some(c => c[1] === 'edit' || c[1] === 'upload'), false)

  // Tampered remote asset must fail closed.
  const tamperedGh = (args) => {
    if (args[1] === 'download') {
      const targetDir = args[args.indexOf('--dir') + 1]
      for (const name of assetNames) copyFileSync(join(dir, name), join(targetDir, name))
      writeFileSync(join(targetDir, 'release.json'), '{"tampered":true}')
      return { status: 0, stdout: '', stderr: '' }
    }
    return gh(args)
  }
  assert.throws(
    () => publishGitHubRelease({ assetsDir: dir, tag: 'v1.2.0', channel: 'stable', repo: 'example/cage', gh: tamperedGh }),
    /digest mismatch/,
  )
})
