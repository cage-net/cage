// Test Windows build fingerprinting and artifact reuse.
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { cachedBuild, fingerprint, reusePayload } from './cache.mjs'

function fixture(t) {
  const root = mkdtempSync(join(tmpdir(), 'cage-build-cache-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  return root
}

test('input fingerprint detects additions, deletions, and edits but excludes generated files', t => {
  const root = fixture(t)
  const ignored = new Set(['dist'])
  const digest = () => fingerprint([root], ignored)
  const empty = digest()
  writeFileSync(join(root, 'source'), 'a')
  const first = digest()
  assert.notEqual(first, empty)
  mkdirSync(join(root, 'dist'))
  writeFileSync(join(root, 'dist/generated'), 'output')
  assert.equal(digest(), first)
  writeFileSync(join(root, 'source'), 'b')
  assert.notEqual(digest(), first)
  rmSync(join(root, 'source'))
  assert.equal(digest(), empty)
})

test('cached frontend preserves outputs, rebuilds changed inputs and repairs missing or changed output', t => {
  const root = fixture(t)
  const output = join(root, 'index.html')
  let builds = 0
  const options = { stamp: join(root, 'stamp'), key: 'first', outputs: [output], build() { builds++; writeFileSync(output, 'built') } }
  assert.equal(cachedBuild(options), true)
  const mtime = statSync(output).mtimeMs
  assert.equal(cachedBuild(options), false)
  assert.equal(statSync(output).mtimeMs, mtime)
  assert.equal(builds, 1)
  options.key = 'changed source or environment'
  assert.equal(cachedBuild(options), true)
  writeFileSync(output, 'tampered')
  assert.equal(cachedBuild(options), true)
  rmSync(output)
  assert.equal(cachedBuild(options), true)
  assert.equal(cachedBuild({ ...options, force: true }), true)
  assert.equal(builds, 5)
})

test('failed builds invalidate the old cache record', t => {
  const root = fixture(t)
  const output = join(root, 'index.html')
  const options = { stamp: join(root, 'stamp'), key: 'same', outputs: [output], build() { writeFileSync(output, 'built') } }
  cachedBuild(options)
  assert.throws(() => cachedBuild({ ...options, force: true, build() { throw new Error('build failed') } }), /build failed/)
  assert.equal(existsSync(options.stamp), false)
  assert.equal(cachedBuild(options), true)
})

function stage(root, name, contents = 'application') {
  const directory = join(root, name)
  mkdirSync(directory)
  writeFileSync(join(directory, 'desktop.exe'), contents)
  return { directory, manifest: { version: '1.0.0', files: [{ path: 'desktop.exe', size: Buffer.byteLength(contents), sha256: createHash('sha256').update(contents).digest('hex') }] } }
}

test('identical payloads reuse paths and mtimes; changed bytes or manifest get a new path', t => {
  const root = fixture(t)
  const first = stage(root, 'first')
  const path = reusePayload(first.directory, first.manifest)
  const mtime = statSync(join(path, 'desktop.exe')).mtimeMs
  const second = stage(root, 'second')
  assert.equal(reusePayload(second.directory, second.manifest), path)
  assert.equal(existsSync(second.directory), false)
  assert.equal(statSync(join(path, 'desktop.exe')).mtimeMs, mtime)
  const changed = stage(root, 'changed', 'new application')
  assert.notEqual(reusePayload(changed.directory, changed.manifest), path)
  const version = stage(root, 'version')
  version.manifest.version = '2.0.0'
  assert.notEqual(reusePayload(version.directory, version.manifest), path)
})

test('damaged cached payload stops packaging instead of embedding unverified bytes', t => {
  const root = fixture(t)
  const first = stage(root, 'first')
  const path = reusePayload(first.directory, first.manifest)
  writeFileSync(join(path, 'desktop.exe'), 'damaged')
  const second = stage(root, 'second')
  assert.throws(() => reusePayload(second.directory, second.manifest), /Cached payload file mismatch/)
  assert.equal(readFileSync(join(path, 'desktop.exe'), 'utf8'), 'damaged')
})
