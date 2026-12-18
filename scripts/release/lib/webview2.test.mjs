import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { DEFAULT_WEBVIEW2_URL, ensureWebView2Bootstrapper, WEBVIEW2_FILENAME } from './webview2.mjs'

const bytes = Buffer.from('signed-bootstrapper-fixture')
const hash = createHash('sha256').update(bytes).digest('hex')
function fixture(t) {
  const cacheDir = mkdtempSync(join(tmpdir(), 'cage-webview2-'))
  t.after(() => rmSync(cacheDir, { recursive: true, force: true }))
  return {
    cacheDir,
    url: DEFAULT_WEBVIEW2_URL,
    sha256: hash,
    fetcher: async url => {
      assert.equal(url, DEFAULT_WEBVIEW2_URL)
      return new Response(bytes)
    },
    verifySignature: file => assert.deepEqual(readFileSync(file), bytes),
  }
}

test('downloads on cache miss and reuses verified cache without fetching', async t => {
  const options = fixture(t)
  const first = await ensureWebView2Bootstrapper(options)
  assert.deepEqual(first, { path: join(options.cacheDir, WEBVIEW2_FILENAME), cached: false })
  assert.deepEqual(readFileSync(first.path), bytes)
  const second = await ensureWebView2Bootstrapper({ ...options, fetcher: () => assert.fail('unexpected download') })
  assert.deepEqual(second, { path: first.path, cached: true })
  assert.deepEqual(readdirSync(options.cacheDir), [WEBVIEW2_FILENAME])
})

test('repairs a corrupt cached bootstrapper', async t => {
  const options = fixture(t)
  const path = join(options.cacheDir, WEBVIEW2_FILENAME)
  writeFileSync(path, 'corrupt')
  assert.deepEqual(await ensureWebView2Bootstrapper(options), { path, cached: false })
  assert.deepEqual(readFileSync(path), bytes)
})

test('rejects downloads with a mismatched hash or invalid signature without caching', async t => {
  const options = fixture(t)
  const path = join(options.cacheDir, WEBVIEW2_FILENAME)
  await assert.rejects(ensureWebView2Bootstrapper({ ...options, sha256: '0'.repeat(64) }), /SHA-256 mismatch/)
  assert.equal(existsSync(path), false)
  await assert.rejects(ensureWebView2Bootstrapper({ ...options, verifySignature: () => { throw new Error('invalid signature') } }), /invalid signature/)
  assert.deepEqual(readdirSync(options.cacheDir), [])
})

test('rejects HTTP errors without caching', async t => {
  const options = fixture(t)
  await assert.rejects(ensureWebView2Bootstrapper({ ...options, fetcher: async () => new Response('', { status: 503 }) }), /503/)
  assert.deepEqual(readdirSync(options.cacheDir), [])
})

test('supports the unpinned Evergreen download and verifies its signature', async t => {
  const options = fixture(t)
  let verified = false
  const result = await ensureWebView2Bootstrapper({ ...options, sha256: '', verifySignature: file => {
    options.verifySignature(file)
    verified = true
  } })
  assert.equal(result.cached, false)
  assert.equal(verified, true)
})

test('pinned content can be reused when the download URL changes', async t => {
  const options = fixture(t)
  const root = options.cacheDir
  const first = await ensureWebView2Bootstrapper({ ...options, root, cacheDir: undefined })
  assert.equal(first.path, join(root, 'build/cache/webview2', hash, WEBVIEW2_FILENAME))
  const second = await ensureWebView2Bootstrapper({ ...options, root, cacheDir: undefined, url: 'https://example.com/another-download', fetcher: () => assert.fail('unexpected download') })
  assert.deepEqual(second, { path: first.path, cached: true })
})
