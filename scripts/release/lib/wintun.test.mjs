import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { test } from 'node:test'
import { ensureWintun, verifyWintunMembers, WINTUN_REL_PATHS } from './wintun.mjs'

function syntheticPe64() {
  const eLfanew = 0x80
  const optSize = 240
  const pe = Buffer.alloc(0x600)
  pe.write('MZ', 0, 'ascii')
  pe.writeUInt32LE(eLfanew, 0x3c)
  pe.write('PE\0\0', eLfanew, 'ascii')
  pe.writeUInt16LE(0x8664, eLfanew + 4)
  pe.writeUInt16LE(1, eLfanew + 6)
  pe.writeUInt16LE(optSize, eLfanew + 20)
  const opt = eLfanew + 24
  pe.writeUInt16LE(0x20b, opt)
  pe.writeUInt32LE(16, opt + 108)
  pe.write('.text', opt + optSize, 'ascii')
  pe.writeUInt32LE(256, opt + optSize + 16)
  pe.writeUInt32LE(0x400, opt + optSize + 20)
  return pe
}

test('Wintun downloader caches verified files and enforces pinned hashes and HTTPS', async t => {
  const cacheDir = mkdtempSync(join(tmpdir(), 'cage-wintun-'))
  t.after(() => rmSync(cacheDir, { recursive: true, force: true }))
  const zipPayload = Buffer.from('pinned-wintun-archive')
  const sha256 = createHash('sha256').update(zipPayload).digest('hex')
  const pe = syntheticPe64()
  const dllSha = createHash('sha256').update(pe).digest('hex')
  const licenseText = 'Wintun license'
  const licenseSha = createHash('sha256').update(licenseText).digest('hex')
  let signatureChecks = 0

  const extractZip = (_archive, dest) => {
    mkdirSync(join(dest, 'wintun/bin/amd64'), { recursive: true })
    writeFileSync(join(dest, WINTUN_REL_PATHS.dll), pe)
    writeFileSync(join(dest, WINTUN_REL_PATHS.license), licenseText)
  }

  let fetchCalls = 0
  const common = {
    cacheDir,
    url: 'https://www.wintun.net/builds/wintun-0.14.1.zip',
    sha256,
    dllSha256: dllSha,
    licenseSha256: licenseSha,
    extractZip,
    verifySignature: () => { signatureChecks++ },
    fetcher: async () => { fetchCalls++; return new Response(zipPayload) },
  }

  const first = await ensureWintun(common)
  assert.equal(first.cached, false)
  assert.equal(fetchCalls, 1)
  assert.equal(signatureChecks, 1)

  const second = await ensureWintun({ ...common, fetcher: async () => assert.fail('unexpected fetch') })
  assert.equal(second.cached, true)
  assert.equal(signatureChecks, 2)

  const badDir = mkdtempSync(join(tmpdir(), 'cage-wintun-bad-'))
  t.after(() => rmSync(badDir, { recursive: true, force: true }))
  await assert.rejects(
    ensureWintun({ ...common, cacheDir: badDir, sha256: '0'.repeat(64) }),
    /SHA-256 mismatch/,
  )
  await assert.rejects(
    ensureWintun({ ...common, cacheDir: badDir, url: 'http://www.wintun.net/builds/wintun-0.14.1.zip' }),
    /requires HTTPS/,
  )

  const nonPe = join(badDir, 'not-pe.dll')
  writeFileSync(nonPe, 'plain-text')
  assert.throws(
    () => verifyWintunMembers({ dll: nonPe, license: first.license }, { verifySignature: () => {} }),
    /not a valid PE/,
  )
})
