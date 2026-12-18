// Test Windows installer payload overlays (write + post-sign verification).
import test from 'node:test'
import assert from 'node:assert/strict'
import { createHash } from 'node:crypto'
import { mkdtempSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { FOOTER_LEN, OVERLAY_MAGIC, embedPayloadOverlay, verifyPayloadOverlay } from './overlay.mjs'

function makeSyntheticPe64(sectionBytes = 513) {
  const eLfanew = 0x80
  const optSize = 240
  const sectionsOff = eLfanew + 24 + optSize
  const rawPtr = 0x400
  const pe = Buffer.alloc(rawPtr + sectionBytes)
  pe.write('MZ', 0, 'ascii')
  pe.writeUInt32LE(eLfanew, 0x3c)
  pe.write('PE\0\0', eLfanew, 'ascii')
  pe.writeUInt16LE(0x8664, eLfanew + 4)
  pe.writeUInt16LE(1, eLfanew + 6)
  pe.writeUInt16LE(optSize, eLfanew + 20)
  const opt = eLfanew + 24
  pe.writeUInt16LE(0x20b, opt)
  pe.writeUInt32LE(16, opt + 108)
  pe.write('.text', sectionsOff, 'ascii')
  pe.writeUInt32LE(sectionBytes, sectionsOff + 16)
  pe.writeUInt32LE(rawPtr, sectionsOff + 20)
  return pe
}

function attachFakeCertTable(bytes, extraPad = 0, trailingJunk = 0) {
  const cert = Buffer.alloc(128, 0x30)
  const padded = Buffer.concat([bytes, Buffer.alloc(extraPad), cert, Buffer.alloc(trailingJunk, 0xaa)])
  const eLfanew = padded.readUInt32LE(0x3c)
  const secDir = eLfanew + 24 + 112 + 4 * 8
  padded.writeUInt32LE(bytes.length + extraPad, secDir)
  padded.writeUInt32LE(cert.length, secDir + 4)
  return padded
}

function createPayload(root) {
  const dir = join(root, 'payload')
  mkdirSync(join(dir, 'installer'), { recursive: true })
  const entries = [
    ['desktop.exe', 'desktop', Buffer.from('desktop-bytes')],
    ['cage.exe', 'runtime', Buffer.from('runtime-bytes')],
    ['installer/MicrosoftEdgeWebview2Setup.exe', 'resource', Buffer.from('webview2-bytes')],
  ]
  const files = entries.map(([path, component, data]) => {
    writeFileSync(join(dir, path), data)
    return { path, component, size: data.length, sha256: createHash('sha256').update(data).digest('hex') }
  })
  const manifest = { schema: 1, version: '1.0.0', target: 'x86_64-pc-windows-msvc', runtimeProtocol: 1, runtimeVersion: '1.0.0', files }
  writeFileSync(join(dir, 'manifest.json'), JSON.stringify(manifest, null, 2))
  return { dir, entries }
}

test('embedPayloadOverlay produces 8-byte-aligned overlay, verifies unsigned/signed, and rejects trailing junk or double-embed', t => {
  const root = mkdtempSync(join(tmpdir(), 'cage-overlay-'))
  t.after(() => rmSync(root, { recursive: true, force: true }))
  const stub = join(root, 'installer.exe')
  const stubBytes = makeSyntheticPe64(513)
  writeFileSync(stub, stubBytes)
  const { dir } = createPayload(root)
  const output = join(root, 'setup.exe')

  embedPayloadOverlay(stub, dir, output)
  const out = readFileSync(output)
  assert.equal(out.length % 8, 0)
  assert.deepEqual(out.subarray(0, stubBytes.length), stubBytes)
  assert.deepEqual(out.subarray(out.length - FOOTER_LEN, out.length - FOOTER_LEN + 16), OVERLAY_MAGIC)

  const verified = verifyPayloadOverlay(output)
  assert.equal(verified.signed, false)
  assert.equal(verified.manifest.version, '1.0.0')
  assert.throws(() => verifyPayloadOverlay(output, { requireSigned: true }), /certificate table/)

  // Valid signed image (aligned and padded)
  for (const pad of [0, 4]) {
    const signedPath = join(root, `signed-${pad}.exe`)
    writeFileSync(signedPath, attachFakeCertTable(out, pad))
    const info = verifyPayloadOverlay(signedPath, { requireSigned: true })
    assert.equal(info.signed, true)
    assert.equal(info.manifest.files.length, 3)
  }

  // Trailing data after PKCS#7 certificate table must be rejected.
  const trailingPath = join(root, 'trailing.exe')
  writeFileSync(trailingPath, attachFakeCertTable(out, 0, 8))
  assert.throws(() => verifyPayloadOverlay(trailingPath, { requireSigned: true }), /trailing data/)

  // Tampered payload byte must fail digest verification.
  const tampered = Buffer.from(out)
  tampered[verified.payloadOffset + 10] ^= 0xff
  const tamperedPath = join(root, 'tampered.exe')
  writeFileSync(tamperedPath, tampered)
  assert.throws(() => verifyPayloadOverlay(tamperedPath), /digest mismatch/)

  // Already overlaid executable must be rejected as a stub.
  assert.throws(() => embedPayloadOverlay(output, dir, join(root, 'double.exe')), /already contains/)

  // Signed stub must be rejected.
  const signedStubPath = join(root, 'signed-stub.exe')
  writeFileSync(signedStubPath, attachFakeCertTable(stubBytes))
  assert.throws(() => embedPayloadOverlay(signedStubPath, dir, join(root, 'from-signed.exe')), /unsigned/)
})
