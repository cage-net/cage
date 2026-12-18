// Append and verify installer payloads on Windows PE executables.
import { createHash } from 'node:crypto'
import { closeSync, mkdirSync, openSync, readFileSync, readSync, renameSync, rmSync, statSync, writeSync } from 'node:fs'
import { dirname, join } from 'node:path'

export const OVERLAY_MAGIC = Buffer.from('CAGE_PAYLOAD_001', 'ascii')
export const FOOTER_LEN = 64
const MAX_MANIFEST_BYTES = 4 * 1024 * 1024

export function parsePeBounds(bytes) {
  if (bytes.length < 0x40 || bytes.subarray(0, 2).toString('ascii') !== 'MZ') {
    throw new Error('Executable is not a valid PE image')
  }
  const peOffset = bytes.readUInt32LE(0x3c)
  if (peOffset + 24 > bytes.length || bytes.readUInt32LE(peOffset) !== 0x4550) {
    throw new Error('Executable is missing PE signature')
  }
  const machine = bytes.readUInt16LE(peOffset + 4)
  if (machine !== 0x8664) {
    throw new Error('Executable must be Windows x64')
  }
  const numSections = bytes.readUInt16LE(peOffset + 6)
  const optSize = bytes.readUInt16LE(peOffset + 20)
  const optOffset = peOffset + 24
  const sectionsOffset = optOffset + optSize
  const headersEnd = sectionsOffset + numSections * 40
  if (optSize < 2 || headersEnd > bytes.length) {
    throw new Error('Truncated PE headers')
  }
  if (bytes.readUInt16LE(optOffset) !== 0x20b) {
    throw new Error('Executable must be PE32+')
  }
  let certOffset = 0
  let certSize = 0
  if (optSize >= 112 + 5 * 8) {
    const numRva = bytes.readUInt32LE(optOffset + 108)
    if (numRva > 4) {
      const secDir = optOffset + 112 + 4 * 8
      certOffset = bytes.readUInt32LE(secDir)
      certSize = bytes.readUInt32LE(secDir + 4)
    }
  }
  let imageEnd = headersEnd
  for (let i = 0; i < numSections; i++) {
    const off = sectionsOffset + i * 40
    const rawSize = bytes.readUInt32LE(off + 16)
    const rawPtr = bytes.readUInt32LE(off + 20)
    if (rawSize > 0) {
      const end = rawPtr + rawSize
      if (end > imageEnd) imageEnd = end
    }
  }
  if (imageEnd > bytes.length) {
    throw new Error('PE sections extend beyond file')
  }
  return { imageEnd, certOffset, certSize }
}

function validateCleanStubPe(stubBytes) {
  const { certOffset, certSize } = parsePeBounds(stubBytes)
  if (certOffset !== 0 || certSize !== 0) {
    throw new Error('Installer stub must be unsigned before appending payload overlay')
  }
  if (stubBytes.length >= FOOTER_LEN && stubBytes.subarray(stubBytes.length - FOOTER_LEN, stubBytes.length - FOOTER_LEN + 16).equals(OVERLAY_MAGIC)) {
    throw new Error('Installer stub already contains an embedded payload overlay')
  }
}

function writeAll(fd, buffer) {
  let offset = 0
  while (offset < buffer.length) {
    offset += writeSync(fd, buffer, offset, buffer.length - offset)
  }
}

/**
 * Append the verified payload directory to a clean Windows installer PE executable
 * using the CAGE_PAYLOAD_001 overlay format read by `maintenance::overlay`.
 */
export function embedPayloadOverlay(stubPath, payloadDir, outputPath) {
  const stubBytes = readFileSync(stubPath)
  validateCleanStubPe(stubBytes)

  const manifestBytes = readFileSync(join(payloadDir, 'manifest.json'))
  if (manifestBytes.length === 0 || manifestBytes.length > MAX_MANIFEST_BYTES) {
    throw new Error('Invalid payload manifest size')
  }
  const manifest = JSON.parse(manifestBytes.toString('utf8'))
  if (!Array.isArray(manifest.files) || manifest.files.length === 0) {
    throw new Error('Payload manifest contains no files')
  }

  mkdirSync(dirname(outputPath), { recursive: true })
  const tempPath = `${outputPath}.tmp-${process.pid}-${Date.now()}`
  let outFd
  try {
    outFd = openSync(tempPath, 'w')
    writeAll(outFd, stubBytes)

    const payloadOffset = BigInt(stubBytes.length)
    const payloadHash = createHash('sha256')
    const manifestLenBuf = Buffer.alloc(4)
    manifestLenBuf.writeUInt32LE(manifestBytes.length, 0)
    writeAll(outFd, manifestLenBuf)
    writeAll(outFd, manifestBytes)
    payloadHash.update(manifestLenBuf)
    payloadHash.update(manifestBytes)

    let payloadLen = BigInt(4 + manifestBytes.length)
    const chunk = Buffer.allocUnsafe(1024 * 1024)
    for (const entry of manifest.files) {
      const filePath = join(payloadDir, entry.path)
      const expectedSize = Number(entry.size)
      if (!statSync(filePath).isFile()) throw new Error(`Missing payload file: ${entry.path}`)
      const fileHash = createHash('sha256')
      let readTotal = 0
      const inFd = openSync(filePath, 'r')
      try {
        while (true) {
          const count = readSync(inFd, chunk, 0, chunk.length, null)
          if (count === 0) break
          const slice = chunk.subarray(0, count)
          writeAll(outFd, slice)
          fileHash.update(slice)
          payloadHash.update(slice)
          readTotal += count
        }
      } finally {
        closeSync(inFd)
      }
      if (readTotal !== expectedSize) {
        throw new Error(`Payload file size mismatch for ${entry.path}: expected ${expectedSize}, got ${readTotal}`)
      }
      if (fileHash.digest('hex') !== entry.sha256.toLowerCase()) {
        throw new Error(`Payload file SHA-256 mismatch for ${entry.path}`)
      }
      payloadLen += BigInt(readTotal)
    }

    // Pad with 0..7 zero bytes so pre-signing EOF is 8-byte aligned (avoids signtool padding).
    const unalignedEnd = payloadOffset + payloadLen + BigInt(FOOTER_LEN)
    const padLen = Number((8n - (unalignedEnd % 8n)) % 8n)
    if (padLen > 0) writeAll(outFd, Buffer.alloc(padLen))

    const footer = Buffer.alloc(FOOTER_LEN)
    OVERLAY_MAGIC.copy(footer, 0)
    footer.writeBigUInt64LE(payloadOffset, 16)
    footer.writeBigUInt64LE(payloadLen, 24)
    payloadHash.digest().copy(footer, 32)
    writeAll(outFd, footer)

    closeSync(outFd)
    outFd = undefined
    renameSync(tempPath, outputPath)
  } catch (error) {
    if (outFd !== undefined) closeSync(outFd)
    rmSync(tempPath, { force: true })
    throw error
  }
}

/**
 * Verify the embedded overlay and per-file SHA-256 digests of an unsigned or
 * Authenticode-signed Setup executable. Signed binaries must end exactly at
 * the certificate table EOF (no trailing junk).
 */
export function verifyPayloadOverlay(executablePath, { requireSigned = false } = {}) {
  const bytes = readFileSync(executablePath)
  const { imageEnd, certOffset, certSize } = parsePeBounds(bytes)
  const signed = certOffset !== 0 || certSize !== 0
  if (requireSigned && !signed) {
    throw new Error('Expected Authenticode certificate table on signed Setup executable')
  }
  let trailerEnd = bytes.length
  if (signed) {
    if (certOffset === 0 || certSize === 0 || certOffset < imageEnd) {
      throw new Error('Malformed PE certificate directory')
    }
    if (certOffset + certSize !== bytes.length) {
      throw new Error('Signed Setup executable has unexpected trailing data after certificate table')
    }
    trailerEnd = certOffset
  }
  if (trailerEnd < imageEnd + FOOTER_LEN) {
    throw new Error('Embedded payload overlay footer missing')
  }
  let footerEnd = trailerEnd
  let footer = bytes.subarray(footerEnd - FOOTER_LEN, footerEnd)
  if (!footer.subarray(0, 16).equals(OVERLAY_MAGIC)) {
    let found = false
    if (signed) {
      const maxTrim = Math.min(7, trailerEnd - imageEnd - FOOTER_LEN)
      for (let trim = 1; trim <= maxTrim; trim++) {
        if (bytes[trailerEnd - trim] !== 0) break
        const candidateEnd = trailerEnd - trim
        const candidate = bytes.subarray(candidateEnd - FOOTER_LEN, candidateEnd)
        if (candidate.subarray(0, 16).equals(OVERLAY_MAGIC)) {
          footerEnd = candidateEnd
          footer = candidate
          found = true
          break
        }
      }
    }
    if (!found) throw new Error('Embedded payload overlay magic not found')
  }
  const footerOffset = footerEnd - FOOTER_LEN
  const payloadOffset = Number(footer.readBigUInt64LE(16))
  const payloadLen = Number(footer.readBigUInt64LE(24))
  const expectedPayloadSha = footer.subarray(32, 64)
  const payloadEnd = payloadOffset + payloadLen
  if (payloadOffset < imageEnd || payloadEnd > footerOffset) {
    throw new Error('Invalid embedded payload bounds')
  }
  const padLen = footerOffset - payloadEnd
  if (padLen >= 8 || bytes.subarray(payloadEnd, footerOffset).some(b => b !== 0)) {
    throw new Error('Invalid padding before embedded payload footer')
  }
  const payloadSlice = bytes.subarray(payloadOffset, payloadEnd)
  if (!createHash('sha256').update(payloadSlice).digest().equals(expectedPayloadSha)) {
    throw new Error('Embedded payload archive digest mismatch')
  }
  if (payloadLen < 4) throw new Error('Truncated embedded manifest length')
  const manifestLen = payloadSlice.readUInt32LE(0)
  if (manifestLen === 0 || manifestLen > MAX_MANIFEST_BYTES || 4 + manifestLen > payloadLen) {
    throw new Error('Invalid embedded manifest length')
  }
  const manifest = JSON.parse(payloadSlice.subarray(4, 4 + manifestLen).toString('utf8'))
  let cursor = 4 + manifestLen
  for (const entry of manifest.files ?? []) {
    const size = Number(entry.size)
    if (!Number.isInteger(size) || size < 0 || cursor + size > payloadLen) {
      throw new Error(`Embedded payload entry out of bounds: ${entry.path}`)
    }
    const digest = createHash('sha256').update(payloadSlice.subarray(cursor, cursor + size)).digest('hex')
    if (digest !== String(entry.sha256).toLowerCase()) {
      throw new Error(`Embedded payload file hash mismatch: ${entry.path}`)
    }
    cursor += size
  }
  if (cursor !== payloadLen) {
    throw new Error('Embedded payload length does not match manifest entries')
  }
  return { manifest, signed, payloadOffset, payloadLen }
}
