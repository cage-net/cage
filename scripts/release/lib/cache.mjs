// Fingerprint and reuse Windows build artifacts.
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'

// Hash paths as well as bytes so additions, removals and renames invalidate the cache.
export function fingerprint(paths, exclude = new Set()) {
  const hash = createHash('sha256')
  function visit(path, name) {
    hash.update(JSON.stringify(name))
    if (!existsSync(path)) { hash.update('missing'); return }
    if (statSync(path).isDirectory()) {
      hash.update('directory')
      for (const entry of readdirSync(path).sort()) {
        if (!exclude.has(entry)) visit(join(path, entry), `${name}/${entry}`)
      }
    } else {
      const bytes = readFileSync(path)
      hash.update(`file:${bytes.length}:`).update(bytes)
    }
  }
  paths.forEach((path, index) => visit(path, String(index)))
  return hash.digest('hex')
}

export function cachedBuild({ stamp, key, outputs, build, force = false }) {
  let previous
  try { previous = JSON.parse(readFileSync(stamp, 'utf8')) } catch { /* first build */ }
  if (!force && outputs.every(existsSync) && previous?.key === key && previous.output === fingerprint(outputs)) return false
  // A failed build must never leave a successful cache record behind.
  rmSync(stamp, { force: true })
  build()
  if (!outputs.every(existsSync)) throw new Error('Frontend build did not produce all expected outputs')
  mkdirSync(dirname(stamp), { recursive: true })
  writeFileSync(stamp, JSON.stringify({ key, output: fingerprint(outputs) }))
  return true
}

// Identical payloads retain their paths and mtimes, keeping Cargo include_bytes! fresh.
// Verify the existing contents before reuse; a damaged cache must fail packaging.
export function reusePayload(staged, manifest) {
  const text = JSON.stringify(manifest, null, 2)
  writeFileSync(join(staged, 'manifest.json'), text)
  const destination = join(dirname(staged), `payload-${createHash('sha256').update(text).digest('hex')}`)
  if (!existsSync(destination)) {
    renameSync(staged, destination)
  } else {
    if (readFileSync(join(destination, 'manifest.json'), 'utf8') !== text) throw new Error(`Cached payload manifest mismatch: ${destination}`)
    for (const file of manifest.files) {
      const bytes = readFileSync(join(destination, file.path))
      if (bytes.length !== file.size || createHash('sha256').update(bytes).digest('hex') !== file.sha256) {
        throw new Error(`Cached payload file mismatch: ${file.path}; remove ${destination} and retry`)
      }
    }
    rmSync(staged, { recursive: true })
  }
  return destination
}
