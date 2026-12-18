// Explicitly discover and run all release & CI Node unit tests, asserting non-empty coverage.
import { spawnSync } from 'node:child_process'
import { readdirSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')

function collectTests(dir, out = []) {
  for (const entry of readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
    const full = join(dir, entry.name)
    if (entry.isDirectory()) collectTests(full, out)
    else if (entry.isFile() && entry.name.endsWith('.test.mjs')) out.push(full)
  }
  return out
}

const files = [
  ...collectTests(join(root, 'scripts/release')),
  ...collectTests(join(root, 'scripts/ci')),
]
if (files.length === 0) {
  console.error('No Node test files found under scripts/release or scripts/ci')
  process.exit(1)
}
console.log(`Running ${files.length} Node test files...`)
const result = spawnSync(process.execPath, ['--test', ...files], { cwd: root, stdio: 'inherit' })
process.exit(result.status ?? 1)
