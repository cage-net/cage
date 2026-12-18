// Build and cache the desktop or installer frontend.
import { spawnSync } from 'node:child_process'
import { fileURLToPath } from 'node:url'
import { join, resolve } from 'node:path'
import { cachedBuild, fingerprint } from './cache.mjs'

const root = resolve(fileURLToPath(new URL('../../..', import.meta.url)))
const excluded = new Set(['node_modules', 'src-tauri', 'dist', 'dist-web', '.git'])

export function buildFrontend(app) {
  const start = performance.now()
  if (!['desktop', 'installer'].includes(app)) throw new Error(`Unknown frontend: ${app}`)
  const cwd = join(root, 'apps', app)
  function run(args, capture = false) {
    const result = spawnSync('bun', args, { cwd, shell: process.platform === 'win32', stdio: capture ? 'pipe' : 'inherit', encoding: 'utf8' })
    if (result.status !== 0) throw new Error(`bun ${args.join(' ')} failed: ${result.error?.message ?? result.status}`)
    return result.stdout?.trim()
  }
  const environment = Object.entries(process.env).filter(([key]) => /^(VITE_|NODE_ENV$|NODE_OPTIONS$|BUN_)/.test(key)).sort(([a], [b]) => a.localeCompare(b))
  const key = JSON.stringify({
    schema: 1, node: process.version, bun: run(['--version'], true), environment,
    input: fingerprint([cwd, fileURLToPath(import.meta.url), join(root, 'scripts/release/lib/cache.mjs')], excluded),
  })
  const built = cachedBuild({
    stamp: join(root, 'build', process.platform === 'darwin' ? 'macos' : 'windows', 'cache', `${app}-frontend.json`), key,
    outputs: [join(cwd, 'dist'), ...(app === 'desktop' ? [join(cwd, 'dist-web')] : [])],
    force: process.env.CAGE_REBUILD_FRONTENDS === '1',
    build() {
      run(['run', 'build'])
      if (app === 'desktop') run(['run', 'build:web'])
    },
  })
  console.log(`[${app} frontend] ${built ? 'built' : 'reused'} (${((performance.now() - start) / 1000).toFixed(1)}s)`)
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) buildFrontend(process.argv[2])
