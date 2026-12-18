// Stage 1 (zero secrets): Build unsigned/ad-hoc macOS application bundle (embedding
// Cage Updater.app, System Extension, Widget) and standalone CLI into build/staging/macos-aarch64.
// Never copies entitlements into staging; Stage 2 reads entitlements solely from trusted checkout.
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFileSync, existsSync, lstatSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadCargoVersions } from '../ci/check-release-contracts.mjs'
import { verifyCliVersionJson } from '../ci/check-cli-artifact.mjs'
import { allocatorFeatureArgs } from './lib/allocator.mjs'
import { copyGeoBundle, extractGeoDirArg, resolveGeoBundle } from './lib/geo.mjs'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const args = process.argv.slice(2)
const value = (flag) => args.includes(flag) ? args[args.indexOf(flag) + 1] : undefined
const appOnly = args.includes('--app-only')

if (process.platform !== 'darwin' || process.arch !== 'arm64') {
  throw new Error('macOS Stage 1 build must run on Apple silicon')
}

const versions = loadCargoVersions(root)
const version = versions.get('desktop')
if (versions.get('installer') !== version || versions.get('cli') !== version) {
  throw new Error('Workspace version mismatch between desktop, installer, and cli')
}
const { productName } = JSON.parse(readFileSync(join(root, 'apps/desktop/src-tauri/tauri.conf.json'), 'utf8'))

function run(program, argv, cwd = root, extra = {}) {
  const start = performance.now()
  const result = spawnSync(program, argv, { cwd, stdio: 'inherit', env: { ...process.env, ...extra } })
  console.log(`[build-macos] ${program}: ${((performance.now() - start) / 1000).toFixed(1)}s`)
  if (result.status !== 0) throw new Error(`${program} failed (${result.status})`)
}

function assertNoLinks(dir) {
  for (const name of readdirSync(dir)) {
    const full = join(dir, name)
    const stat = lstatSync(full)
    if (stat.isDirectory()) assertNoLinks(full)
    else if (!stat.isFile()) throw new Error(`Application bundle contains forbidden link or special file: ${full}`)
  }
}

const cargoFeatures = process.env.CAGE_FEATURES ?? ''
const allocatorArgs = allocatorFeatureArgs(cargoFeatures)
const profileFeatures = readFileSync(join(root, 'release/profiles/desktop-macos.txt'), 'utf8').trim().split(',').filter(Boolean)
const desktopFeatures = [...new Set([...profileFeatures, ...(allocatorArgs[1] ? [allocatorArgs[1]] : [])])]
const enableUpdates = !appOnly && process.env.CAGE_ENABLE_UPDATES === '1' ? '1' : '0'
const { geoDir } = extractGeoDirArg(args)
const geoBundle = resolveGeoBundle(geoDir)

console.log(
  `macOS Stage 1 build: version=${version} appOnly=${appOnly} updates=${enableUpdates === '1' ? 'enabled' : 'disabled'}`
    + (geoBundle ? ` geo=${geoBundle.dataFiles.map(f => f.name).join(',')}` : ''),
)

const buildEnv = {
  CAGE_ENABLE_UPDATES: enableUpdates,
  CAGE_CACHE_FRONTENDS: appOnly ? '1' : '',
  CAGE_CACHE_MACOS_EXTENSION: appOnly ? '1' : '',
}
const ci = process.env.CI ? ['--ci'] : []
const localBundleArgs = appOnly ? ['--no-binary-patching'] : []

// 1. Build Cage Updater.app (maintenance helper bundle).
const maintenanceProductName = `${productName} Updater`
const maintenanceName = `${maintenanceProductName}.app`
const maintenanceConfig = JSON.stringify({
  productName: maintenanceProductName,
  ...(appOnly ? { build: { beforeBuildCommand: 'node ../../scripts/release/lib/frontend.mjs installer' } } : {}),
  bundle: { active: true, macOS: { signingIdentity: '-', minimumSystemVersion: '15.0' } },
})
run('bun', ['tauri', 'build', ...ci, ...localBundleArgs, '--bundles', 'app', '--config', maintenanceConfig, '--', '--locked'], join(root, 'apps/installer'), buildEnv)

const maintenance = join(root, 'build/macos', maintenanceName)
mkdirSync(dirname(maintenance), { recursive: true })
rmSync(maintenance, { recursive: true, force: true })
run('/usr/bin/ditto', [join(root, 'target/release/bundle/macos', maintenanceName), maintenance])

// 2. Build outer Cage.app embedding Cage Updater.app, System Extension, and Widget.
const bundleConfig = JSON.stringify({
  bundle: {
    macOS: {
      signingIdentity: '-',
      files: { [`Library/Helpers/${maintenanceName}`]: `../../../build/macos/${maintenanceName}` },
    },
  },
})
run(
  'bun',
  ['tauri', 'build', ...ci, ...localBundleArgs, '--features', desktopFeatures.join(','), '--bundles', 'app', '--config', bundleConfig, '--', '--locked', '--no-default-features'],
  join(root, 'apps/desktop'),
  { ...buildEnv, CAGE_FEATURES: cargoFeatures },
)

const appName = `${productName}.app`
const app = join(root, 'target/release/bundle/macos', appName)
const extBundle = join(app, 'Contents/Library/SystemExtensions/rs.cage.desktop.network-extension.systemextension')
if (!existsSync(extBundle)) {
  throw new Error('Network Extension bundle missing from the application bundle')
}
copyGeoBundle(geoBundle, join(app, 'Contents/Resources/geo'))
copyGeoBundle(geoBundle, join(extBundle, 'Contents/Resources/geo'))
assertNoLinks(app)
if (!existsSync(join(app, 'Contents/Library/Helpers', maintenanceName, 'Contents/MacOS/installer'))) {
  throw new Error('Maintenance program missing from the application bundle')
}
if (!existsSync(join(app, 'Contents/PlugIns/CageWidget.appex/Contents/Resources/Metadata.appintents'))) {
  throw new Error('Widget App Intents missing from the application bundle')
}
console.log(`Built macOS application: ${app}`)
if (appOnly) process.exit(0)

// 3. Build standalone macOS CLI with embedded WebUI and verify full CLI contract.
run('bun', ['run', 'build:web'], join(root, 'apps/desktop'))
const cliFeatures = [...new Set([
  ...readFileSync(join(root, 'release/profiles/macos-cli.txt'), 'utf8').trim().split(',').filter(Boolean),
  ...(allocatorArgs[1] ? [allocatorArgs[1]] : []),
])].join(',')
run('cargo', ['build', '--locked', '--release', '-p', 'cli', '--bin', 'cage', '--no-default-features', '--features', cliFeatures], root)
const cliBinary = join(root, 'target/release/cage')
const cliVersionJson = JSON.parse(execFileSync(cliBinary, ['version', '--json'], { encoding: 'utf8' }))
verifyCliVersionJson(cliVersionJson, { platform: 'macos-aarch64', expectedVersion: version, root })

// 4. Write Stage 1 unsigned staging directory (zero entitlements included).
const stagingDir = resolve(value('--output') ?? join(root, 'build/staging/macos-aarch64'))
rmSync(stagingDir, { recursive: true, force: true })
mkdirSync(stagingDir, { recursive: true })

const appArchive = join(stagingDir, 'Cage.app.tar.gz')
run('/usr/bin/tar', ['--no-mac-metadata', '-czf', appArchive, '-C', dirname(app), appName])
copyFileSync(cliBinary, join(stagingDir, 'cage'))
const files = ['Cage.app.tar.gz', 'cage'].map(rel => {
  const bytes = readFileSync(join(stagingDir, rel))
  return { path: rel, size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') }
})
const receipt = {
  schema: 1,
  stage: 'build',
  platform: 'macos-aarch64',
  target: 'aarch64-apple-darwin',
  version,
  runtimeProtocol: 1,
  commit: process.env.GITHUB_SHA || '',
  runId: process.env.GITHUB_RUN_ID || '',
  runAttempt: process.env.GITHUB_RUN_ATTEMPT || '',
  updatesEnabled: enableUpdates === '1',
  files,
}
writeFileSync(join(stagingDir, 'staging-receipt.json'), `${JSON.stringify(receipt, null, 2)}\n`, 'utf8')
writeFileSync(join(stagingDir, 'SHA256SUMS'), `${files.map(f => `${f.sha256}  ${f.path}`).join('\n')}\n`, 'utf8')
console.log(`macOS Stage 1 staging ready: ${stagingDir}`)
