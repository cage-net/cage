// Stage 1 (zero secrets): Build unsigned Windows desktop, runtime CLI, installer stub,
// and verified third-party staging inputs into build/staging/windows-x86_64.
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFileSync, existsSync, mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadCargoVersions } from '../ci/check-release-contracts.mjs'
import { verifyCliVersionJson } from '../ci/check-cli-artifact.mjs'
import { allocatorFeatureArgs } from './lib/allocator.mjs'
import { buildFrontend } from './lib/frontend.mjs'
import { extractGeoDirArg, resolveGeoBundle } from './lib/geo.mjs'
import { extractNetFilterDirArg, resolveNetFilterBundle, verifyNetFilterMembers } from './lib/netfilter-sdk.mjs'
import { parsePeBounds } from './lib/overlay.mjs'
import { ensureWebView2Bootstrapper, verifyWebView2Bootstrapper } from './lib/webview2.mjs'
import { ensureWintun, verifyWintunMembers } from './lib/wintun.mjs'
import { collectVisualCppRuntime, importedLibraries, isVisualCppRuntime, visualCppTools } from './lib/windows-deps.mjs'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const args = process.argv.slice(2)
const value = (flag) => args.includes(flag) ? args[args.indexOf(flag) + 1] : undefined
const preview = args.includes('--preview')
const fast = args.includes('--fast')
const skipBuild = args.includes('--skip-build')
const profile = fast ? 'release-fast' : 'release'

if (process.platform !== 'win32') throw new Error('Windows Stage 1 build must run on Windows')

const versions = loadCargoVersions(root)
const version = versions.get('desktop')
if (versions.get('installer') !== version || versions.get('cli') !== version) {
  throw new Error('Workspace version mismatch between desktop, installer, and cli')
}

const { geoDir } = extractGeoDirArg(args)
const geoBundle = resolveGeoBundle(geoDir)
const { netfilterDir } = extractNetFilterDirArg(args)
const netfilterDirBundle = resolveNetFilterBundle(netfilterDir)

const explicitApi = value('--nfapi') ?? process.env.CAGE_NFAPI
const explicitDriver = value('--driver') ?? process.env.CAGE_NF_DRIVER_FILE
const explicitLicense = value('--license') ?? process.env.CAGE_NF_LICENSE
const hasExplicitNetFilter = Boolean(explicitApi || explicitDriver || explicitLicense)
if (netfilterDirBundle && hasExplicitNetFilter) {
  throw new Error('Do not combine --netfilter-dir / CAGE_BUNDLE_NETFILTER_DIR with --nfapi, --driver, or --license')
}
if (Boolean(explicitApi) !== Boolean(explicitDriver) || (explicitLicense && !explicitApi)) {
  throw new Error('Provide both --nfapi and --driver overrides together (with optional --license), or none')
}
const sdkFiles = netfilterDirBundle
  ? verifyNetFilterMembers({
      api: netfilterDirBundle.api,
      driver: netfilterDirBundle.driver,
      license: netfilterDirBundle.license,
    })
  : explicitApi
    ? verifyNetFilterMembers({
        api: resolve(explicitApi),
        driver: resolve(explicitDriver),
        license: explicitLicense ? resolve(explicitLicense) : null,
      })
    : null

const explicitWintun = value('--wintun') ?? process.env.CAGE_WINTUN_DLL
const explicitWintunLicense = value('--wintun-license') ?? process.env.CAGE_WINTUN_LICENSE
if (Boolean(explicitWintun) !== Boolean(explicitWintunLicense)) {
  throw new Error('Provide both --wintun and --wintun-license overrides together, or neither')
}
const wintunFiles = explicitWintun
  ? verifyWintunMembers({ dll: resolve(explicitWintun), license: resolve(explicitWintunLicense) })
  : await ensureWintun({ root })

const explicitWebview = value('--webview') ?? process.env.CAGE_WEBVIEW2_BOOTSTRAPPER
let webview
if (explicitWebview) {
  webview = resolve(explicitWebview)
  verifyWebView2Bootstrapper(webview, { sha256: process.env.CAGE_WEBVIEW2_SHA256 ?? '' })
} else {
  webview = (await ensureWebView2Bootstrapper({ root })).path
}

function run(program, argv, cwd = root, extraEnv = {}) {
  const start = performance.now()
  const result = spawnSync(program, argv, { cwd, stdio: 'inherit', shell: program === 'bun', env: { ...process.env, ...extraEnv } })
  console.log(`[build-windows] ${program} ${argv.join(' ')}: ${((performance.now() - start) / 1000).toFixed(1)}s`)
  if (result.status !== 0) throw new Error(`${program} failed (${result.status})`)
}

const allocatorArgs = allocatorFeatureArgs()
const allocatorFeature = allocatorArgs[1] ? [allocatorArgs[1]] : []
const readProfile = (name) => readFileSync(join(root, 'release/profiles', name), 'utf8').trim().split(',').filter(Boolean)

const enableUpdates = !preview && process.env.CAGE_ENABLE_UPDATES === '1' ? '1' : '0'
console.log(
  `Windows Stage 1 build: version=${version} profile=${profile} updates=${enableUpdates === '1' ? 'enabled' : 'disabled'}`
    + (geoBundle ? ` geo=${geoBundle.dataFiles.map(f => f.name).join(',')}` : '')
    + (sdkFiles ? ' netfilter=bundled' : ''),
)

if (!skipBuild) {
  if (args.includes('--rebuild-frontends')) process.env.CAGE_REBUILD_FRONTENDS = '1'
  buildFrontend('desktop')
  const desktopFeatures = [...new Set([...readProfile('desktop-windows.txt'), ...allocatorFeature])].join(',')
  const cliFeatures = [...new Set([...readProfile('windows-cli.txt'), ...allocatorFeature])].join(',')
  const cargoEnv = { CAGE_ENABLE_UPDATES: enableUpdates }

  run('cargo', ['build', '--locked', '--profile', profile, '-p', 'desktop', '--no-default-features', '--features', desktopFeatures], root, cargoEnv)
  run('cargo', ['build', '--locked', '--profile', profile, '-p', 'cli', '--bin', 'cage', '--no-default-features', '--features', cliFeatures], root, cargoEnv)

  const frontendEnv = {
    CAGE_CACHE_FRONTENDS: '1',
    CAGE_REBUILD_FRONTENDS: process.env.CAGE_REBUILD_FRONTENDS ?? '',
    CAGE_ENABLE_UPDATES: enableUpdates,
  }
  run('bun', ['tauri', 'build', '--no-bundle', '--config', 'src-tauri/tauri.windows-cache.conf.json', '--', '--locked'], join(root, 'apps/installer'), frontendEnv)
}

const desktop = resolve(value('--desktop') ?? join(root, 'target', profile, 'desktop.exe'))
const runtime = resolve(value('--runtime') ?? join(root, 'target', profile, 'cage.exe'))
const installerStub = resolve(value('--installer') ?? join(root, 'target/release/installer.exe'))
for (const file of [desktop, runtime, installerStub]) {
  if (!existsSync(file)) throw new Error(`Missing build output: ${file}`)
}

const vc = visualCppTools(value('--vc-redist') ?? process.env.CAGE_VC_REDIST_DIR)
if (importedLibraries(vc.dumpbin, installerStub).some(isVisualCppRuntime)) {
  throw new Error('The standalone Setup stub must not depend on external Visual C++ runtime DLLs')
}
const runtimeDlls = collectVisualCppRuntime(
  [desktop, runtime, wintunFiles.dll, ...(sdkFiles ? [sdkFiles.api] : [])],
  readdirSync(vc.redist).filter(name => /\.dll$/i.test(name)).map(name => join(vc.redist, name)),
  file => importedLibraries(vc.dumpbin, file),
)

// Verify CLI version/features/protocol contract against release/artifacts.json + release/profiles/windows-cli.txt.
const cliVersionJson = JSON.parse(execFileSync(runtime, ['version', '--json'], { encoding: 'utf8', windowsHide: true }))
verifyCliVersionJson(cliVersionJson, { platform: 'windows-x86_64', expectedVersion: version, root })

for (const file of [desktop, runtime, installerStub, wintunFiles.dll, ...(sdkFiles ? [sdkFiles.api, sdkFiles.driver] : []), ...runtimeDlls]) {
  parsePeBounds(readFileSync(file))
}

const stagingDir = resolve(value('--output') ?? join(root, 'build/staging/windows-x86_64'))
rmSync(stagingDir, { recursive: true, force: true })
mkdirSync(stagingDir, { recursive: true })

const files = []
function stageFile(source, relPath, role) {
  const bytes = readFileSync(source)
  const dest = join(stagingDir, relPath)
  mkdirSync(dirname(dest), { recursive: true })
  copyFileSync(source, dest)
  files.push({
    path: relPath,
    role,
    size: bytes.length,
    sha256: createHash('sha256').update(bytes).digest('hex'),
  })
}

stageFile(desktop, 'desktop.exe', 'desktop')
stageFile(runtime, 'cage.exe', 'runtime')
stageFile(installerStub, 'installer.exe', 'installer-stub')
stageFile(wintunFiles.dll, 'wintun.dll', 'vendor-wintun')
stageFile(wintunFiles.license, 'licenses/wintun.txt', 'vendor-wintun-license')
if (sdkFiles) {
  stageFile(sdkFiles.api, 'nfapi.dll', 'vendor-api')
  stageFile(sdkFiles.driver, 'driver/cage_nf2.sys', 'vendor-driver')
  if (sdkFiles.license && sdkFiles.licenseStagePath) {
    stageFile(sdkFiles.license, sdkFiles.licenseStagePath, 'vendor-license')
  }
}
stageFile(webview, 'installer/MicrosoftEdgeWebview2Setup.exe', 'vendor-webview2')
for (const dll of runtimeDlls) {
  stageFile(dll, `vc-redist/${basename(dll)}`, 'vc-redist')
}
if (geoBundle) {
  for (const file of geoBundle.dataFiles) {
    stageFile(file.source, `resources/geo/${file.name}`, 'geo-data')
  }
  if (geoBundle.licenseFile) {
    stageFile(geoBundle.licenseFile.source, 'licenses/geo.txt', 'geo-license')
  }
  if (geoBundle.noticeFile) {
    stageFile(geoBundle.noticeFile.source, 'licenses/geo-notice.txt', 'geo-notice')
  }
}

files.sort((a, b) => a.path.localeCompare(b.path))
const receipt = {
  schema: 1,
  stage: 'build',
  platform: 'windows-x86_64',
  target: 'x86_64-pc-windows-msvc',
  version,
  runtimeProtocol: 1,
  runtimeVersion: cliVersionJson.version,
  commit: process.env.GITHUB_SHA || '',
  runId: process.env.GITHUB_RUN_ID || '',
  runAttempt: process.env.GITHUB_RUN_ATTEMPT || '',
  updatesEnabled: enableUpdates === '1',
  files,
}
writeFileSync(join(stagingDir, 'staging-receipt.json'), `${JSON.stringify(receipt, null, 2)}\n`, 'utf8')
const sums = files.map(f => `${f.sha256}  ${f.path}`).join('\n') + '\n'
writeFileSync(join(stagingDir, 'SHA256SUMS'), sums, 'utf8')
console.log(`Windows Stage 1 staging ready: ${stagingDir} (${files.length} files)`)
