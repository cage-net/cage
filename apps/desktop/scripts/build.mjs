import { execFileSync, spawnSync } from 'node:child_process'
import { copyFileSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { resolve } from 'node:path'
import { buildFrontend } from '../../../scripts/release/lib/frontend.mjs'
import { allocatorFeatureArgs } from '../../../scripts/release/lib/allocator.mjs'
import { copyGeoBundle, extractGeoDirArg, resolveGeoBundle } from '../../../scripts/release/lib/geo.mjs'

const desktop = fileURLToPath(new URL('..', import.meta.url))
const root = resolve(desktop, '../..')
const linux = process.platform === 'linux'
const allocatorArgs = allocatorFeatureArgs(process.env.CAGE_FEATURES ?? '')
const readProfile = (name) => readFileSync(resolve(root, 'release/profiles', name), 'utf8').trim().split(',').filter(Boolean)
const withAllocator = (profile) => [...new Set([...readProfile(profile), ...(allocatorArgs[1] ? [allocatorArgs[1]] : [])])].join(',')

function run(program, args, cwd = desktop) {
  const start = performance.now()
  const result = spawnSync(program, args, { cwd, stdio: 'inherit', shell: process.platform === 'win32' && program === 'bun' })
  if (process.platform === 'win32' && process.env.CAGE_CACHE_FRONTENDS === '1') {
    console.log(`[desktop hook] ${program} ${args.join(' ')}: ${((performance.now() - start) / 1000).toFixed(1)}s`)
  }
  if (result.status !== 0) process.exit(result.status ?? 1)
}
if (process.argv[2] === '--bundle-runtime') {
  const profile = linux ? 'desktop-linux.txt' : process.platform === 'darwin' ? 'desktop-macos.txt' : 'desktop-windows.txt'
  const extra = process.argv.slice(3)
  const cargoSep = extra.indexOf('--')
  const rawTauriArgs = cargoSep === -1 ? extra : extra.slice(0, cargoSep)
  const cargoArgs = cargoSep === -1 ? [] : extra.slice(cargoSep + 1)
  const { geoDir, restArgs: tauriArgs } = extractGeoDirArg(rawTauriArgs)
  const geoBundle = resolveGeoBundle(geoDir)
  const copiedGeo = copyGeoBundle(geoBundle, resolve(desktop, 'src-tauri/runtime/geo'))
  const generatedConfigPath = resolve(desktop, 'src-tauri/runtime/tauri.runtime.generated.conf.json')
  let configArg = 'src-tauri/tauri.runtime.conf.json'
  if (copiedGeo.length > 0) {
    const runtimeConfig = JSON.parse(readFileSync(resolve(desktop, 'src-tauri/tauri.runtime.conf.json'), 'utf8'))
    runtimeConfig.bundle ??= {}
    runtimeConfig.bundle.resources = {
      ...(runtimeConfig.bundle.resources ?? {}),
      ...Object.fromEntries(copiedGeo.map((name) => [`runtime/geo/${name}`, `geo/${name}`])),
    }
    writeFileSync(generatedConfigPath, `${JSON.stringify(runtimeConfig, null, 2)}\n`, 'utf8')
    configArg = 'src-tauri/runtime/tauri.runtime.generated.conf.json'
    console.log(`GeoData bundled: ${copiedGeo.join(', ')}`)
  } else {
    rmSync(generatedConfigPath, { force: true })
  }
  run('bun', ['tauri', 'build', '--config', configArg, '--features', withAllocator(profile), ...tauriArgs, '--', '--no-default-features', ...cargoArgs])
  process.exit(0)
}
const buildingService = (process.argv.includes('--with-service') || process.env.CAGE_BUILD_SERVICE === '1')
  && !(linux && process.env.CAGE_PREBUILT_RUNTIME)
if (process.env.CAGE_CACHE_FRONTENDS === '1') {
  buildFrontend('desktop')
} else {
  run('bun', ['run', 'build'])
  // Only build dist-web when this build also bundles the standalone CLI service with embedded WebUI.
  if (buildingService) run('bun', ['run', 'build:web'])
}
if (process.platform === 'darwin') {
  run('zsh', ['../macos/extension/build.sh'])
  const { version } = JSON.parse(readFileSync(resolve(desktop, 'src-tauri/tauri.conf.json'), 'utf8'))
  const marketingVersion = version.replace(/-.*$/, '')
  const derivedData = resolve(root, 'build/macos/widget')
  const widget = resolve(derivedData, 'Build/Products/Release/CageWidget.appex')
  const networkPlist = resolve(root, 'build/macos/rs.cage.desktop.network-extension.systemextension/Contents/Info.plist')
  const machService = execFileSync('/usr/bin/plutil', [
    '-extract', 'NetworkExtension.NEMachServiceName', 'raw', '-o', '-', networkPlist,
  ], { encoding: 'utf8' }).trim()
  const extVersion = execFileSync('/usr/bin/plutil', [
    '-extract', 'CFBundleVersion', 'raw', '-o', '-', networkPlist,
  ], { encoding: 'utf8' }).trim()
  run('xcodebuild', [
    '-quiet', '-project', '../macos/widget/CageWidget.xcodeproj', '-scheme', 'CageWidget',
    '-configuration', 'Release', '-destination', 'generic/platform=macOS',
    '-derivedDataPath', derivedData, 'ARCHS=arm64', 'CODE_SIGNING_ALLOWED=NO',
    `MARKETING_VERSION=${marketingVersion}`, `CURRENT_PROJECT_VERSION=${extVersion}`,
    `CAGE_RUNTIME_MACH_SERVICE=${machService}`,
  ])
  run('codesign', ['--force', '--sign', '-', '--timestamp=none', '--entitlements', '../macos/widget/widget.entitlements', widget])
  run('codesign', ['--verify', '--strict', widget])
} else if (process.argv.includes('--with-service') || process.env.CAGE_BUILD_SERVICE === '1') {
  // Tauri always passes the target triple. Passing it on to cargo for the host would
  // build the runtime under target/<triple>, apart from the desktop build, and compile
  // every shared dependency twice; pass it only when cross-compiling.
  const host = spawnSync('rustc', ['-vV'], { encoding: 'utf8' }).stdout?.match(/^host: (\S+)$/m)?.[1]
  const requested = process.env.TAURI_ENV_TARGET_TRIPLE
  const target = requested && requested !== host ? requested : undefined
  const features = withAllocator(linux ? 'linux-cli.txt' : 'windows-cli.txt')
  const prebuilt = linux ? process.env.CAGE_PREBUILT_RUNTIME : undefined
  if (!prebuilt) run('cargo', ['build', '-p', 'cli', '--bin', 'cage', '--release', '--locked', '--no-default-features', '--features', features, ...(target ? ['--target', target] : [])], root)
  const name = process.platform === 'win32' ? 'cage.exe' : 'cage'
  const source = prebuilt ? resolve(prebuilt) : resolve(root, 'target', ...(target ? [target] : []), 'release', name)
  const destination = resolve(desktop, 'src-tauri/runtime')
  mkdirSync(destination, { recursive: true })
  copyFileSync(source, resolve(destination, name))
  console.log(`Runtime: ${source}`)
}
