// Thin local developer packaging entry point chaining Stage 1 (build) -> Stage 2 (sign/assemble).
// Usage:
//   node scripts/release/package-local.mjs macos [--app-only] [--geo-dir <dir>] [--channel dry-run]
//   node scripts/release/package-local.mjs windows [--preview] [--fast] [--skip-build] [--rebuild-frontends] [--geo-dir <dir>] [--netfilter-dir <dir>] [--channel dry-run]
import { spawnSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const [platform, ...rest] = process.argv.slice(2)

function runNode(scriptRel, argv) {
  const result = spawnSync(process.execPath, [join(root, scriptRel), ...argv], {
    cwd: root,
    stdio: 'inherit',
    env: process.env,
  })
  if (result.status !== 0) process.exit(result.status ?? 1)
}

function runChecked(program, argv) {
  const result = spawnSync(program, argv, { cwd: root, stdio: 'inherit', env: process.env })
  if (result.status !== 0) process.exit(result.status ?? 1)
}

if (platform === 'macos') {
  const appOnly = rest.includes('--app-only')
  runNode('scripts/release/build-macos.mjs', rest)
  if (appOnly) {
    // Ad-hoc sign the locally built app bundle inside-out with trusted repository entitlements.
    const { productName } = JSON.parse(readFileSync(join(root, 'apps/desktop/src-tauri/tauri.conf.json'), 'utf8'))
    const app = join(root, 'target/release/bundle/macos', `${productName}.app`)
    const ext = join(app, 'Contents/Library/SystemExtensions/rs.cage.desktop.network-extension.systemextension')
    const widget = join(app, 'Contents/PlugIns/CageWidget.appex')
    const updater = join(app, 'Contents/Library/Helpers', `${productName} Updater.app`)
    const base = ['--force', '--sign', '-', '--timestamp=none']
    runChecked('/usr/bin/codesign', [...base, '--entitlements', join(root, 'apps/macos/extension/extension.entitlements'), ext])
    runChecked('/usr/bin/codesign', [...base, '--entitlements', join(root, 'apps/macos/widget/widget.entitlements'), widget])
    runChecked('/usr/bin/codesign', [...base, updater])
    runChecked('/usr/bin/codesign', [...base, '--entitlements', join(root, 'apps/desktop/src-tauri/host.entitlements'), app])
    runChecked('/usr/bin/codesign', ['--verify', '--deep', '--strict', app])
    process.exit(0)
  }
  const channelIdx = rest.indexOf('--channel')
  const signArgs = channelIdx >= 0 && rest[channelIdx + 1] ? ['--channel', rest[channelIdx + 1]] : []
  runNode('scripts/release/sign-macos.mjs', signArgs)
} else if (platform === 'windows') {
  runNode('scripts/release/build-windows.mjs', rest)
  const signArgs = []
  if (rest.includes('--preview')) signArgs.push('--preview')
  const channelIdx = rest.indexOf('--channel')
  if (channelIdx >= 0 && rest[channelIdx + 1]) signArgs.push('--channel', rest[channelIdx + 1])
  runNode('scripts/release/sign-windows.mjs', signArgs)
} else {
  console.error('Usage: node scripts/release/package-local.mjs <macos|windows> [options]')
  process.exit(1)
}
