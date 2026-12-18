// Build the macOS network extension and cache its output.
import { execFileSync } from 'node:child_process'
import { constants, copyFileSync, mkdirSync } from 'node:fs'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { cachedBuild, fingerprint } from './lib/cache.mjs'

const root = fileURLToPath(new URL('../..', import.meta.url))
const source = join(root, 'apps/macos/extension')
const shared = join(root, 'apps/macos/shared')
const archive = join(root, 'target/release/libffi.a')
const cache = join(root, 'build/macos/cache')
const output = process.argv[2]
const files = [
  'main.swift', 'ConnectionLog.swift', 'HostApplicationBypass.swift', 'TransparentProxyProvider.swift',
  'PacketTunnelProvider.swift', 'TCPRelay.swift', 'UDPRelay.swift', 'ClientReader.swift', 'Inspection.swift',
  'StreamInspector.swift', 'DatagramInspector.swift', 'InterfaceResolver.swift', 'DNSResponse.swift',
  'DNSProxyProvider.swift', 'DNSTCPRelay.swift', 'DHCPBypass.swift',
].map(name => join(source, name))
const header = join(source, 'ProxyFFI.h')

function compile(binary) {
  const object = join(root, 'build/macos/LogXPC.o')
  execFileSync('clang', ['-fblocks', '-DCAGE_EXTENSION', '-c', join(shared, 'LogXPC.c'), '-o', object], { stdio: 'inherit' })
  execFileSync('swiftc', [
    ...files, '-import-objc-header', header, '-module-name', 'CageNetworkExtension',
    archive, object, '-framework', 'Security',
    // The Rust DNS resolver uses SystemConfiguration.
    '-framework', 'SystemConfiguration',
    // The Rust archive can contain BoringSSL's C++ objects.
    '-lbsm', '-lc++', '-o', binary,
  ], { stdio: 'inherit' })
}

if (process.env.CAGE_CACHE_MACOS_EXTENSION === '1') {
  const start = performance.now()
  const read = (program, args) => execFileSync(program, args, { encoding: 'utf8' }).trim()
  const environment = ['PATH', 'DEVELOPER_DIR', 'TOOLCHAINS', 'SDKROOT', 'MACOSX_DEPLOYMENT_TARGET', 'CPATH', 'C_INCLUDE_PATH', 'LIBRARY_PATH']
    .map(name => process.env[name])
  const key = JSON.stringify({
    environment,
    swift: read('swiftc', ['--version']),
    clang: read('clang', ['--version']),
    sdk: read('xcrun', ['--sdk', 'macosx', '--show-sdk-path']),
    sdkBuild: read('xcrun', ['--sdk', 'macosx', '--show-sdk-build-version']),
    input: fingerprint([fileURLToPath(import.meta.url), ...files, header, shared, archive]),
  })
  const binary = join(cache, 'CageNetworkExtension')
  mkdirSync(cache, { recursive: true })
  const built = cachedBuild({
    stamp: join(cache, 'extension.json'), key, outputs: [binary], build: () => compile(binary),
  })
  // codesign modifies its input. Keep the cached executable separate from the bundle.
  copyFileSync(binary, output, constants.COPYFILE_FICLONE)
  console.log(`[macOS extension] ${built ? 'built' : 'reused'} (${((performance.now() - start) / 1000).toFixed(1)}s)`)
} else {
  compile(output)
}
