// Verify a built `cage` CLI executable's `version --json` contract against release/artifacts.json and release/profiles/*.txt.
import { execFileSync } from 'node:child_process'
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { loadCargoVersions } from './check-release-contracts.mjs'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')

export function expectedCliFeatures(profileName, targetTriple, root = REPO_ROOT) {
  const raw = readFileSync(join(root, 'release/profiles', `${profileName}.txt`), 'utf8').trim()
  const isLinux = targetTriple.includes('-linux-')
  const isWindows = targetTriple.includes('-windows-')
  const isDesktopOs = isLinux || isWindows || targetTriple.includes('-apple-darwin')
  const features = raw.split(',').map(s => s.trim()).filter(Boolean).filter(feature => {
    if (feature === 'ebpf') return isLinux
    if (feature === 'netfilter') return isWindows
    if (feature === 'tun') return isDesktopOs
    if (['mimalloc', 'jemalloc', 'system'].includes(feature)) return false
    return true
  })
  return [...new Set(features)].sort()
}

export function verifyCliVersionJson(parsed, { platform, expectedVersion, root = REPO_ROOT }) {
  const artifacts = JSON.parse(readFileSync(join(root, 'release/artifacts.json'), 'utf8'))
  const spec = artifacts.platforms[platform]
  if (!spec) throw new Error(`Unknown CLI platform in release/artifacts.json: ${platform}`)
  const asset = spec.assets.find(a => a.role === 'cli' || a.role === 'agent')
  if (!asset) throw new Error(`Platform ${platform} has no cli/agent asset in release/artifacts.json`)

  if (parsed.version !== expectedVersion) {
    throw new Error(`CLI version mismatch for ${platform}: expected ${expectedVersion}, got ${parsed.version}`)
  }
  if (parsed.target !== spec.target) {
    throw new Error(`CLI target mismatch for ${platform}: expected ${spec.target}, got ${parsed.target}`)
  }
  if (!parsed.coreBuild || typeof parsed.coreBuild !== 'string') {
    throw new Error(`CLI coreBuild missing for ${platform}`)
  }
  if (!['system', 'mimalloc', 'jemalloc'].includes(parsed.allocator)) {
    throw new Error(`Invalid CLI allocator for ${platform}: ${parsed.allocator}`)
  }
  if (parsed.protocolVersion !== asset.protocolVersion) {
    throw new Error(`CLI protocolVersion mismatch for ${platform}: expected ${asset.protocolVersion}, got ${parsed.protocolVersion}`)
  }

  const expectedFeatures = expectedCliFeatures(asset.profile, spec.target, root)
  const actualFeatures = [...(parsed.features ?? [])]
  const sortedUnique = [...new Set(actualFeatures)].sort()
  if (JSON.stringify(actualFeatures) !== JSON.stringify(sortedUnique)) {
    throw new Error(`CLI features must be sorted and unique for ${platform}: ${JSON.stringify(actualFeatures)}`)
  }
  if (JSON.stringify(actualFeatures) !== JSON.stringify(expectedFeatures)) {
    const missing = expectedFeatures.filter(f => !actualFeatures.includes(f))
    const extra = actualFeatures.filter(f => !expectedFeatures.includes(f))
    throw new Error(`CLI features mismatch for ${platform}: missing=[${missing}] extra=[${extra}]`)
  }
  return { platform, target: spec.target, features: actualFeatures }
}

export function parseCliArgs(args) {
  const parsed = {}
  for (let i = 0; i < args.length; i++) {
    const flag = args[i]
    const next = args[i + 1]
    if (!['--platform', '--binary', '--runner', '--version'].includes(flag)) {
      throw new Error(`Unknown option: ${flag}`)
    }
    if (!next || next.startsWith('--')) {
      throw new Error(`Missing value for option: ${flag}`)
    }
    parsed[flag.slice(2)] = next
    i++
  }
  if (!parsed.platform || !parsed.binary) {
    throw new Error('Usage: node scripts/ci/check-cli-artifact.mjs --platform <platform> --binary <path> [--runner qemu-aarch64] [--version <semver>]')
  }
  return parsed
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  let opts
  try {
    opts = parseCliArgs(process.argv.slice(2))
  } catch (err) {
    console.error(err.message)
    process.exit(2)
  }
  const { platform, binary, runner } = opts
  const expectedVersion = opts.version ?? loadCargoVersions(REPO_ROOT).get('cli')
  const cmd = runner ? runner : binary
  const argv = runner ? [binary, 'version', '--json'] : ['version', '--json']
  const stdout = execFileSync(cmd, argv, { encoding: 'utf8', windowsHide: true })
  const parsed = JSON.parse(stdout)
  const result = verifyCliVersionJson(parsed, { platform, expectedVersion })
  console.log(`CLI contract OK [${result.platform} / ${result.target}]: ${result.features.join(',')}`)
}
