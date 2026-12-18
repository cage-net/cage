// Stage 0 release planner: strictly separates push tags from workflow_dispatch,
// validates versions/contracts/keys, and computes the exact platform build matrix.
import { appendFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import {
  checkReleaseContracts,
  parseStrictSemver,
  toOpenWrtApkVersion,
  validateUpdateConfig,
} from '../ci/check-release-contracts.mjs'
import { loadSigningPolicy } from './lib/signing.mjs'
import { resolveUpdateConfig } from './render-update-config.mjs'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')

const PLATFORM_ENTRIES = [
  { key: 'macos-aarch64', group: 'desktop', platform: 'macos-aarch64', runner: 'macos-26' },
  { key: 'windows-x86_64', group: 'desktop', platform: 'windows-x86_64', runner: 'windows-2025' },
  { key: 'linux-x86_64', group: 'desktop', platform: 'linux-x86_64', runner: 'ubuntu-24.04' },
  { key: 'openwrt-aarch64', group: 'openwrt', arch: 'aarch64_cortex-a53', target: 'aarch64-unknown-linux-musl', platform: 'aarch64-musl' },
  { key: 'openwrt-x86_64', group: 'openwrt', arch: 'x86_64', target: 'x86_64-unknown-linux-musl', platform: 'x86_64-musl' },
]

export function planRelease(env, options = {}) {
  const root = options.root ?? REPO_ROOT
  const eventName = env.GITHUB_EVENT_NAME ?? 'workflow_dispatch'
  const ref = env.GITHUB_REF ?? ''
  const refType = env.GITHUB_REF_TYPE ?? ''
  const refName = env.GITHUB_REF_NAME ?? ''
  const deleted = env.GITHUB_EVENT_DELETED === 'true'

  if (deleted || ref.startsWith('refs/tags/experiment/') || ref.startsWith('refs/tags/archive/')) {
    throw new Error(`Ref is not eligible for release builds: ${ref}`)
  }

  // Only a genuine `push` of a non-deleted `v*` tag may enter signing or publication.
  // `workflow_dispatch` — even if manually triggered against an existing `v*` tag — is ALWAYS dry-run.
  const isProductionPush = eventName === 'push' && refType === 'tag' && !deleted
  const contracts = options.contracts ?? checkReleaseContracts(root)

  let channel = 'dry-run'
  let version = contracts.version
  let tag = ''
  if (isProductionPush) {
    if (!refName.startsWith('v')) {
      throw new Error(`Release tag must start with 'v': ${refName}`)
    }
    const parsedTag = parseStrictSemver(refName.slice(1))
    if (!parsedTag) {
      throw new Error(`Release tag is not strict v1 SemVer (vX.Y.Z or vX.Y.Z-(alpha|beta|rc).N): ${refName}`)
    }
    if (parsedTag.raw !== contracts.version) {
      throw new Error(`Release tag '${refName}' does not match repository version '${contracts.version}'`)
    }
    channel = parsedTag.prerelease ? 'prerelease' : 'stable'
    version = parsedTag.raw
    tag = refName
  }

  const signingPolicy = options.signingPolicy ?? loadSigningPolicy(root)
  const updateConfig = options.updateConfig ?? resolveUpdateConfig(env, { root }).config
  const { activeKeyCount, sourceCount } = validateUpdateConfig(updateConfig)
  if (signingPolicy.channels[channel]?.requireActiveUpdateKey && (activeKeyCount === 0 || sourceCount === 0)) {
    throw new Error(`Channel '${channel}' requires at least one update source and active Ed25519 public key`)
  }

  const rawPlatforms = isProductionPush ? 'all' : (env.INPUT_PLATFORMS || 'all')
  const requested = rawPlatforms.replace(/\s+/g, '').split(',').filter(Boolean)
  const validKeys = PLATFORM_ENTRIES.map(e => e.key)
  const selected = (requested.length === 0 || (requested.length === 1 && requested[0] === 'all'))
    ? validKeys
    : [...new Set(requested)]
  const unknown = selected.filter(k => !validKeys.includes(k))
  if (unknown.length > 0) {
    throw new Error(`Unknown platforms: ${unknown.join(', ')}`)
  }

  const desktopMatrix = PLATFORM_ENTRIES
    .filter(e => e.group === 'desktop' && e.platform !== 'linux-x86_64' && selected.includes(e.key))
    .map(({ platform, runner }) => ({ platform, runner }))

  const parsed = parseStrictSemver(version)
  const epoch = env.SOURCE_DATE_EPOCH || String(Math.floor(Date.now() / 1000))
  const shortSha = (env.GITHUB_SHA || '000000000000').slice(0, 12)
  const apkVersion = isProductionPush
    ? toOpenWrtApkVersion(version)
    : `${parsed.core}_git${epoch}~${shortSha}-r0`

  return {
    isProductionPush,
    channel,
    version,
    coreVersion: parsed.core,
    tag,
    apkVersion,
    selected,
    desktopMatrix,
    enableUpdates: activeKeyCount > 0 && sourceCount > 0 ? '1' : '0',
    activeKeyCount,
  }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const plan = planRelease(process.env)
  const lines = [
    `is_production_push=${plan.isProductionPush}`,
    `channel=${plan.channel}`,
    `version=${plan.version}`,
    `core_version=${plan.coreVersion}`,
    `tag=${plan.tag}`,
    `apk_version=${plan.apkVersion}`,
    `selected=${JSON.stringify(plan.selected)}`,
    `desktop=${JSON.stringify(plan.desktopMatrix)}`,
    `enable_updates=${plan.enableUpdates}`,
  ]
  for (const line of lines) console.log(line)
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, `${lines.join('\n')}\n`, 'utf8')
  }
}
