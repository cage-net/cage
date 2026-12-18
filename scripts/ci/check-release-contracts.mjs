// Verify single-source-of-truth release contracts: versions, artifacts, update config, signing policy, and vendor inputs.
import { execFileSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')

export const STRICT_SEMVER_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-(alpha|beta|rc)\.[1-9]\d*)?$/
export const VALID_OS_SIGNING = new Set([
  'none', 'ad-hoc', 'authenticode', 'developer-id', 'developer-id-notarized', 'apk-signed',
])
export const VALID_DISTRIBUTIONS = new Set(['github-release', 'docker-only', 'external-manual'])

export function parseStrictSemver(version) {
  const match = STRICT_SEMVER_RE.exec(version)
  if (!match) return null
  const [, major, minor, patch, preKind] = match
  const preNum = preKind ? Number(version.slice(version.lastIndexOf('.') + 1)) : null
  return {
    raw: version,
    core: `${major}.${minor}.${patch}`,
    major: Number(major),
    minor: Number(minor),
    patch: Number(patch),
    prerelease: preKind ? { kind: preKind, num: preNum } : null,
  }
}

export function toOpenWrtApkVersion(semver) {
  const parsed = parseStrictSemver(semver)
  if (!parsed) throw new Error(`Invalid SemVer for OpenWrt APK version: ${semver}`)
  if (!parsed.prerelease) return `${parsed.core}-r0`
  return `${parsed.core}_${parsed.prerelease.kind}${parsed.prerelease.num}-r0`
}

export function loadCargoVersions(root = REPO_ROOT) {
  const stdout = execFileSync('cargo', ['metadata', '--locked', '--no-deps', '--format-version', '1'], {
    cwd: root,
    encoding: 'utf8',
    maxBuffer: 32 * 1024 * 1024,
  })
  const metadata = JSON.parse(stdout)
  const versions = new Map()
  for (const pkg of metadata.packages) {
    versions.set(pkg.name, pkg.version)
  }
  return versions
}

function assertHttpsUrl(raw, label, { allowNonDefaultPort = false } = {}) {
  const url = new URL(raw)
  if (url.protocol !== 'https:') throw new Error(`${label} must use https: ${raw}`)
  if (url.username || url.password) throw new Error(`${label} must not embed credentials: ${raw}`)
  if (url.search || url.hash) throw new Error(`${label} must not include query or fragment: ${raw}`)
  if (!allowNonDefaultPort && url.port !== '') {
    throw new Error(`${label} must use default HTTPS port 443: ${raw}`)
  }
  return url
}

export function validateUpdateConfig(config, options = {}) {
  const { requireSources = false } = options
  if (config.schema !== 1) throw new Error(`Unsupported release/update.json schema: ${config.schema}`)
  if (!Array.isArray(config.sources)) {
    throw new Error('release/update.json sources must be an array')
  }
  if (!Array.isArray(config.publicKeys)) throw new Error('release/update.json publicKeys must be an array')
  if (!Array.isArray(config.windowsPublishers)) throw new Error('release/update.json windowsPublishers must be an array')
  if (config.sources.length === 0) {
    if (requireSources || config.publicKeys.length > 0 || config.defaultSource !== 'auto') {
      throw new Error('release/update.json must define at least one update source')
    }
  }
  const sourceIds = new Set()
  for (const source of config.sources) {
    if (!/^[a-z0-9-]+$/.test(source.id ?? '') || source.id === 'auto' || source.id === 'custom') {
      throw new Error(`Invalid update source id: ${source.id}`)
    }
    if (sourceIds.has(source.id)) throw new Error(`Duplicate update source id: ${source.id}`)
    sourceIds.add(source.id)
    if (source.kind === 'github-releases') {
      const feed = assertHttpsUrl(source.feedUrl, `source ${source.id} feedUrl`)
      if (feed.hostname !== 'github.com') throw new Error(`github-releases feedUrl must use github.com: ${source.feedUrl}`)
      const prefix = assertHttpsUrl(source.assetPrefix, `source ${source.id} assetPrefix`)
      if (prefix.hostname !== 'github.com' || !source.assetPrefix.endsWith('/')) {
        throw new Error(`github-releases assetPrefix must end with / on github.com: ${source.assetPrefix}`)
      }
      if (!Array.isArray(source.redirectHosts) || source.redirectHosts.length === 0) {
        throw new Error(`github-releases source ${source.id} must declare redirectHosts`)
      }
      for (const host of source.redirectHosts) {
        if (!/^[a-z0-9.-]+$/.test(host)) throw new Error(`Invalid redirect host: ${host}`)
      }
    } else if (source.kind === 'mirror') {
      assertHttpsUrl(source.baseUrl, `source ${source.id} baseUrl`)
    } else {
      throw new Error(`Unsupported update source kind: ${source.kind}`)
    }
  }
  if (config.defaultSource !== 'auto' && !sourceIds.has(config.defaultSource)) {
    throw new Error(`Unknown defaultSource in release/update.json: ${config.defaultSource}`)
  }
  const keyIds = new Set()
  for (const entry of config.publicKeys) {
    if (!/^[a-zA-Z0-9._-]+$/.test(entry.id ?? '')) throw new Error(`Invalid update key id: ${entry.id}`)
    if (keyIds.has(entry.id)) throw new Error(`Duplicate update key id: ${entry.id}`)
    keyIds.add(entry.id)
    if (entry.algorithm !== 'ed25519') throw new Error(`Unsupported key algorithm for ${entry.id}: ${entry.algorithm}`)
    if (!['active', 'retiring'].includes(entry.status)) throw new Error(`Invalid key status for ${entry.id}: ${entry.status}`)
    const decoded = Buffer.from(entry.publicKey ?? '', 'base64')
    if (decoded.length !== 32 || decoded.toString('base64') !== entry.publicKey) {
      throw new Error(`Invalid 32-byte base64 Ed25519 public key for ${entry.id}`)
    }
  }
  for (const publisher of config.windowsPublishers) {
    if (typeof publisher?.name !== 'string' || !publisher.name.trim()) {
      throw new Error('windowsPublishers entry must declare a non-empty name')
    }
    if (!/^[a-f0-9]{64}$/.test(publisher.spkiSha256 ?? '')) {
      throw new Error(`Invalid windowsPublishers spkiSha256 for ${publisher.name}`)
    }
  }
  const activeKeyCount = config.publicKeys.filter(k => k.status === 'active').length
  const sourceCount = config.sources.length
  return { activeKeyCount, sourceCount, configured: activeKeyCount > 0 && sourceCount > 0 }
}

export function validateSigningPolicy(policy) {
  if (policy.schema !== 1) throw new Error(`Unsupported release/signing-policy.json schema: ${policy.schema}`)
  for (const channel of ['stable', 'prerelease', 'dry-run']) {
    const cfg = policy.channels?.[channel]
    if (!cfg) throw new Error(`Missing signing policy channel: ${channel}`)
    if (typeof cfg.requireActiveUpdateKey !== 'boolean') {
      throw new Error(`signing-policy channel ${channel} must declare boolean requireActiveUpdateKey`)
    }
    for (const [platform, level] of Object.entries(cfg.minimumOsSigning ?? {})) {
      if (!VALID_OS_SIGNING.has(level)) {
        throw new Error(`Invalid minimumOsSigning '${level}' for ${channel}/${platform}`)
      }
    }
  }
}

export function validateVendorInputs(vendor, root = REPO_ROOT) {
  if (vendor.schema !== 1) throw new Error(`Unsupported release/vendor-inputs.json schema: ${vendor.schema}`)
  if (vendor.netfilterSdk !== undefined) {
    throw new Error('release/vendor-inputs.json must not pin default NetFilter SDK downloads')
  }
  assertHttpsUrl(vendor.wintun?.url, 'wintun.url')
  if (!/^[a-f0-9]{64}$/.test(vendor.wintun?.sha256 ?? '')) throw new Error('Invalid wintun.sha256')
  if (!/^[a-f0-9]{64}$/.test(vendor.wintun?.members?.dll?.sha256 ?? '')) throw new Error('Invalid wintun.members.dll.sha256')
  if (!/^[a-f0-9]{64}$/.test(vendor.wintun?.members?.license?.sha256 ?? '')) throw new Error('Invalid wintun.members.license.sha256')
  assertHttpsUrl(vendor.webview2Bootstrapper.url, 'webview2Bootstrapper.url')
  if (!/^[a-f0-9]{64}$/.test(vendor.webview2Bootstrapper.sha256)) throw new Error('Invalid webview2Bootstrapper.sha256')
  assertHttpsUrl(vendor.windowsNasm.url, 'windowsNasm.url')
  if (!/^[a-f0-9]{64}$/.test(vendor.windowsNasm.sha256)) throw new Error('Invalid windowsNasm.sha256')
  if (!/@sha256:[a-f0-9]{64}$/.test(vendor.openwrtApkImage ?? '')) {
    throw new Error(`openwrtApkImage must be pinned by @sha256 digest: ${vendor.openwrtApkImage}`)
  }
  const bpfPath = join(root, vendor.linuxBpfHeader.path)
  const actualBpf = createHash('sha256').update(readFileSync(bpfPath)).digest('hex')
  if (actualBpf !== vendor.linuxBpfHeader.sha256) {
    throw new Error(`BPF header hash mismatch for ${vendor.linuxBpfHeader.path}: expected ${vendor.linuxBpfHeader.sha256}, got ${actualBpf}`)
  }
}

export function checkReleaseContracts(root = REPO_ROOT, options = {}) {
  const cargoVersions = options.cargoVersions ?? loadCargoVersions(root)
  const version = cargoVersions.get('cli')
  const parsed = parseStrictSemver(version)
  if (!parsed) throw new Error(`Workspace version is not strict SemVer: ${version}`)

  for (const member of ['desktop', 'installer', 'maintenance']) {
    const memberVersion = cargoVersions.get(member)
    if (memberVersion !== version) {
      throw new Error(`Cargo member version mismatch for ${member}: expected ${version}, got ${memberVersion}`)
    }
  }

  for (const rel of [
    'apps/desktop/src-tauri/tauri.conf.json',
    'apps/installer/src-tauri/tauri.conf.json',
    'apps/desktop/package.json',
    'apps/installer/package.json',
  ]) {
    const actual = JSON.parse(readFileSync(join(root, rel), 'utf8')).version
    if (actual !== version) throw new Error(`Version mismatch in ${rel}: expected ${version}, got ${actual}`)
  }

  const artifacts = JSON.parse(readFileSync(join(root, 'release/artifacts.json'), 'utf8'))
  if (artifacts.schema !== 1 || artifacts.runtimeProtocol !== 1) {
    throw new Error('Invalid release/artifacts.json schema or runtimeProtocol')
  }
  const byId = new Map()
  for (const spec of Object.values(artifacts.platforms)) {
    for (const asset of spec.assets) {
      if (!VALID_DISTRIBUTIONS.has(asset.distribution)) {
        throw new Error(`Invalid distribution '${asset.distribution}' for ${asset.id}`)
      }
      if (asset.profile) {
        const profilePath = join(root, 'release/profiles', `${asset.profile}.txt`)
        if (!existsSync(profilePath) || !readFileSync(profilePath, 'utf8').trim()) {
          throw new Error(`Missing or empty profile referenced by ${asset.id}: ${profilePath}`)
        }
      }
      if (byId.has(asset.id)) throw new Error(`Duplicate asset id in release/artifacts.json: ${asset.id}`)
      byId.set(asset.id, asset)
    }
  }

  const updateConfig = JSON.parse(readFileSync(join(root, 'release/update.json'), 'utf8'))
  validateUpdateConfig(updateConfig)

  const signingPolicy = JSON.parse(readFileSync(join(root, 'release/signing-policy.json'), 'utf8'))
  validateSigningPolicy(signingPolicy)

  const vendorInputs = JSON.parse(readFileSync(join(root, 'release/vendor-inputs.json'), 'utf8'))
  validateVendorInputs(vendorInputs, root)

  return { version, core: parsed.core, apkVersion: toOpenWrtApkVersion(version), assets: byId.size }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const summary = checkReleaseContracts()
  console.log(`Release contracts OK: version=${summary.version} apkVersion=${summary.apkVersion} assets=${summary.assets}`)
}
