// Stage 3: Generate and sign Schema v1 release.json, identity-bound release-checksums.json,
// normalized SHA256SUMS, and Ed25519 SHA256SUMS.sig from verified Stage 2 receipts.
import { createHash, createPrivateKey, createPublicKey, sign, verify } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { parseStrictSemver, validateUpdateConfig } from '../ci/check-release-contracts.mjs'
import { assertMinimumSigning, loadSigningPolicy } from './lib/signing.mjs'
import { resolveUpdateConfig } from './render-update-config.mjs'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
export const MAX_ENVELOPE_BYTES = 512 * 1024
const VALID_OS_SIGNING = new Set(['none', 'ad-hoc', 'authenticode', 'developer-id', 'developer-id-notarized', 'apk-signed'])
const UPDATABLE_PLATFORMS = {
  'windows-x86_64': { target: 'x86_64-pc-windows-msvc', format: 'windows-setup-exe', file: 'cage-windows-x86_64-setup.exe' },
  'macos-aarch64-no-extension': { receipt: 'macos-aarch64', target: 'aarch64-apple-darwin', format: 'macos-app-tar-gz', file: 'cage-macos-aarch64-app-no-extension.tar.gz' },
  'macos-aarch64': { target: 'aarch64-apple-darwin', format: 'macos-app-tar-gz', file: 'cage-macos-aarch64-app.tar.gz' },
}
const META_FILES = new Set(['SHA256SUMS', 'SHA256SUMS.sig', 'release-checksums.json', 'release.json', 'release-prerelease.json'])
const PRERELEASE_KIND_ORDER = Object.assign(Object.create(null), { alpha: 1, beta: 2, rc: 3 })

export function compareSemver(aRaw, bRaw) {
  const a = typeof aRaw === 'string' ? parseStrictSemver(aRaw) : aRaw
  const b = typeof bRaw === 'string' ? parseStrictSemver(bRaw) : bRaw
  if (!a || !b) throw new Error(`Invalid SemVer comparison: ${aRaw} vs ${bRaw}`)
  for (const key of ['major', 'minor', 'patch']) {
    if (!Number.isSafeInteger(a[key]) || a[key] < 0 || !Number.isSafeInteger(b[key]) || b[key] < 0) {
      throw new Error(`Invalid SemVer comparison: ${a.raw ?? aRaw} vs ${b.raw ?? bRaw}`)
    }
    if (a[key] !== b[key]) return a[key] - b[key]
  }
  if (!a.prerelease && !b.prerelease) return 0
  if (!a.prerelease) return 1
  if (!b.prerelease) return -1
  const aKind = PRERELEASE_KIND_ORDER[a.prerelease.kind]
  const bKind = PRERELEASE_KIND_ORDER[b.prerelease.kind]
  if (
    !Number.isInteger(aKind) ||
    !Number.isInteger(bKind) ||
    !Number.isSafeInteger(a.prerelease.num) ||
    a.prerelease.num < 1 ||
    !Number.isSafeInteger(b.prerelease.num) ||
    b.prerelease.num < 1
  ) {
    throw new Error(`Invalid SemVer prerelease comparison: ${a.raw ?? aRaw} vs ${b.raw ?? bRaw}`)
  }
  if (aKind !== bKind) return aKind - bKind
  return a.prerelease.num - b.prerelease.num
}

export function normalizeMirrorBase(raw) {
  let url
  try {
    url = new URL(raw.trim())
  } catch {
    throw new Error(`Invalid mirror URL: ${raw}`)
  }
  if (url.protocol !== 'https:') throw new Error(`Mirror URL must use https: ${raw}`)
  if (url.username || url.password || url.search || url.hash) {
    throw new Error(`Mirror URL must not contain credentials, query, or fragment: ${raw}`)
  }
  const pathname = url.pathname.replace(/\/+$/, '')
  return `${url.origin}${pathname}`
}

function sha256Hex(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

function parseIsoUtc(value, label) {
  if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(value)) {
    throw new Error(`${label} must be an RFC3339 UTC timestamp (YYYY-MM-DDTHH:MM:SSZ): ${value}`)
  }
  const ms = Date.parse(value)
  if (!Number.isFinite(ms)) throw new Error(`Invalid ${label} timestamp: ${value}`)
  return ms
}

function formatUtcIso(ms) {
  return new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z')
}

function resolveSigningKey(env, updateConfig, required) {
  const rawPem = (env.CAGE_UPDATE_SIGNING_KEY ?? '').trim()
  const keyId = (env.CAGE_UPDATE_SIGNING_KEY_ID ?? '').trim()
  if (Boolean(rawPem) !== Boolean(keyId)) {
    throw new Error('Configure both CAGE_UPDATE_SIGNING_KEY and CAGE_UPDATE_SIGNING_KEY_ID, or neither')
  }
  if (!rawPem) {
    if (required) throw new Error('Ed25519 signing requires CAGE_UPDATE_SIGNING_KEY and CAGE_UPDATE_SIGNING_KEY_ID')
    return null
  }
  const privateKey = createPrivateKey(rawPem)
  if (privateKey.asymmetricKeyType !== 'ed25519') {
    throw new Error('CAGE_UPDATE_SIGNING_KEY must be an Ed25519 private key')
  }
  const derivedPubBase64 = createPublicKey(privateKey).export({ type: 'spki', format: 'der' }).subarray(-32).toString('base64')
  const configEntry = updateConfig.publicKeys.find(k => k.id === keyId)
  if (!configEntry) {
    throw new Error(`Signing keyId '${keyId}' is not present in release/update.json publicKeys`)
  }
  if (configEntry.status !== 'active') {
    throw new Error(`Signing keyId '${keyId}' must have status 'active', got '${configEntry.status}'`)
  }
  if (configEntry.publicKey !== derivedPubBase64) {
    throw new Error(`CAGE_UPDATE_SIGNING_KEY does not match publicKey configured for keyId '${keyId}'`)
  }
  return { keyId, privateKey, publicKeyBase64: derivedPubBase64 }
}

/**
 * Generate Schema v1 signed inventory (`SHA256SUMS`, `release-checksums.json`, optional `SHA256SUMS.sig`)
 * and optional Schema v1 update manifest (`release.json` for stable, `release-prerelease.json` for prerelease).
 */
export function buildReleaseArtifacts(env, assetsDir, receiptsDir, options = {}) {
  const root = options.root ?? REPO_ROOT
  const updateConfig = options.updateConfig ?? resolveUpdateConfig(env, { root }).config
  const signingPolicy = options.signingPolicy ?? loadSigningPolicy(root)
  const artifactsSpec = options.artifactsSpec ?? JSON.parse(readFileSync(join(root, 'release/artifacts.json'), 'utf8'))
  validateUpdateConfig(updateConfig)

  const tag = (env.GITHUB_REF_NAME ?? '').trim()
  if (!tag.startsWith('v')) throw new Error(`Release tag must start with 'v': ${tag}`)
  const parsedVersion = parseStrictSemver(tag.slice(1))
  if (!parsedVersion) throw new Error(`Release tag is not strict v1 SemVer: ${tag}`)
  const version = parsedVersion.raw
  const channel = parsedVersion.prerelease ? 'prerelease' : 'stable'
  const repository = (env.CAGE_RELEASE_REPOSITORY ?? env.GITHUB_REPOSITORY ?? artifactsSpec.repository ?? '').trim()
  if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repository)) {
    throw new Error(`Invalid repository identifier: ${repository}`)
  }
  const commit = (env.GITHUB_SHA ?? '').trim()
  if (!/^[0-9a-f]{40}$/.test(commit)) {
    throw new Error(`GITHUB_SHA must be a 40-character lowercase hex commit SHA, got: ${commit}`)
  }

  const publishedAtMs = env.CAGE_PUBLISHED_AT
    ? parseIsoUtc(env.CAGE_PUBLISHED_AT.trim(), 'CAGE_PUBLISHED_AT')
    : Math.floor(Date.now() / 1000) * 1000
  const publishedAt = formatUtcIso(publishedAtMs)
  const ttlDays = Number(env.CAGE_UPDATE_TTL_DAYS ?? 180)
  if (!Number.isInteger(ttlDays) || ttlDays < 1 || ttlDays > 3650) {
    throw new Error(`CAGE_UPDATE_TTL_DAYS must be an integer between 1 and 3650, got: ${env.CAGE_UPDATE_TTL_DAYS}`)
  }
  const expiresAt = env.CAGE_EXPIRES_AT
    ? (parseIsoUtc(env.CAGE_EXPIRES_AT.trim(), 'CAGE_EXPIRES_AT'), env.CAGE_EXPIRES_AT.trim())
    : formatUtcIso(publishedAtMs + ttlDays * 86400 * 1000)
  if (Date.parse(expiresAt) <= publishedAtMs) {
    throw new Error('expiresAt must be strictly later than publishedAt')
  }

  const releaseSeq = env.CAGE_RELEASE_SEQ !== undefined && String(env.CAGE_RELEASE_SEQ).trim() !== ''
    ? Number(env.CAGE_RELEASE_SEQ)
    : Math.floor(publishedAtMs / 1000)
  if (!Number.isSafeInteger(releaseSeq) || releaseSeq < 1) {
    throw new Error(`CAGE_RELEASE_SEQ must be a positive safe integer, got: ${env.CAGE_RELEASE_SEQ}`)
  }

  const minimumVersion = env.CAGE_UPDATE_MINIMUM_VERSION?.trim() || '0.0.0'
  const parsedMin = parseStrictSemver(minimumVersion)
  if (!parsedMin) {
    throw new Error(`CAGE_UPDATE_MINIMUM_VERSION must be valid SemVer: ${minimumVersion}`)
  }
  if (channel === 'stable' && parsedMin.prerelease) {
    throw new Error(`CAGE_UPDATE_MINIMUM_VERSION for stable channel must not be a prerelease: ${minimumVersion}`)
  }
  if (compareSemver(parsedMin, parsedVersion) > 0) {
    throw new Error(`CAGE_UPDATE_MINIMUM_VERSION (${minimumVersion}) must not be newer than ${version}`)
  }

  const requireKey = Boolean(signingPolicy.channels[channel]?.requireActiveUpdateKey)
  const signingKey = resolveSigningKey(env, updateConfig, requireKey)
  if (signingKey) {
    validateUpdateConfig(updateConfig, { requireSources: true })
  }

  const receiptFiles = readdirSync(receiptsDir)
    .filter(name => /^receipt-[a-z0-9_-]+\.json$/.test(name))
    .sort()
  if (receiptFiles.length === 0) {
    throw new Error(`No receipt-*.json files found in ${receiptsDir}`)
  }

  const seenPlatforms = new Set()
  const fileEntriesByName = new Map()
  const updatablePlatforms = {}
  const mirrorBases = (env.CAGE_UPDATE_MIRROR_BASES ?? '')
    .split(/[;,\n]/)
    .map(s => s.trim())
    .filter(Boolean)
    .map(normalizeMirrorBase)

  for (const name of receiptFiles) {
    const receipt = JSON.parse(readFileSync(join(receiptsDir, name), 'utf8'))
    if (receipt.schema !== 1 || !receipt.platform || !Array.isArray(receipt.assets) || receipt.assets.length === 0) {
      throw new Error(`Invalid receipt format: ${name}`)
    }
    if (seenPlatforms.has(receipt.platform)) {
      throw new Error(`Duplicate receipt for platform: ${receipt.platform}`)
    }
    seenPlatforms.add(receipt.platform)
    if (receipt.version !== version) {
      throw new Error(`Receipt ${name} version mismatch: expected ${version}, got ${receipt.version}`)
    }
    if (receipt.commit && receipt.commit !== commit) {
      throw new Error(`Receipt ${name} commit mismatch: expected ${commit}, got ${receipt.commit}`)
    }
    if (receipt.channel && receipt.channel !== channel) {
      throw new Error(`Receipt ${name} channel mismatch: expected ${channel}, got ${receipt.channel}`)
    }
    if (receipt.platform === 'sdk') {
      const expected = new Set(['linux.tar.gz', 'macos.tar.gz', 'windows.zip', 'android.zip', 'ios.zip']
        .map(suffix => `libcage-v${version}-${suffix}`))
      if (name !== 'receipt-sdk.json' || receipt.commit !== commit ||
          receipt.assets.some(asset => !expected.delete(asset.file) || asset.role !== 'sdk' ||
            asset.updatable !== false || asset.osSigning !== 'none') || expected.size) {
        throw new Error('Invalid SDK release inventory')
      }
    }
    if (signingPolicy.channels[channel]?.minimumOsSigning?.[receipt.platform]) {
      assertMinimumSigning(receipt.platform, receipt.osSigning, channel, signingPolicy)
    }

    for (const asset of receipt.assets) {
      if (typeof asset.file !== 'string' || !/^[A-Za-z0-9._-]+$/.test(asset.file) || META_FILES.has(asset.file)) {
        throw new Error(`Invalid asset filename in ${name}: ${asset.file}`)
      }
      if (!VALID_OS_SIGNING.has(asset.osSigning)) {
        throw new Error(`Invalid osSigning '${asset.osSigning}' for ${asset.file}`)
      }
      if (fileEntriesByName.has(asset.file)) {
        throw new Error(`Duplicate asset across receipts: ${asset.file}`)
      }
      const assetPath = join(assetsDir, asset.file)
      if (!statSync(assetPath, { throwIfNoEntry: false })?.isFile()) {
        throw new Error(`Asset missing from release directory: ${asset.file}`)
      }
      const bytes = readFileSync(assetPath)
      const actualSha = sha256Hex(bytes)
      if (bytes.length !== asset.size) {
        throw new Error(`Asset size mismatch for ${asset.file}: receipt=${asset.size} actual=${bytes.length}`)
      }
      if (actualSha !== asset.sha256) {
        throw new Error(`Asset SHA-256 mismatch for ${asset.file}`)
      }
      fileEntriesByName.set(asset.file, {
        file: asset.file,
        size: bytes.length,
        sha256: actualSha,
        osSigning: asset.osSigning,
      })

      if (asset.updatable) {
        // Both macOS variants share a signing receipt but have distinct update targets.
        const key = Object.keys(UPDATABLE_PLATFORMS).find(id => {
          const entry = UPDATABLE_PLATFORMS[id]
          return receipt.platform === (entry.receipt ?? id) && asset.file === entry.file
        })
        const spec = UPDATABLE_PLATFORMS[key]
        if (!spec || receipt.target !== spec.target || asset.format !== spec.format || receipt.runtimeProtocol !== 1) {
          throw new Error(`Invalid updatable asset declaration in ${name}: ${asset.file}`)
        }
        updatablePlatforms[key] = {
          target: spec.target,
          format: spec.format,
          runtimeProtocol: 1,
          file: asset.file,
          url: `https://github.com/${repository}/releases/download/${encodeURIComponent(tag)}/${asset.file}`,
          mirrors: mirrorBases.map(base => `${base}/${encodeURIComponent(tag)}/${asset.file}`),
          size: bytes.length,
          sha256: actualSha,
          osSigning: asset.osSigning,
        }
      }
    }
  }

  if (env.CAGE_REQUIRE_SDK === 'true' && !seenPlatforms.has('sdk')) {
    throw new Error('Missing SDK release receipt')
  }

  // Ensure assetsDir has no stray undeclared non-metadata files.
  const actualAssetFiles = readdirSync(assetsDir)
    .filter(name => !META_FILES.has(name) && !name.startsWith('receipt-'))
    .sort()
  const declaredFiles = [...fileEntriesByName.keys()].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0))
  if (JSON.stringify(actualAssetFiles) !== JSON.stringify(declaredFiles)) {
    throw new Error(`Release assets directory mismatch: declared=${JSON.stringify(declaredFiles)} actual=${JSON.stringify(actualAssetFiles)}`)
  }

  // 1. Normalized SHA256SUMS (UTF-8, LF, ASCII-sorted, no ./ prefix).
  const sortedEntries = declaredFiles.map(file => fileEntriesByName.get(file))
  const sha256sumsText = `${sortedEntries.map(e => `${e.sha256}  ${e.file}`).join('\n')}\n`
  const sha256sumsBytes = Buffer.from(sha256sumsText, 'utf8')

  // 2. Identity-bound release-checksums.json.
  const checksumsObj = {
    schema: 1,
    repository,
    tag,
    commit,
    channel,
    releaseSeq,
    publishedAt,
    sha256sumsSha256: sha256Hex(sha256sumsBytes),
    files: sortedEntries,
  }
  const checksumsText = `${JSON.stringify(checksumsObj, null, 2)}\n`
  const checksumsBytes = Buffer.from(checksumsText, 'utf8')

  // 3. Optional Ed25519 signature over raw release-checksums.json bytes (SHA256SUMS.sig).
  let sha256sumsSigText = null
  if (signingKey) {
    const sigObj = {
      schema: 1,
      keyId: signingKey.keyId,
      target: 'release-checksums.json',
      payloadSha256: sha256Hex(checksumsBytes),
      signature: sign(null, checksumsBytes, signingKey.privateKey).toString('base64'),
    }
    sha256sumsSigText = `${JSON.stringify(sigObj, null, 2)}\n`
  }

  // 4. Schema v1 release manifest (`release.json` ONLY for stable; `release-prerelease.json` for prerelease).
  let manifestFileName = null
  let manifestText = null
  if (Object.keys(updatablePlatforms).length > 0 && signingKey) {
    const notesRaw = String(env.CAGE_RELEASE_NOTES ?? `Cage ${version}`).replace(/\r\n/g, '\n').trim()
    const payloadObj = {
      schema: 1,
      channel,
      releaseSeq,
      version,
      publishedAt,
      expiresAt,
      minimumVersion,
      notes: notesRaw || `Cage ${version}`,
      releaseUrl: `https://github.com/${repository}/releases/tag/${encodeURIComponent(tag)}`,
      platforms: Object.fromEntries(
        Object.keys(updatablePlatforms).sort().map(k => [k, updatablePlatforms[k]]),
      ),
    }
    const payloadBytes = Buffer.from(JSON.stringify(payloadObj), 'utf8')
    const envelopeObj = {
      schema: 1,
      keyId: signingKey.keyId,
      payload: payloadBytes.toString('base64'),
      signature: sign(null, payloadBytes, signingKey.privateKey).toString('base64'),
    }
    manifestText = `${JSON.stringify(envelopeObj)}\n`
    if (Buffer.byteLength(manifestText, 'utf8') > MAX_ENVELOPE_BYTES) {
      throw new Error(`Signed release manifest exceeds ${MAX_ENVELOPE_BYTES} byte limit`)
    }
    manifestFileName = channel === 'stable' ? 'release.json' : 'release-prerelease.json'
  } else if (Object.keys(updatablePlatforms).length > 0 && channel === 'stable') {
    throw new Error('Stable release with updatable platforms requires Ed25519 signing credentials')
  }

  return {
    channel,
    version,
    tag,
    releaseSeq,
    sha256sumsText,
    checksumsText,
    sha256sumsSigText,
    manifestFileName,
    manifestText,
  }
}

/**
 * Verify a raw Schema v1 release.json envelope strictly matching Rust `maintenance::update` rules.
 */
export function verifyReleaseEnvelope(envelopeInput, updateConfig, { expectedChannel = 'stable', nowMs = Date.now(), minReleaseSeq = 0 } = {}) {
  const rawBytes = Buffer.isBuffer(envelopeInput) ? envelopeInput : Buffer.from(envelopeInput, 'utf8')
  if (rawBytes.length === 0 || rawBytes.length > MAX_ENVELOPE_BYTES) {
    throw new Error('Envelope size out of bounds')
  }
  const envelope = JSON.parse(rawBytes.toString('utf8'))
  const allowedEnvelopeKeys = ['schema', 'keyId', 'payload', 'signature']
  const envelopeKeys = Object.keys(envelope)
  if (envelopeKeys.length !== allowedEnvelopeKeys.length || !allowedEnvelopeKeys.every(k => Object.hasOwn(envelope, k))) {
    throw new Error('Envelope contains unknown or missing fields')
  }
  if (envelope.schema !== 1) throw new Error(`Unsupported envelope schema: ${envelope.schema}`)
  if (typeof envelope.keyId !== 'string' || !envelope.keyId) throw new Error('Missing envelope keyId')

  const keyEntry = updateConfig.publicKeys.find(k => k.id === envelope.keyId)
  if (!keyEntry || (keyEntry.status !== 'active' && keyEntry.status !== 'retiring')) {
    throw new Error(`Untrusted or unknown keyId: ${envelope.keyId}`)
  }
  const pubRaw = Buffer.from(keyEntry.publicKey, 'base64')
  if (pubRaw.length !== 32) throw new Error('Invalid Ed25519 public key length')
  // Wrap 32-byte raw Ed25519 public key into SPKI DER header.
  const spkiPrefix = Buffer.from('302a300506032b6570032100', 'hex')
  const pubKey = createPublicKey({ key: Buffer.concat([spkiPrefix, pubRaw]), format: 'der', type: 'spki' })

  const payloadBytes = Buffer.from(envelope.payload, 'base64')
  const sigBytes = Buffer.from(envelope.signature, 'base64')
  if (sigBytes.length !== 64 || !verify(null, payloadBytes, pubKey, sigBytes)) {
    throw new Error('Ed25519 signature verification failed')
  }

  const payload = JSON.parse(payloadBytes.toString('utf8'))
  const allowedPayloadKeys = ['schema', 'channel', 'releaseSeq', 'version', 'publishedAt', 'expiresAt', 'minimumVersion', 'notes', 'releaseUrl', 'platforms']
  const payloadKeys = Object.keys(payload)
  if (payloadKeys.length !== allowedPayloadKeys.length || !allowedPayloadKeys.every(k => Object.hasOwn(payload, k))) {
    throw new Error('Payload contains unknown or missing fields')
  }
  if (payload.schema !== 1) throw new Error(`Unsupported payload schema: ${payload.schema}`)
  if (payload.channel !== expectedChannel) throw new Error(`Unexpected channel: ${payload.channel}`)
  if (!Number.isSafeInteger(payload.releaseSeq) || payload.releaseSeq < 1) throw new Error('Invalid releaseSeq')
  if (payload.releaseSeq < minReleaseSeq) throw new Error('Replay or rollback detected: releaseSeq decreased')

  const parsedVersion = parseStrictSemver(payload.version)
  if (!parsedVersion) throw new Error(`Invalid payload version: ${payload.version}`)
  if (payload.channel === 'stable' && parsedVersion.prerelease) {
    throw new Error('Stable channel payload must not contain prerelease version')
  }
  const parsedMin = parseStrictSemver(payload.minimumVersion)
  if (!parsedMin || compareSemver(parsedMin, parsedVersion) > 0) {
    throw new Error(`Invalid minimumVersion: ${payload.minimumVersion}`)
  }
  const pubMs = parseIsoUtc(payload.publishedAt, 'publishedAt')
  const expMs = parseIsoUtc(payload.expiresAt, 'expiresAt')
  if (expMs <= pubMs) throw new Error('expiresAt must be after publishedAt')
  if (nowMs >= expMs) throw new Error('Manifest has expired')

  return { envelope, payload, payloadBytes }
}

// CLI: node scripts/release/manifest.mjs <assetsDir> <receiptsDir> <outputDir>
if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const [assetsDir, receiptsDir, outputDir] = process.argv.slice(2).map(p => resolve(p))
  if (!assetsDir || !receiptsDir || !outputDir) {
    console.error('Usage: node scripts/release/manifest.mjs <assetsDir> <receiptsDir> <outputDir>')
    process.exit(1)
  }
  const result = buildReleaseArtifacts(process.env, assetsDir, receiptsDir)
  mkdirSync(outputDir, { recursive: true })
  writeFileSync(join(outputDir, 'SHA256SUMS'), result.sha256sumsText, 'utf8')
  writeFileSync(join(outputDir, 'release-checksums.json'), result.checksumsText, 'utf8')
  if (result.sha256sumsSigText) {
    writeFileSync(join(outputDir, 'SHA256SUMS.sig'), result.sha256sumsSigText, 'utf8')
  }
  if (result.manifestFileName && result.manifestText) {
    writeFileSync(join(outputDir, result.manifestFileName), result.manifestText, 'utf8')
  }
  console.log(
    `Generated release metadata in ${outputDir}: channel=${result.channel} version=${result.version} seq=${result.releaseSeq}` +
    (result.manifestFileName ? ` manifest=${result.manifestFileName}` : ' manifest=none'),
  )
}
