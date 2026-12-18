// Policy-driven, fail-closed OS signing configuration across Windows, macOS, and OpenWrt.
import { readFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')

const OS_SIGNING_RANK = {
  'windows-x86_64': { none: 0, authenticode: 1 },
  'macos-aarch64': { 'ad-hoc': 0, 'developer-id': 1, 'developer-id-notarized': 2 },
  'openwrt-x86_64': { none: 0, 'apk-signed': 1 },
  'openwrt-aarch64': { none: 0, 'apk-signed': 1 },
}

export function loadSigningPolicy(root = REPO_ROOT) {
  return JSON.parse(readFileSync(join(root, 'release/signing-policy.json'), 'utf8'))
}

export function assertMinimumSigning(platform, actual, channel = 'dry-run', policy = loadSigningPolicy()) {
  const ranks = OS_SIGNING_RANK[platform]
  if (!ranks) throw new Error(`Unknown signing platform: ${platform}`)
  const channelCfg = policy.channels?.[channel]
  if (!channelCfg) throw new Error(`Unknown signing channel: ${channel}`)
  const minimum = channelCfg.minimumOsSigning?.[platform]
  if (!minimum) return actual
  if (!(actual in ranks) || !(minimum in ranks)) {
    throw new Error(`Invalid signing level for ${platform}: actual=${actual}, minimum=${minimum}`)
  }
  if (ranks[actual] < ranks[minimum]) {
    throw new Error(`${platform} signing level '${actual}' does not satisfy channel '${channel}' minimum '${minimum}'`)
  }
  return actual
}

export function resolveWindowsSigning(env, { channel = 'dry-run', policy = loadSigningPolicy(), preview = false } = {}) {
  if (preview) return { provider: 'none', osSigning: 'none' }
  const explicitProvider = (env.WINDOWS_SIGN_PROVIDER ?? '').trim()
  const pfxBase64 = (env.WINDOWS_SIGN_PFX_BASE64 ?? '').trim()
  const pfxPassword = (env.WINDOWS_SIGN_PFX_PASSWORD ?? '').trim()
  const localSignTool = (env.CAGE_SIGNTOOL ?? '').trim()
  const localCertSha1 = (env.CAGE_SIGN_CERT_SHA1 ?? '').trim()
  const hsmCommand = (env.WINDOWS_SIGN_HSM_COMMAND ?? '').trim()
  const timestampUrl = (env.WINDOWS_TIMESTAMP_URL ?? 'http://timestamp.digicert.com').trim()

  if (Boolean(pfxBase64) !== Boolean(pfxPassword)) {
    throw new Error('Configure both WINDOWS_SIGN_PFX_BASE64 and WINDOWS_SIGN_PFX_PASSWORD, or neither')
  }
  if (Boolean(localSignTool) !== Boolean(localCertSha1)) {
    throw new Error('Configure both CAGE_SIGNTOOL and CAGE_SIGN_CERT_SHA1, or neither')
  }
  if (explicitProvider && !['pfx', 'local-store', 'hsm'].includes(explicitProvider)) {
    throw new Error(`Unsupported WINDOWS_SIGN_PROVIDER: ${explicitProvider}`)
  }

  let provider = explicitProvider
  if (!provider) {
    if (hsmCommand) provider = 'hsm'
    else if (pfxBase64) provider = 'pfx'
    else if (localSignTool) provider = 'local-store'
    else provider = 'none'
  }

  if (provider === 'pfx' && !pfxBase64) {
    throw new Error('WINDOWS_SIGN_PROVIDER=pfx requires WINDOWS_SIGN_PFX_BASE64 and WINDOWS_SIGN_PFX_PASSWORD')
  }
  if (provider === 'local-store' && !localSignTool) {
    throw new Error('WINDOWS_SIGN_PROVIDER=local-store requires CAGE_SIGNTOOL and CAGE_SIGN_CERT_SHA1')
  }
  if (provider === 'hsm' && !hsmCommand) {
    throw new Error('WINDOWS_SIGN_PROVIDER=hsm requires WINDOWS_SIGN_HSM_COMMAND')
  }

  const osSigning = provider === 'none' ? 'none' : 'authenticode'
  assertMinimumSigning('windows-x86_64', osSigning, channel, policy)
  return {
    provider,
    osSigning,
    timestampUrl,
    ...(provider === 'pfx' ? { pfxBase64, pfxPassword } : {}),
    ...(provider === 'local-store' ? { signTool: localSignTool, certSha1: localCertSha1 } : {}),
    ...(provider === 'hsm' ? { hsmCommand } : {}),
  }
}

export function resolveMacosSigning(env, { channel = 'dry-run', policy = loadSigningPolicy(), appOnly = false, includeNetworkExtension = true } = {}) {
  if (appOnly) return { mode: 'ad-hoc', osSigning: 'ad-hoc', notarize: false, profiles: {} }

  const devIdVars = {
    p12Base64: (env.APPLE_DEVELOPER_ID_P12_BASE64 ?? '').trim(),
    p12Password: (env.APPLE_DEVELOPER_ID_P12_PASSWORD ?? '').trim(),
    identity: (env.APPLE_SIGNING_IDENTITY ?? '').trim(),
    teamId: (env.APPLE_TEAM_ID ?? '').trim(),
  }
  const devIdCount = Object.values(devIdVars).filter(Boolean).length
  if (devIdCount > 0 && devIdCount < 4) {
    throw new Error('Configure all four APPLE_DEVELOPER_ID_P12_BASE64, APPLE_DEVELOPER_ID_P12_PASSWORD, APPLE_SIGNING_IDENTITY, and APPLE_TEAM_ID, or none')
  }
  if (devIdCount === 4) {
    if (devIdVars.identity === '-') throw new Error('APPLE_SIGNING_IDENTITY must not be ad-hoc "-" when P12 is configured')
    if (!/^[A-Z0-9]{10}$/.test(devIdVars.teamId)) throw new Error('APPLE_TEAM_ID must be a 10-character uppercase alphanumeric Apple Team ID')
  }

  const notaryVars = {
    keyBase64: (env.APPLE_NOTARY_KEY_BASE64 ?? '').trim(),
    keyId: (env.APPLE_NOTARY_KEY_ID ?? '').trim(),
    issuerId: (env.APPLE_NOTARY_ISSUER_ID ?? '').trim(),
  }
  const notaryCount = Object.values(notaryVars).filter(Boolean).length
  if (notaryCount > 0 && notaryCount < 3) {
    throw new Error('Configure all three APPLE_NOTARY_KEY_BASE64, APPLE_NOTARY_KEY_ID, and APPLE_NOTARY_ISSUER_ID, or none')
  }
  if (notaryCount === 3 && devIdCount === 0) {
    throw new Error('Apple notarization credentials require Developer ID signing credentials')
  }

  const profiles = {
    host: (env.MACOS_HOST_PROFILE_BASE64 ?? '').trim(),
    extension: (env.MACOS_EXTENSION_PROFILE_BASE64 ?? '').trim(),
    widget: (env.MACOS_WIDGET_PROFILE_BASE64 ?? '').trim(),
  }
  const hasAnyProfile = Object.values(profiles).some(Boolean)
  if (hasAnyProfile && devIdCount === 0) {
    throw new Error('macOS distribution profiles require Developer ID signing credentials')
  }
  if (devIdCount === 4) {
    const missing = []
    if (!profiles.host) missing.push('MACOS_HOST_PROFILE_BASE64')
    if (includeNetworkExtension && !profiles.extension) missing.push('MACOS_EXTENSION_PROFILE_BASE64')
    if (!profiles.widget) missing.push('MACOS_WIDGET_PROFILE_BASE64')
    if (missing.length > 0) {
      throw new Error(`Developer ID distribution is missing provisioning profiles: ${missing.join(', ')}`)
    }
  }

  const osSigning = devIdCount === 0
    ? 'ad-hoc'
    : notaryCount === 3
      ? 'developer-id-notarized'
      : 'developer-id'
  assertMinimumSigning('macos-aarch64', osSigning, channel, policy)

  return {
    mode: devIdCount === 0 ? 'ad-hoc' : 'developer-id',
    osSigning,
    notarize: notaryCount === 3,
    ...(devIdCount === 4 ? { developerId: devIdVars, profiles } : { profiles: {} }),
    ...(notaryCount === 3 ? { notary: notaryVars } : {}),
  }
}

export function resolveOpenWrtSigning(env, { platform = 'openwrt-aarch64', channel = 'dry-run', policy = loadSigningPolicy() } = {}) {
  const signKey = (env.OPENWRT_APK_SIGN_KEY ?? '').trim()
  const publicKey = (env.OPENWRT_APK_PUBLIC_KEY ?? '').trim()
  if (Boolean(signKey) !== Boolean(publicKey)) {
    throw new Error('Configure both OPENWRT_APK_SIGN_KEY and OPENWRT_APK_PUBLIC_KEY, or neither')
  }
  const osSigning = signKey ? 'apk-signed' : 'none'
  assertMinimumSigning(platform, osSigning, channel, policy)
  return { osSigning, ...(signKey ? { signKey, publicKey } : {}) }
}
