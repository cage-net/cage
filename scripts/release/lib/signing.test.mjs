import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  resolveMacosSigning,
  resolveOpenWrtSigning,
  resolveWindowsSigning,
} from './signing.mjs'

const strictPolicy = {
  schema: 1,
  channels: {
    stable: {
      requireActiveUpdateKey: true,
      minimumOsSigning: {
        'windows-x86_64': 'authenticode',
        'macos-aarch64': 'developer-id-notarized',
        'openwrt-aarch64': 'apk-signed',
      },
    },
    'dry-run': {
      requireActiveUpdateKey: false,
      minimumOsSigning: {
        'windows-x86_64': 'none',
        'macos-aarch64': 'ad-hoc',
        'openwrt-aarch64': 'none',
      },
    },
  },
}

test('Windows signing degrades cleanly when policy allows none and fails closed on partial or policy violation', () => {
  assert.equal(resolveWindowsSigning({}, { channel: 'dry-run', policy: strictPolicy }).osSigning, 'none')
  assert.throws(() => resolveWindowsSigning({}, { channel: 'stable', policy: strictPolicy }), /minimum 'authenticode'/)
  assert.throws(() => resolveWindowsSigning({ WINDOWS_SIGN_PFX_BASE64: 'abc' }, { channel: 'dry-run', policy: strictPolicy }), /Configure both/)
  assert.throws(() => resolveWindowsSigning({ WINDOWS_SIGN_PROVIDER: 'hsm' }, { channel: 'dry-run', policy: strictPolicy }), /WINDOWS_SIGN_HSM_COMMAND/)
  assert.equal(resolveWindowsSigning({
    WINDOWS_SIGN_PFX_BASE64: 'abc',
    WINDOWS_SIGN_PFX_PASSWORD: 'secret',
  }, { channel: 'stable', policy: strictPolicy }).osSigning, 'authenticode')
  assert.equal(resolveWindowsSigning({
    WINDOWS_SIGN_PROVIDER: 'hsm',
    WINDOWS_SIGN_HSM_COMMAND: 'trusted-sign',
  }, { channel: 'stable', policy: strictPolicy }).provider, 'hsm')
  assert.equal(resolveWindowsSigning({ WINDOWS_SIGN_PFX_BASE64: 'partial' }, { preview: true }).osSigning, 'none')
})

test('macOS signing enforces complete credential groups, profiles, and notarization policy', () => {
  assert.equal(resolveMacosSigning({}, { channel: 'dry-run', policy: strictPolicy }).osSigning, 'ad-hoc')
  assert.throws(() => resolveMacosSigning({}, { channel: 'stable', policy: strictPolicy }), /minimum 'developer-id-notarized'/)
  assert.throws(() => resolveMacosSigning({ APPLE_SIGNING_IDENTITY: 'Developer ID' }, { channel: 'dry-run', policy: strictPolicy }), /Configure all four/)
  const devId = {
    APPLE_DEVELOPER_ID_P12_BASE64: 'p12',
    APPLE_DEVELOPER_ID_P12_PASSWORD: 'pw',
    APPLE_SIGNING_IDENTITY: 'Developer ID Application: Example',
    APPLE_TEAM_ID: 'ABCDE12345',
  }
  assert.throws(() => resolveMacosSigning(devId, { channel: 'dry-run', policy: strictPolicy }), /MACOS_HOST_PROFILE_BASE64/)
  const withoutExtensionProfile = {
    ...devId,
    MACOS_HOST_PROFILE_BASE64: 'p1',
    MACOS_WIDGET_PROFILE_BASE64: 'p3',
  }
  assert.throws(() => resolveMacosSigning(withoutExtensionProfile, { policy: strictPolicy }), /MACOS_EXTENSION_PROFILE_BASE64/)
  assert.equal(resolveMacosSigning(withoutExtensionProfile, { policy: strictPolicy, includeNetworkExtension: false }).osSigning, 'developer-id')
  const withProfiles = {
    ...devId,
    MACOS_HOST_PROFILE_BASE64: 'p1',
    MACOS_EXTENSION_PROFILE_BASE64: 'p2',
    MACOS_WIDGET_PROFILE_BASE64: 'p3',
  }
  assert.equal(resolveMacosSigning(withProfiles, { channel: 'dry-run', policy: strictPolicy }).osSigning, 'developer-id')
  assert.throws(() => resolveMacosSigning(withProfiles, { channel: 'stable', policy: strictPolicy }), /minimum 'developer-id-notarized'/)
  const notarized = {
    ...withProfiles,
    APPLE_NOTARY_KEY_BASE64: 'k',
    APPLE_NOTARY_KEY_ID: 'kid',
    APPLE_NOTARY_ISSUER_ID: 'iss',
  }
  assert.equal(resolveMacosSigning(notarized, { channel: 'stable', policy: strictPolicy }).osSigning, 'developer-id-notarized')
})

test('OpenWrt signing requires paired private and public keys and honors channel minimum', () => {
  assert.equal(resolveOpenWrtSigning({}, { channel: 'dry-run', policy: strictPolicy }).osSigning, 'none')
  assert.throws(() => resolveOpenWrtSigning({}, { channel: 'stable', policy: strictPolicy }), /minimum 'apk-signed'/)
  assert.throws(() => resolveOpenWrtSigning({ OPENWRT_APK_SIGN_KEY: 'priv' }, { channel: 'dry-run', policy: strictPolicy }), /Configure both/)
  assert.equal(resolveOpenWrtSigning({
    OPENWRT_APK_SIGN_KEY: 'priv',
    OPENWRT_APK_PUBLIC_KEY: 'pub',
  }, { channel: 'stable', policy: strictPolicy }).osSigning, 'apk-signed')
})
