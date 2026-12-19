// Stage 2 (zero compilation / isolated credentials): Verify macOS staging archive,
// read entitlements strictly from trusted repo checkout, sign inside-out (Developer ID
// with distribution profiles + optional notarization, or ad-hoc per signing-policy.json),
// re-extract and verify final tarball, and write receipt-macos-aarch64.json.
// Use --network-extension include (default), exclude, or both on the same staging archive.
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash, randomBytes } from 'node:crypto'
import { chmodSync, copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { resolveMacosSigning } from './lib/signing.mjs'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const args = process.argv.slice(2)
const value = (flag) => args.includes(flag) ? args[args.indexOf(flag) + 1] : undefined
const channel = value('--channel') ?? process.env.CAGE_RELEASE_CHANNEL ?? 'dry-run'
const stagingDir = resolve(value('--staging') ?? join(root, 'build/staging/macos-aarch64'))
const outputDir = resolve(value('--output') ?? join(root, 'build/artifacts/macos-aarch64'))
const systemExtensionsDir = 'Contents/Library/SystemExtensions'
const extensionPath = join(systemExtensionsDir, 'rs.cage.desktop.network-extension.systemextension')
const networkExtension = args.includes('--network-extension') ? value('--network-extension') : 'include'
if (!['include', 'exclude', 'both'].includes(networkExtension)) {
  throw new Error('--network-extension must be include, exclude, or both')
}
const includeNetworkExtension = networkExtension !== 'exclude'

// Optional universal link host injected at build/sign time via CAGE_APP_LINK_HOST.
const rawAppLinkHost = (process.env.CAGE_APP_LINK_HOST ?? '').trim()
if (rawAppLinkHost && !/^[a-z0-9-]+(?:\.[a-z0-9-]+)+$/.test(rawAppLinkHost)) {
  throw new Error(`Invalid CAGE_APP_LINK_HOST: ${rawAppLinkHost}`)
}
const appLinkDomain = rawAppLinkHost ? `applinks:${rawAppLinkHost}` : null

if (process.platform !== 'darwin' || process.arch !== 'arm64') {
  throw new Error('macOS Stage 2 signing/assembly must run on Apple silicon')
}

function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

function runChecked(program, argv, extraEnv = {}) {
  const result = spawnSync(program, argv, { stdio: 'inherit', env: { ...process.env, ...extraEnv } })
  if (result.status !== 0) throw new Error(`${program} failed (${result.status})`)
}

function assertNoLinks(dir) {
  let count = 0
  let totalBytes = 0
  function visit(current) {
    for (const name of readdirSync(current)) {
      const full = join(current, name)
      const stat = lstatSync(full)
      count++
      if (count > 20_000) throw new Error('Application bundle exceeds maximum file entry limit')
      if (stat.isDirectory()) visit(full)
      else if (stat.isFile()) {
        totalBytes += stat.size
        if (totalBytes > 2 * 1024 * 1024 * 1024) throw new Error('Application bundle exceeds size limit')
      } else {
        throw new Error(`Application bundle contains forbidden link or special file: ${full}`)
      }
    }
  }
  visit(dir)
}

function readPlistJson(plistPath) {
  const raw = execFileSync('/usr/bin/plutil', ['-convert', 'json', '-o', '-', plistPath], { encoding: 'utf8' })
  return JSON.parse(raw)
}

function readSignedEntitlements(bundle) {
  const xml = execFileSync('/usr/bin/codesign', ['-d', '--entitlements', ':-', bundle], { stdio: ['ignore', 'pipe', 'pipe'] })
  const json = execFileSync('/usr/bin/plutil', ['-convert', 'json', '-o', '-', '-'], { input: xml })
  return JSON.parse(json)
}

function writePlistXml(plistPath, obj) {
  const tempJson = `${plistPath}.json`
  writeFileSync(tempJson, JSON.stringify(obj), 'utf8')
  try {
    runChecked('/usr/bin/plutil', ['-convert', 'xml1', '-o', plistPath, tempJson])
  } finally {
    rmSync(tempJson, { force: true })
  }
}

function validateAndDecodeProfile(base64, expectedAppId, expectedTeamId, outProfilePath, workDir) {
  writeFileSync(outProfilePath, Buffer.from(base64, 'base64'))
  const decodedPlist = join(workDir, `decoded-${randomBytes(6).toString('hex')}.plist`)
  runChecked('/usr/bin/security', ['cms', '-D', '-i', outProfilePath, '-o', decodedPlist])
  try {
    const profile = readPlistJson(decodedPlist)
    const exp = profile.ExpirationDate ? Date.parse(profile.ExpirationDate) : NaN
    if (!Number.isFinite(exp) || exp <= Date.now()) {
      throw new Error(`macOS provisioning profile is expired for ${expectedAppId}`)
    }
    const appId = profile.Entitlements?.['com.apple.application-identifier']
    if (appId !== `${expectedTeamId}.${expectedAppId}`) {
      throw new Error(`Provisioning profile application-identifier mismatch: expected ${expectedTeamId}.${expectedAppId}, got ${appId}`)
    }
    return profile
  } finally {
    rmSync(decodedPlist, { force: true })
  }
}

const receiptPath = join(stagingDir, 'staging-receipt.json')
if (!existsSync(receiptPath)) throw new Error(`Missing macOS staging receipt: ${receiptPath}`)
const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'))
if (receipt.schema !== 1 || receipt.stage !== 'build' || receipt.platform !== 'macos-aarch64' || receipt.runtimeProtocol !== 1) {
  throw new Error('Invalid macOS staging receipt')
}
if (process.env.GITHUB_SHA && receipt.commit && receipt.commit !== process.env.GITHUB_SHA) {
  throw new Error(`Staging receipt commit mismatch: expected ${process.env.GITHUB_SHA}, got ${receipt.commit}`)
}
for (const entry of receipt.files) {
  const full = join(stagingDir, entry.path)
  if (sha256File(full) !== entry.sha256) throw new Error(`Staging SHA-256 mismatch: ${entry.path}`)
}

const signing = resolveMacosSigning(process.env, { channel, includeNetworkExtension })
console.log(`macOS Stage 2: channel=${channel} mode=${signing.mode} osSigning=${signing.osSigning}`)

// Trusted entitlements ALWAYS come from this repository checkout, never from Stage 1 staging.
const trustedHostEntitlements = join(root, 'apps/desktop/src-tauri/host.entitlements')
const trustedExtEntitlements = join(root, 'apps/macos/extension/extension.entitlements')
const trustedWidgetEntitlements = join(root, 'apps/macos/widget/widget.entitlements')

const workDir = mkdtempSync(join(tmpdir(), 'cage-sign-mac-'))
let tempKeychain = null
let previousSearchList = null

try {
  const extractDir = join(workDir, 'extracted')
  mkdirSync(extractDir, { recursive: true })
  runChecked('/usr/bin/tar', ['-xz', '--no-same-owner', '-f', join(stagingDir, 'Cage.app.tar.gz'), '-C', extractDir])
  const entries = readdirSync(extractDir)
  if (entries.length !== 1 || entries[0] !== 'Cage.app') {
    throw new Error(`Staging archive must contain exactly Cage.app, found: ${entries.join(', ')}`)
  }
  const app = join(extractDir, 'Cage.app')
  assertNoLinks(app)

  const infoPlist = readPlistJson(join(app, 'Contents/Info.plist'))
  if (infoPlist.CFBundleIdentifier !== 'rs.cage.desktop') {
    throw new Error(`Unexpected macOS CFBundleIdentifier: ${infoPlist.CFBundleIdentifier}`)
  }

  const extBundle = join(app, extensionPath)
  const widgetBundle = join(app, 'Contents/PlugIns/CageWidget.appex')
  const updaterBundle = join(app, 'Contents/Library/Helpers/Cage Updater.app')
  const cliBinary = join(workDir, 'cage')
  copyFileSync(join(stagingDir, 'cage'), cliBinary)
  chmodSync(cliBinary, 0o755)

  const hostEntitlements = readPlistJson(trustedHostEntitlements)
  let signIdentity = '-'
  let signBaseArgs = ['--force', '--sign', '-', '--timestamp=none']

  if (signing.mode === 'developer-id') {
    const keychainPassword = randomBytes(24).toString('hex')
    tempKeychain = join(workDir, 'signing.keychain-db')
    const p12Path = join(workDir, 'dev-id.p12')
    writeFileSync(p12Path, Buffer.from(signing.developerId.p12Base64, 'base64'))

    previousSearchList = execFileSync('/usr/bin/security', ['list-keychains', '-d', 'user'], { encoding: 'utf8' })
      .split('\n').map(l => l.trim().replace(/^"|"$/g, '')).filter(Boolean)

    runChecked('/usr/bin/security', ['create-keychain', '-p', keychainPassword, tempKeychain])
    runChecked('/usr/bin/security', ['set-keychain-settings', '-lut', '21600', tempKeychain])
    runChecked('/usr/bin/security', ['unlock-keychain', '-p', keychainPassword, tempKeychain])
    runChecked('/usr/bin/security', ['import', p12Path, '-P', signing.developerId.p12Password, '-A', '-t', 'cert', '-f', 'pkcs12', '-k', tempKeychain])
    rmSync(p12Path, { force: true })
    runChecked('/usr/bin/security', ['set-key-partition-list', '-S', 'apple-tool:,apple:', '-s', '-k', keychainPassword, tempKeychain])
    runChecked('/usr/bin/security', ['list-keychains', '-d', 'user', '-s', tempKeychain, ...previousSearchList])

    // Validate and embed per-component provisioning profiles before signing.
    const teamId = signing.developerId.teamId
    if (includeNetworkExtension) {
      validateAndDecodeProfile(signing.profiles.extension, 'rs.cage.desktop.network-extension', teamId, join(extBundle, 'Contents/embedded.provisionprofile'), workDir)
    }
    validateAndDecodeProfile(signing.profiles.widget, 'rs.cage.desktop.widget', teamId, join(widgetBundle, 'Contents/embedded.provisionprofile'), workDir)
    validateAndDecodeProfile(signing.profiles.host, 'rs.cage.desktop', teamId, join(app, 'Contents/embedded.provisionprofile'), workDir)

    // Inject structured application-identifier and optional universal link domain into host entitlements.
    hostEntitlements['com.apple.application-identifier'] = `${teamId}.rs.cage.desktop`
    if (appLinkDomain) {
      hostEntitlements['com.apple.developer.associated-domains'] = [appLinkDomain]
    } else {
      delete hostEntitlements['com.apple.developer.associated-domains']
    }

    signIdentity = signing.developerId.identity
    signBaseArgs = ['--force', '--options', 'runtime', '--timestamp', '--keychain', tempKeychain, '--sign', signIdentity]
  }

  // Sign shared components once before assembling the desktop variants.
  runChecked('/usr/bin/codesign', [...signBaseArgs, '--entitlements', trustedWidgetEntitlements, widgetBundle])
  runChecked('/usr/bin/codesign', [...signBaseArgs, updaterBundle])
  runChecked('/usr/bin/codesign', [...signBaseArgs, '--identifier', 'rs.cage.cli', cliBinary])
  runChecked('/usr/bin/codesign', ['--verify', '--strict', '--verbose=2', cliBinary])

  const variants = []
  if (includeNetworkExtension) {
    variants.push({ app, file: 'cage-macos-aarch64-app.tar.gz', includesExtension: true })
  }
  if (networkExtension !== 'include') {
    const appWithoutExtension = networkExtension === 'both' ? join(workDir, 'without-extension', 'Cage.app') : app
    if (networkExtension === 'both') {
      runChecked('/usr/bin/ditto', [app, appWithoutExtension])
    }
    rmSync(join(appWithoutExtension, systemExtensionsDir), { recursive: true })
    variants.push({
      app: appWithoutExtension,
      file: 'cage-macos-aarch64-app-no-extension.tar.gz',
      includesExtension: false,
    })
  }

  let notaryKeyPath
  if (signing.notarize) {
    notaryKeyPath = join(workDir, `AuthKey_${signing.notary.keyId}.p8`)
    writeFileSync(notaryKeyPath, Buffer.from(signing.notary.keyBase64, 'base64'), { mode: 0o600 })
  }

  function notarize(path, zipName, isApp) {
    const zip = join(workDir, zipName)
    runChecked('/usr/bin/ditto', ['-c', '-k', ...(isApp ? ['--keepParent'] : []), path, zip])
    runChecked('/usr/bin/xcrun', [
      'notarytool', 'submit', zip,
      '--key', notaryKeyPath,
      '--key-id', signing.notary.keyId,
      '--issuer', signing.notary.issuerId,
      '--wait',
    ])
    if (isApp) {
      runChecked('/usr/bin/xcrun', ['stapler', 'staple', path])
      runChecked('/usr/sbin/spctl', ['--assess', '--type', 'execute', '--verbose=2', path])
    }
  }

  const extensionEntitlementKeys = [
    'com.apple.developer.networking.networkextension',
    'com.apple.developer.system-extension.install',
  ]
  const artifacts = join(workDir, 'artifacts')
  mkdirSync(artifacts)
  for (const variant of variants) {
    const entitlements = { ...hostEntitlements }
    if (variant.includesExtension) {
      runChecked('/usr/bin/codesign', [...signBaseArgs, '--entitlements', trustedExtEntitlements, extBundle])
    } else {
      for (const key of extensionEntitlementKeys) delete entitlements[key]
    }
    const entitlementsPath = join(workDir, 'host.entitlements')
    writePlistXml(entitlementsPath, entitlements)
    runChecked('/usr/bin/codesign', [...signBaseArgs, '--entitlements', entitlementsPath, variant.app])
    runChecked('/usr/bin/codesign', ['--verify', '--deep', '--strict', '--verbose=2', variant.app])
    if (notaryKeyPath) notarize(variant.app, `${variant.file}.zip`, true)

    const appTarPath = join(artifacts, variant.file)
    runChecked('/usr/bin/tar', ['--no-mac-metadata', '-czf', appTarPath, '-C', dirname(variant.app), 'Cage.app'])
    const verifyDir = mkdtempSync(join(workDir, 'verify-'))
    runChecked('/usr/bin/tar', ['-xz', '--no-same-owner', '-f', appTarPath, '-C', verifyDir])
    const verifiedApp = join(verifyDir, 'Cage.app')
    assertNoLinks(verifiedApp)
    runChecked('/usr/bin/codesign', ['--verify', '--deep', '--strict', verifiedApp])

    const expectedPath = variant.includesExtension ? extensionPath : systemExtensionsDir
    if (existsSync(join(verifiedApp, expectedPath)) !== variant.includesExtension) {
      throw new Error(`Unexpected Network Extension bundle in ${variant.file}`)
    }
    const verifiedEntitlements = readSignedEntitlements(verifiedApp)
    for (const key of extensionEntitlementKeys) {
      if (Object.hasOwn(verifiedEntitlements, key) !== variant.includesExtension) {
        throw new Error(`Unexpected entitlement ${key} in ${variant.file}`)
      }
    }
    if (signing.mode === 'developer-id') {
      if (verifiedEntitlements['com.apple.application-identifier'] !== hostEntitlements['com.apple.application-identifier']) {
        throw new Error(`Signed host has the wrong application identifier in ${variant.file}`)
      }
      readSignedEntitlements(join(verifiedApp, 'Contents/PlugIns/CageWidget.appex'))
      if (variant.includesExtension) readSignedEntitlements(join(verifiedApp, extensionPath))
    }
    rmSync(verifyDir, { recursive: true, force: true })
  }

  if (notaryKeyPath) notarize(cliBinary, 'notary-cli.zip', false)
  const cliPkgDir = join(workDir, 'cli-package')
  mkdirSync(cliPkgDir, { recursive: true })
  copyFileSync(cliBinary, join(cliPkgDir, 'cage'))
  const cliTarName = 'cage-macos-aarch64-cli.tar.gz'
  const cliTarPath = join(artifacts, cliTarName)
  runChecked('/usr/bin/tar', ['--no-mac-metadata', '-czf', cliTarPath, '-C', cliPkgDir, '.'])

  const desktopAssets = variants.map(variant => ({
    file: variant.file,
    role: 'desktop',
    format: 'macos-app-tar-gz',
    updatable: variant.includesExtension && receipt.updatesEnabled,
  }))
  const outputAssets = [...desktopAssets, { file: cliTarName, role: 'cli', format: 'tar-gz', updatable: false }]
    .sort((a, b) => (a.file < b.file ? -1 : 1))
    .map(asset => {
      const bytes = readFileSync(join(artifacts, asset.file))
      return {
        ...asset,
        size: bytes.length,
        sha256: createHash('sha256').update(bytes).digest('hex'),
        osSigning: signing.osSigning,
      }
    })

  rmSync(outputDir, { recursive: true, force: true })
  mkdirSync(outputDir, { recursive: true })
  for (const asset of outputAssets) copyFileSync(join(artifacts, asset.file), join(outputDir, asset.file))

  const finalReceipt = {
    schema: 1,
    stage: 'sign',
    platform: 'macos-aarch64',
    target: 'aarch64-apple-darwin',
    version: receipt.version,
    runtimeProtocol: 1,
    channel,
    commit: receipt.commit,
    osSigning: signing.osSigning,
    assets: outputAssets,
  }
  writeFileSync(join(outputDir, 'receipt-macos-aarch64.json'), `${JSON.stringify(finalReceipt, null, 2)}\n`, 'utf8')
  writeFileSync(join(outputDir, 'SHA256SUMS'), `${outputAssets.map(a => `${a.sha256}  ${a.file}`).join('\n')}\n`, 'utf8')
  console.log(`macOS Stage 2 complete: ${outputDir} (osSigning=${signing.osSigning})`)
} finally {
  if (previousSearchList && previousSearchList.length > 0) {
    spawnSync('/usr/bin/security', ['list-keychains', '-d', 'user', '-s', ...previousSearchList])
  }
  if (tempKeychain) {
    spawnSync('/usr/bin/security', ['delete-keychain', tempKeychain])
  }
  rmSync(workDir, { recursive: true, force: true })
}
