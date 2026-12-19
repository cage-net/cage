// Stage 2 (zero compilation / isolated credentials): Verify Windows staging inputs against
// strict allowlist, optionally sign executables, assemble PE overlay Setup + portable CLI ZIP,
// run dual post-sign verification, and write the immutable platform release receipt.
import { execFileSync, spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { copyFileSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { verifyNetFilterMembers } from './lib/netfilter-sdk.mjs'
import { embedPayloadOverlay, parsePeBounds, verifyPayloadOverlay } from './lib/overlay.mjs'
import { resolveWindowsSigning } from './lib/signing.mjs'
import { verifyWebView2Bootstrapper } from './lib/webview2.mjs'
import { verifyWintunMembers } from './lib/wintun.mjs'

const root = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const args = process.argv.slice(2)
const value = (flag) => args.includes(flag) ? args[args.indexOf(flag) + 1] : undefined
const preview = args.includes('--preview')
const channel = value('--channel') ?? process.env.CAGE_RELEASE_CHANNEL ?? 'dry-run'
const stagingDir = resolve(value('--staging') ?? join(root, 'build/staging/windows-x86_64'))
const outputDir = resolve(value('--output') ?? join(root, 'build/artifacts/windows-x86_64'))

if (process.platform !== 'win32') throw new Error('Windows Stage 2 signing/assembly must run on Windows')

function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

function walkExactFiles(baseDir) {
  const found = []
  const seenLower = new Set()
  function visit(dir, prefix) {
    for (const name of readdirSync(dir).sort()) {
      const full = join(dir, name)
      const stat = lstatSync(full)
      if (stat.isSymbolicLink()) throw new Error(`Staging contains forbidden symlink: ${prefix}${name}`)
      const rel = prefix ? `${prefix}/${name}` : name
      const lower = rel.toLowerCase()
      if (seenLower.has(lower)) throw new Error(`Case-insensitive path collision in staging: ${rel}`)
      seenLower.add(lower)
      if (stat.isDirectory()) visit(full, rel)
      else if (stat.isFile()) found.push(rel)
      else throw new Error(`Staging contains forbidden special file: ${rel}`)
    }
  }
  visit(baseDir, '')
  return found.sort()
}

const receiptPath = join(stagingDir, 'staging-receipt.json')
if (!existsSync(receiptPath)) throw new Error(`Missing staging receipt: ${receiptPath}`)
const receipt = JSON.parse(readFileSync(receiptPath, 'utf8'))
if (receipt.schema !== 1 || receipt.stage !== 'build' || receipt.platform !== 'windows-x86_64' || receipt.runtimeProtocol !== 1) {
  throw new Error('Invalid Windows staging receipt')
}
if (process.env.GITHUB_SHA && receipt.commit && receipt.commit !== process.env.GITHUB_SHA) {
  throw new Error(`Staging receipt commit mismatch: expected ${process.env.GITHUB_SHA}, got ${receipt.commit}`)
}

// Verify staging directory contains ONLY the exact files declared in receipt + metadata files.
const actualFiles = walkExactFiles(stagingDir).filter(f => f !== 'staging-receipt.json' && f !== 'SHA256SUMS')
const expectedFiles = receipt.files.map(f => f.path).sort()
if (JSON.stringify(actualFiles) !== JSON.stringify(expectedFiles)) {
  throw new Error(`Staging file set mismatch: actual=${actualFiles.length} expected=${expectedFiles.length}`)
}
for (const entry of receipt.files) {
  if (!/^[A-Za-z0-9._/-]+$/.test(entry.path) || entry.path.includes('..') || entry.path.startsWith('/')) {
    throw new Error(`Unsafe staging file path: ${entry.path}`)
  }
  const full = join(stagingDir, entry.path)
  const actualSha = sha256File(full)
  if (actualSha !== entry.sha256) throw new Error(`Staging SHA-256 mismatch: ${entry.path}`)
}

// Validate required fixed component roles and exact allowlist structure.
const allowedRoles = new Set([
  'desktop', 'runtime', 'installer-stub',
  'vendor-wintun', 'vendor-wintun-license',
  'vendor-api', 'vendor-driver', 'vendor-license',
  'vendor-webview2', 'vc-redist',
  'geo-data', 'geo-license', 'geo-notice',
])
for (const entry of receipt.files) {
  if (!allowedRoles.has(entry.role)) throw new Error(`Unexpected staging role '${entry.role}' for ${entry.path}`)
}
const findExact = (rel) => {
  const item = receipt.files.find(f => f.path === rel)
  if (!item) throw new Error(`Required staging file missing: ${rel}`)
  return join(stagingDir, item.path)
}
const findOptional = (rel) => {
  const item = receipt.files.find(f => f.path === rel)
  return item ? join(stagingDir, item.path) : null
}

const desktopSrc = findExact('desktop.exe')
const runtimeSrc = findExact('cage.exe')
const installerStub = findExact('installer.exe')
const wintunSrc = findExact('wintun.dll')
const wintunLicenseSrc = findExact('licenses/wintun.txt')
const nfapiSrc = findOptional('nfapi.dll')
const driverSrc = findOptional('driver/cage_nf2.sys')
const licenseEntries = receipt.files.filter(f => f.role === 'vendor-license')
if (
  licenseEntries.length > 1
  || (licenseEntries.length === 1 && !['licenses/netfilter.rtf', 'licenses/netfilter.txt'].includes(licenseEntries[0].path))
) {
  throw new Error('Unexpected Windows vendor-license staging entry')
}
const licenseEntry = licenseEntries[0] ?? null
const licenseSrc = licenseEntry ? join(stagingDir, licenseEntry.path) : null
const hasNetFilter = Boolean(nfapiSrc || driverSrc || licenseSrc)
if (hasNetFilter && (!nfapiSrc || !driverSrc)) {
  throw new Error('Windows staging must include both nfapi.dll and driver/cage_nf2.sys, or neither')
}
const webviewSrc = findExact('installer/MicrosoftEdgeWebview2Setup.exe')
const vcRedistEntries = receipt.files.filter(f => f.role === 'vc-redist')
const geoDataEntries = receipt.files.filter(f => f.role === 'geo-data')
for (const entry of geoDataEntries) {
  if (!/^resources\/geo\/(geoip\.mmdb|geosite\.dat|asn\.mmdb)$/.test(entry.path)) {
    throw new Error(`Unexpected Windows geo-data staging path: ${entry.path}`)
  }
}
const geoLicenseEntries = receipt.files.filter(f => f.role === 'geo-license')
if (geoLicenseEntries.length > 1 || (geoLicenseEntries.length === 1 && geoLicenseEntries[0].path !== 'licenses/geo.txt')) {
  throw new Error('Unexpected Windows geo-license staging entry')
}
const geoNoticeEntries = receipt.files.filter(f => f.role === 'geo-notice')
if (geoNoticeEntries.length > 1 || (geoNoticeEntries.length === 1 && geoNoticeEntries[0].path !== 'licenses/geo-notice.txt')) {
  throw new Error('Unexpected Windows geo-notice staging entry')
}
if ((geoLicenseEntries.length > 0 || geoNoticeEntries.length > 0) && geoDataEntries.length === 0) {
  throw new Error('Windows staging includes GeoData license/notice without GeoData files')
}

// Stage 2 independently re-verifies all third-party vendor binaries (Wintun, optional NetFilter, WebView2, VC++ CRT).
verifyWintunMembers({ dll: wintunSrc, license: wintunLicenseSrc })
if (hasNetFilter) {
  verifyNetFilterMembers({ api: nfapiSrc, driver: driverSrc, license: licenseSrc })
}
verifyWebView2Bootstrapper(webviewSrc)
for (const dll of vcRedistEntries) {
  parsePeBounds(readFileSync(join(stagingDir, dll.path)))
}

const signing = resolveWindowsSigning(process.env, { channel, preview })
console.log(`Windows Stage 2: channel=${channel} provider=${signing.provider} osSigning=${signing.osSigning}`)

function locateSignTool() {
  if (signing.signTool) return signing.signTool
  const ps = execFileSync('powershell.exe', [
    '-NoProfile', '-NonInteractive', '-Command',
    "$tool = Get-ChildItem \"${env:ProgramFiles(x86)}\\Windows Kits\\10\\bin\\*\\x64\\signtool.exe\" | Sort-Object FullName | Select-Object -Last 1; if (-not $tool) { throw 'signtool.exe missing' }; $tool.FullName",
  ], { encoding: 'utf8', windowsHide: true }).trim()
  return ps
}

function runChecked(program, argv, extraEnv = {}) {
  const result = spawnSync(program, argv, { stdio: 'inherit', env: { ...process.env, ...extraEnv }, windowsHide: true })
  if (result.status !== 0) throw new Error(`${program} failed (${result.status})`)
}

const workDir = mkdtempSync(join(tmpdir(), 'cage-sign-win-'))
let importedThumbprint = null
let tempPfx = null
try {
  let signTool = null
  let certThumbprint = signing.certSha1 ?? null

  if (signing.provider === 'pfx') {
    signTool = locateSignTool()
    tempPfx = join(workDir, 'signing.pfx')
    writeFileSync(tempPfx, Buffer.from(signing.pfxBase64, 'base64'))
    certThumbprint = execFileSync('powershell.exe', [
      '-NoProfile', '-NonInteractive', '-Command',
      "$ErrorActionPreference = 'Stop'; " +
      "Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Security'); " +
      "$cert = @(Import-PfxCertificate -FilePath $env:CAGE_TEMP_PFX -CertStoreLocation Cert:\\CurrentUser\\My -Password (ConvertTo-SecureString $env:CAGE_TEMP_PFX_PW -AsPlainText -Force) | Where-Object HasPrivateKey); " +
      "if ($cert.Count -ne 1) { throw 'Signing PFX must contain exactly one certificate with a private key' }; " +
      "$cert[0].Thumbprint",
    ], {
      env: { ...process.env, CAGE_TEMP_PFX: tempPfx, CAGE_TEMP_PFX_PW: signing.pfxPassword },
      encoding: 'utf8',
      windowsHide: true,
    }).trim()
    importedThumbprint = certThumbprint
    rmSync(tempPfx, { force: true })
    tempPfx = null
  } else if (signing.provider === 'local-store') {
    signTool = locateSignTool()
  }

  function signExecutable(file) {
    if (signing.provider === 'none') return
    if (signing.provider === 'hsm') {
      runChecked(signing.hsmCommand, [file], { WINDOWS_TIMESTAMP_URL: signing.timestampUrl })
    } else {
      runChecked(signTool, ['sign', '/sha1', certThumbprint, '/fd', 'SHA256', '/tr', signing.timestampUrl, '/td', 'SHA256', file])
    }
    if (signing.osSigning === 'authenticode' && signTool) {
      runChecked(signTool, ['verify', '/pa', file])
    }
  }

  // Verify vendor Authenticode on Wintun, optional NetFilter driver, WebView2, and VC++ CRT DLLs.
  if (signTool) {
    runChecked(signTool, ['verify', '/pa', wintunSrc])
    if (driverSrc) runChecked(signTool, ['verify', '/pa', driverSrc])
    runChecked(signTool, ['verify', '/pa', webviewSrc])
    for (const dll of vcRedistEntries) {
      runChecked(signTool, ['verify', '/pa', join(stagingDir, dll.path)])
    }
  }

  // Copy executables into isolated working payload directory before optional signing.
  const payloadDir = join(workDir, 'payload')
  mkdirSync(payloadDir, { recursive: true })
  const payloadFiles = []
  function addPayload(source, relPath, component, shouldSign = false) {
    const dest = join(payloadDir, relPath)
    mkdirSync(dirname(dest), { recursive: true })
    copyFileSync(source, dest)
    if (shouldSign) signExecutable(dest)
    const bytes = readFileSync(dest)
    payloadFiles.push({
      path: relPath,
      component,
      size: bytes.length,
      sha256: createHash('sha256').update(bytes).digest('hex'),
    })
  }

  addPayload(desktopSrc, 'desktop.exe', 'desktop', true)
  addPayload(runtimeSrc, 'cage.exe', 'runtime', true)
  addPayload(wintunSrc, 'wintun.dll', 'resource', false)
  addPayload(wintunLicenseSrc, 'licenses/wintun.txt', 'resource', false)
  if (hasNetFilter) {
    addPayload(nfapiSrc, 'nfapi.dll', 'resource', false)
    addPayload(driverSrc, 'driver/cage_nf2.sys', 'driver', false)
    if (licenseSrc && licenseEntry) {
      addPayload(licenseSrc, licenseEntry.path, 'resource', false)
    }
  }
  for (const dll of vcRedistEntries) {
    addPayload(join(stagingDir, dll.path), basename(dll.path), 'resource', false)
  }
  addPayload(webviewSrc, 'installer/MicrosoftEdgeWebview2Setup.exe', 'resource', false)
  for (const entry of geoDataEntries) {
    addPayload(join(stagingDir, entry.path), entry.path, 'resource', false)
  }
  if (geoLicenseEntries[0]) {
    addPayload(join(stagingDir, geoLicenseEntries[0].path), 'licenses/geo.txt', 'resource', false)
  }
  if (geoNoticeEntries[0]) {
    addPayload(join(stagingDir, geoNoticeEntries[0].path), 'licenses/geo-notice.txt', 'resource', false)
  }

  const manifest = {
    schema: 1,
    version: receipt.version,
    target: 'x86_64-pc-windows-msvc',
    runtimeProtocol: 1,
    runtimeVersion: receipt.runtimeVersion,
    files: payloadFiles,
  }
  writeFileSync(join(payloadDir, 'manifest.json'), JSON.stringify(manifest, null, 2), 'utf8')

  rmSync(outputDir, { recursive: true, force: true })
  mkdirSync(outputDir, { recursive: true })

  const setupName = `cage-windows-x86_64-setup${preview ? '-preview' : ''}.exe`
  const setupPath = join(outputDir, setupName)
  embedPayloadOverlay(installerStub, payloadDir, setupPath)
  signExecutable(setupPath)

  // Post-sign verification: check strict EOF overlay integrity + optional Rust verifier.
  verifyPayloadOverlay(setupPath, { requireSigned: signing.provider !== 'none' })

  // Assemble portable CLI ZIP using the signed/unsigned runtime from payloadDir plus Wintun.
  const cliDir = join(workDir, 'cli-package')
  mkdirSync(join(cliDir, 'licenses'), { recursive: true })
  copyFileSync(join(payloadDir, 'cage.exe'), join(cliDir, 'cage.exe'))
  copyFileSync(wintunSrc, join(cliDir, 'wintun.dll'))
  copyFileSync(wintunLicenseSrc, join(cliDir, 'licenses/wintun.txt'))
  for (const dll of vcRedistEntries) {
    copyFileSync(join(stagingDir, dll.path), join(cliDir, basename(dll.path)))
  }
  const cliZipName = 'cage-windows-x86_64-cli.zip'
  const cliZipPath = join(outputDir, cliZipName)
  runChecked('powershell.exe', [
    '-NoProfile', '-NonInteractive', '-Command',
    "$ErrorActionPreference = 'Stop'; " +
    "Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Archive'); " +
    "Compress-Archive -Path (Join-Path $env:CAGE_CLI_DIR '*') -DestinationPath $env:CAGE_CLI_ZIP -Force",
  ], { CAGE_CLI_DIR: cliDir, CAGE_CLI_ZIP: cliZipPath })

  const outputAssets = [setupName, cliZipName].sort().map(name => {
    const file = join(outputDir, name)
    const bytes = readFileSync(file)
    return {
      file: name,
      size: bytes.length,
      sha256: createHash('sha256').update(bytes).digest('hex'),
      role: name === setupName ? 'desktop' : 'cli',
      format: name === setupName ? 'windows-setup-exe' : 'zip',
      updatable: !preview && name === setupName && receipt.updatesEnabled,
      osSigning: signing.osSigning,
    }
  })

  const finalReceipt = {
    schema: 1,
    stage: 'sign',
    platform: 'windows-x86_64',
    target: 'x86_64-pc-windows-msvc',
    version: receipt.version,
    runtimeProtocol: 1,
    channel,
    commit: receipt.commit,
    osSigning: signing.osSigning,
    assets: outputAssets,
  }
  writeFileSync(join(outputDir, 'receipt-windows-x86_64.json'), `${JSON.stringify(finalReceipt, null, 2)}\n`, 'utf8')
  writeFileSync(
    join(outputDir, 'SHA256SUMS'),
    `${outputAssets.map(a => `${a.sha256}  ${a.file}`).join('\n')}\n`,
    'utf8',
  )
  console.log(`Windows Stage 2 complete: ${outputDir} (osSigning=${signing.osSigning})`)
} finally {
  if (tempPfx) rmSync(tempPfx, { force: true })
  if (importedThumbprint) {
    // Remove imported certificate and its private key container from CurrentUser\My.
    spawnSync('powershell.exe', [
      '-NoProfile', '-NonInteractive', '-Command',
      "$cert = Get-Item -LiteralPath (\"Cert:\\CurrentUser\\My\\\" + $env:CAGE_CLEANUP_THUMBPRINT) -ErrorAction SilentlyContinue; " +
      "if ($cert) { " +
      "  try { if ($cert.PrivateKey -is [System.Security.Cryptography.RSACng]) { $cert.PrivateKey.Key.Delete() } } catch {} " +
      "  Remove-Item -LiteralPath $cert.PSPath -DeleteKey -Force -ErrorAction SilentlyContinue " +
      "}",
    ], { env: { ...process.env, CAGE_CLEANUP_THUMBPRINT: importedThumbprint }, windowsHide: true })
  }
  rmSync(workDir, { recursive: true, force: true })
}
