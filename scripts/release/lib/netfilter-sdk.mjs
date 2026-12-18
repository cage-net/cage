// Verify and resolve locally supplied Windows NetFilter SDK components (never downloads evaluation SDKs).
import { spawnSync } from 'node:child_process'
import { lstatSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { dirname, extname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { parsePeBounds } from './overlay.mjs'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')

const DRIVER_NAMES = new Set(['netfilter2.sys', 'cage_nf2.sys'])
const LICENSE_NAMES = new Set(['license.rtf', 'netfilter.rtf', 'license.txt', 'netfilter.txt', 'license'])

const SDK_API_CANDIDATES = [
  'bin/release_c_api/x64/nfapi.dll',
  'wfp/bin/release_c_api/x64/nfapi.dll',
]
const SDK_DRIVER_CANDIDATES = [
  'bin/driver/x64/netfilter2.sys',
  'wfp/bin/driver/x64/netfilter2.sys',
]

export function loadVendorInputs(root = REPO_ROOT) {
  return JSON.parse(readFileSync(join(root, 'release/vendor-inputs.json'), 'utf8'))
}

export function extractNetFilterDirArg(argv) {
  let netfilterDir
  const restArgs = []
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--netfilter-dir') {
      const next = argv[i + 1]
      if (!next || next.startsWith('--')) {
        throw new Error('Missing value for --netfilter-dir')
      }
      netfilterDir = next
      i++
    } else if (arg.startsWith('--netfilter-dir=')) {
      const val = arg.slice('--netfilter-dir='.length)
      if (!val) throw new Error('Missing value for --netfilter-dir')
      netfilterDir = val
    } else {
      restArgs.push(arg)
    }
  }
  return { netfilterDir, restArgs }
}

function assertRegularNonEmptyFile(fullPath, label) {
  const stat = lstatSync(fullPath, { throwIfNoEntry: false })
  if (!stat) throw new Error(`Missing NetFilter SDK component (${label}): ${fullPath}`)
  if (stat.isSymbolicLink()) {
    throw new Error(`NetFilter SDK component (${label}) must not be a symlink: ${fullPath}`)
  }
  if (!stat.isFile()) {
    throw new Error(`NetFilter SDK component (${label}) must be a regular file: ${fullPath}`)
  }
  if (stat.size === 0) {
    throw new Error(`NetFilter SDK component (${label}) is empty: ${fullPath}`)
  }
  return stat
}

export function netFilterLicenseStagePath(licensePath) {
  if (!licensePath) return null
  return extname(licensePath).toLowerCase() === '.rtf' ? 'licenses/netfilter.rtf' : 'licenses/netfilter.txt'
}

function findUniqueSubpath(sourceDir, candidates, label) {
  const found = candidates
    .map((rel) => join(sourceDir, rel))
    .filter((full) => lstatSync(full, { throwIfNoEntry: false }) !== undefined)
  if (found.length > 1) {
    throw new Error(`Ambiguous NetFilter SDK ${label} in ${sourceDir}: ${found.join(', ')}`)
  }
  return found[0] ?? null
}

export function resolveNetFilterBundle(dirArg, env = process.env) {
  const raw = (dirArg ?? env?.CAGE_BUNDLE_NETFILTER_DIR ?? '').trim()
  if (!raw) return null

  const sourceDir = resolve(raw)
  const dirStat = statSync(sourceDir, { throwIfNoEntry: false })
  if (!dirStat || !dirStat.isDirectory()) {
    throw new Error(`NetFilter directory does not exist: ${sourceDir}`)
  }

  let api = null
  let driver = null
  let license = null

  for (const entry of readdirSync(sourceDir).sort()) {
    const lower = entry.toLowerCase()
    const full = join(sourceDir, entry)

    if (lower === 'nfapi.dll') {
      assertRegularNonEmptyFile(full, 'api')
      api = full
    } else if (DRIVER_NAMES.has(lower)) {
      assertRegularNonEmptyFile(full, 'driver')
      if (driver) {
        throw new Error(`Ambiguous NetFilter driver in ${sourceDir}: both ${driver} and ${full} exist`)
      }
      driver = full
    } else if (LICENSE_NAMES.has(lower)) {
      assertRegularNonEmptyFile(full, 'license')
      if (license) {
        throw new Error(`Ambiguous NetFilter license in ${sourceDir}: both ${license} and ${full} exist`)
      }
      license = full
    }
  }

  if (!api) {
    api = findUniqueSubpath(sourceDir, SDK_API_CANDIDATES, 'api')
    if (api) assertRegularNonEmptyFile(api, 'api')
  }
  if (!driver) {
    driver = findUniqueSubpath(sourceDir, SDK_DRIVER_CANDIDATES, 'driver')
    if (driver) assertRegularNonEmptyFile(driver, 'driver')
  }

  if (!api || !driver) {
    throw new Error(
      `NetFilter directory must contain both nfapi.dll and netfilter2.sys/cage_nf2.sys (flat or x64 C API SDK layout): ${sourceDir}`,
    )
  }

  return {
    sourceDir,
    api,
    driver,
    license,
    licenseStagePath: netFilterLicenseStagePath(license),
  }
}

function verifyDriverSignature(file) {
  const result = spawnSync('powershell.exe', [
    '-NoProfile', '-NonInteractive', '-Command',
    "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; " +
    "Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Security'); " +
    "$sig = Get-AuthenticodeSignature -LiteralPath $env:CAGE_VERIFY_DRIVER_FILE; " +
    "if ($sig.Status -ne 'Valid') { throw \"Invalid NetFilter driver signature: $($sig.Status)\" }",
  ], {
    env: { ...process.env, CAGE_VERIFY_DRIVER_FILE: file },
    encoding: 'utf8',
    windowsHide: true,
  })
  if (result.status !== 0) {
    throw new Error(result.error?.message ?? (result.stderr?.trim() || 'NetFilter driver signature verification failed'))
  }
}

export function verifyNetFilterMembers({ api, driver, license = null }, options = {}) {
  const verifyPe = options.verifyPe ?? true
  const verifySignature = options.verifyDriverSignature ?? verifyDriverSignature
  const entries = [
    ['api', api],
    ['driver', driver],
    ...(license ? [['license', license]] : []),
  ]
  for (const [label, path] of entries) {
    assertRegularNonEmptyFile(path, label)
  }
  if (verifyPe) {
    for (const file of [api, driver]) {
      parsePeBounds(readFileSync(file))
    }
  }
  verifySignature(driver)
  return { api, driver, license: license ?? null, licenseStagePath: netFilterLicenseStagePath(license) }
}
