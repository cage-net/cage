// Download and strictly verify the official WHQL-signed Wintun runtime DLL for Windows packaging.
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from 'node:fs'
import { basename, dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadVendorInputs } from './netfilter-sdk.mjs'
import { parsePeBounds } from './overlay.mjs'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')
const DEFAULT_WINTUN = loadVendorInputs(REPO_ROOT).wintun

export const DEFAULT_WINTUN_URL = DEFAULT_WINTUN.url
export const DEFAULT_WINTUN_SHA256 = DEFAULT_WINTUN.sha256
export const WINTUN_REL_PATHS = {
  dll: DEFAULT_WINTUN.members.dll.relPath,
  license: DEFAULT_WINTUN.members.license.relPath,
}

function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

function verifyAuthenticode(file) {
  const result = spawnSync('powershell.exe', [
    '-NoProfile', '-NonInteractive', '-Command',
    "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; " +
    "Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Security'); " +
    "$sig = Get-AuthenticodeSignature -LiteralPath $env:CAGE_VERIFY_WINTUN_FILE; " +
    "if ($sig.Status -ne 'Valid') { throw \"Invalid Wintun DLL signature: $($sig.Status)\" }",
  ], {
    env: { ...process.env, CAGE_VERIFY_WINTUN_FILE: file },
    encoding: 'utf8',
    windowsHide: true,
  })
  if (result.status !== 0) {
    throw new Error(result.error?.message ?? (result.stderr?.trim() || 'Wintun DLL signature verification failed'))
  }
}

export function verifyWintunMembers({ dll, license }, options = {}) {
  const verifyPe = options.verifyPe ?? true
  const verifySignature = options.verifySignature ?? verifyAuthenticode
  for (const [label, path] of Object.entries({ dll, license })) {
    if (!statSync(path, { throwIfNoEntry: false })?.isFile()) {
      throw new Error(`Missing Wintun component (${label}): ${path}`)
    }
  }
  const expectedDllSha = (options.dllSha256 ?? '').toLowerCase()
  if (expectedDllSha) {
    const actual = sha256File(dll)
    if (actual !== expectedDllSha) {
      throw new Error(`Wintun DLL SHA-256 mismatch: expected ${expectedDllSha}, got ${actual}`)
    }
  }
  const expectedLicenseSha = (options.licenseSha256 ?? '').toLowerCase()
  if (expectedLicenseSha) {
    const actual = sha256File(license)
    if (actual !== expectedLicenseSha) {
      throw new Error(`Wintun license SHA-256 mismatch: expected ${expectedLicenseSha}, got ${actual}`)
    }
  }
  if (verifyPe) {
    parsePeBounds(readFileSync(dll))
  }
  verifySignature(dll)
  return { dll, license }
}

function extractZip(archivePath, targetDir) {
  mkdirSync(targetDir, { recursive: true })
  const tar = join(process.env.SystemRoot ?? 'C:/Windows', 'System32/tar.exe')
  if (existsSync(tar)) {
    const result = spawnSync(tar, ['-xf', archivePath, '-C', targetDir], { windowsHide: true })
    if (result.status === 0) return
  }
  const ps = spawnSync('powershell.exe', [
    '-NoProfile',
    '-NonInteractive',
    '-Command',
    "$ErrorActionPreference = 'Stop'; " +
    "Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Archive'); " +
    'Expand-Archive -LiteralPath $env:CAGE_ZIP_PATH -DestinationPath $env:CAGE_ZIP_DEST -Force',
  ], {
    env: { ...process.env, CAGE_ZIP_PATH: archivePath, CAGE_ZIP_DEST: targetDir },
    windowsHide: true,
    encoding: 'utf8',
  })
  if (ps.status !== 0) {
    throw new Error(`Failed to extract Wintun archive (${archivePath}): ${ps.stderr?.trim() || ps.status}`)
  }
}

export async function ensureWintun(options = {}) {
  const root = options.root ?? REPO_ROOT
  const vendor = options.vendor ?? loadVendorInputs(root).wintun
  const url = options.url ?? process.env.CAGE_WINTUN_URL ?? vendor.url
  const expectedSha256 = (options.sha256 ?? process.env.CAGE_WINTUN_SHA256 ?? vendor.sha256 ?? '').toLowerCase()
  if (new URL(url).protocol !== 'https:') throw new Error('Wintun download requires HTTPS')
  if (!/^[a-f0-9]{64}$/.test(expectedSha256)) throw new Error('Wintun requires a pinned 64-hex SHA-256')

  const relPaths = {
    dll: vendor.members.dll.relPath,
    license: vendor.members.license.relPath,
  }
  const memberHashes = {
    dllSha256: options.dllSha256 ?? (expectedSha256 === vendor.sha256 ? vendor.members.dll.sha256 : ''),
    licenseSha256: options.licenseSha256 ?? (expectedSha256 === vendor.sha256 ? vendor.members.license.sha256 : ''),
  }
  const cacheDir = resolve(options.cacheDir ?? join(root, 'build/cache/wintun', expectedSha256))
  const dll = join(cacheDir, relPaths.dll)
  const license = join(cacheDir, relPaths.license)
  const stampPath = join(cacheDir, '.verified-sha256')

  if (existsSync(stampPath) && readFileSync(stampPath, 'utf8').trim() === expectedSha256
    && existsSync(dll) && existsSync(license)) {
    try {
      verifyWintunMembers({ dll, license }, { ...options, ...memberHashes })
      return { dll, license, cached: true }
    } catch (error) {
      console.warn(`Cached Wintun archive failed verification; re-downloading: ${error.message}`)
    }
  }

  mkdirSync(cacheDir, { recursive: true })
  const archiveName = basename(new URL(url).pathname) || 'wintun.zip'
  const archivePath = join(cacheDir, archiveName)
  const tempArchive = join(cacheDir, `.${process.pid}-${Date.now()}-${archiveName}`)

  if (!existsSync(archivePath) || sha256File(archivePath) !== expectedSha256) {
    console.log(`Downloading Wintun from ${url}...`)
    const fetcher = options.fetcher ?? globalThis.fetch
    const response = await fetcher(url, { signal: AbortSignal.timeout(120_000) })
    if (!response.ok) {
      throw new Error(`Failed to download Wintun (${response.status} ${response.statusText}): ${url}`)
    }
    if (response.url && new URL(response.url).protocol !== 'https:') {
      throw new Error('Wintun download redirected to non-HTTPS URL')
    }
    try {
      writeFileSync(tempArchive, Buffer.from(await response.arrayBuffer()))
      const actual = sha256File(tempArchive)
      if (actual !== expectedSha256) {
        throw new Error(`Wintun SHA-256 mismatch: expected ${expectedSha256}, got ${actual}`)
      }
      renameSync(tempArchive, archivePath)
    } finally {
      rmSync(tempArchive, { force: true })
    }
  }

  const extractor = options.extractZip ?? extractZip
  extractor(archivePath, cacheDir)
  verifyWintunMembers({ dll, license }, { ...options, ...memberHashes })
  writeFileSync(stampPath, `${expectedSha256}\n`, 'utf8')
  return { dll, license, cached: false }
}
