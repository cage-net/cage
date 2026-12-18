// Resolve and verify the Microsoft Evergreen WebView2 bootstrapper for Windows packaging.
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { loadVendorInputs } from './netfilter-sdk.mjs'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../../..')
const DEFAULT_VENDOR = loadVendorInputs(REPO_ROOT).webview2Bootstrapper

export const DEFAULT_WEBVIEW2_URL = DEFAULT_VENDOR.fallbackEvergreenUrl
export const PINNED_WEBVIEW2_URL = DEFAULT_VENDOR.url
export const PINNED_WEBVIEW2_SHA256 = DEFAULT_VENDOR.sha256
export const WEBVIEW2_FILENAME = 'MicrosoftEdgeWebview2Setup.exe'

function verifyMicrosoftSignature(file, expectedSigner = DEFAULT_VENDOR.expectedSigner) {
  const result = spawnSync('powershell.exe', [
    '-NoProfile', '-NonInteractive', '-Command',
    "[Console]::OutputEncoding = [Text.Encoding]::UTF8; $ErrorActionPreference = 'Stop'; " +
    "Import-Module (Join-Path $PSHOME 'Modules/Microsoft.PowerShell.Security'); " +
    "$signature = Get-AuthenticodeSignature -LiteralPath $env:CAGE_VERIFY_WEBVIEW2_FILE; " +
    "if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.GetNameInfo('SimpleName', $false) -ne $env:CAGE_VERIFY_WEBVIEW2_SIGNER) { " +
    "throw \"Invalid Microsoft WebView2 signature: $($signature.Status)\" }",
  ], {
    env: { ...process.env, CAGE_VERIFY_WEBVIEW2_FILE: file, CAGE_VERIFY_WEBVIEW2_SIGNER: expectedSigner },
    encoding: 'utf8',
    windowsHide: true,
  })
  if (result.status !== 0) throw new Error(result.error?.message ?? (result.stderr?.trim() || 'WebView2 signature verification failed'))
}

export function verifyWebView2Bootstrapper(file, options = {}) {
  const sha256 = (options.sha256 ?? '').toLowerCase()
  if (sha256) {
    if (!/^[a-f0-9]{64}$/.test(sha256)) throw new Error('Invalid WebView2 SHA-256')
    const actual = createHash('sha256').update(readFileSync(file)).digest('hex')
    if (actual !== sha256) throw new Error(`WebView2 SHA-256 mismatch: expected ${sha256}, got ${actual}`)
  }
  const verifySignature = options.verifySignature ?? verifyMicrosoftSignature
  verifySignature(file)
}

export async function ensureWebView2Bootstrapper(options = {}) {
  const root = options.root ?? REPO_ROOT
  const url = options.url ?? (process.env.CAGE_WEBVIEW2_URL || PINNED_WEBVIEW2_URL)
  const sha256 = (options.sha256 ?? process.env.CAGE_WEBVIEW2_SHA256 ?? (url === PINNED_WEBVIEW2_URL ? PINNED_WEBVIEW2_SHA256 : '')).toLowerCase()
  if (new URL(url).protocol !== 'https:') throw new Error('WebView2 download requires HTTPS')
  if (sha256 && !/^[a-f0-9]{64}$/.test(sha256)) throw new Error('Invalid WebView2 SHA-256')

  // Reuse pinned content by hash, and isolate unpinned custom download URLs.
  const cacheRoot = join(root, 'build/cache/webview2')
  const cacheKey = sha256 || (url === DEFAULT_WEBVIEW2_URL ? '' : createHash('sha256').update(url).digest('hex'))
  const cacheDir = resolve(options.cacheDir ?? join(cacheRoot, cacheKey))
  const path = join(cacheDir, WEBVIEW2_FILENAME)
  const verify = (file) => verifyWebView2Bootstrapper(file, { sha256, verifySignature: options.verifySignature })

  if (existsSync(path)) {
    try {
      verify(path)
      console.log(`Using cached WebView2 bootstrapper: ${path}`)
      return { path, cached: true }
    } catch (error) {
      console.warn(`Invalid cached WebView2 bootstrapper; downloading again: ${error.message}`)
    }
  }
  mkdirSync(cacheDir, { recursive: true })
  console.log(`Downloading WebView2 bootstrapper from ${url}...`)
  const fetcher = options.fetcher ?? globalThis.fetch
  const response = await fetcher(url, { signal: AbortSignal.timeout(120_000) })
  if (!response.ok) throw new Error(`Failed to download WebView2 bootstrapper (${response.status} ${response.statusText}): ${url}`)
  if (response.url && new URL(response.url).protocol !== 'https:') throw new Error('WebView2 download redirected to a non-HTTPS URL')
  const temporary = join(cacheDir, `.${process.pid}-${Date.now()}-${WEBVIEW2_FILENAME}`)
  try {
    writeFileSync(temporary, Buffer.from(await response.arrayBuffer()))
    verify(temporary)
    renameSync(temporary, path)
  } finally {
    rmSync(temporary, { force: true })
  }
  return { path, cached: false }
}
