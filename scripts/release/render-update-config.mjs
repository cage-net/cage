// Resolve and optionally render the Schema v1 update configuration for build, plan, and release signing.
// Precedence:
//   1. CAGE_UPDATE_CONFIG (explicit file path)
//   2. CAGE_UPDATE_CONFIG_JSON (full inline JSON)
//   3. Dynamic synthesis from repository + CI variables (CAGE_RELEASE_REPOSITORY/GITHUB_REPOSITORY,
//      CAGE_UPDATE_PUBLIC_KEYS, CAGE_UPDATE_MIRRORS, CAGE_WINDOWS_PUBLISHERS, CAGE_UPDATE_DEFAULT_SOURCE)
//   4. Repository default release/update.json
import { createHash } from 'node:crypto'
import { appendFileSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'
import { validateUpdateConfig } from '../ci/check-release-contracts.mjs'

const REPO_ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..')
const REPO_SLUG_RE = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/
const GITHUB_REDIRECT_HOSTS = [
  'objects.githubusercontent.com',
  'release-assets.githubusercontent.com',
]

function parseJsonArray(raw, name) {
  let parsed
  try {
    parsed = JSON.parse(raw)
  } catch (err) {
    throw new Error(`${name} must be valid JSON: ${err.message}`)
  }
  if (!Array.isArray(parsed)) {
    throw new Error(`${name} must be a JSON array`)
  }
  return parsed
}

function parseMirrors(raw) {
  const trimmed = raw.trim()
  if (!trimmed) return []
  if (trimmed.startsWith('[')) {
    return parseJsonArray(trimmed, 'CAGE_UPDATE_MIRRORS').map((entry, idx) => {
      if (typeof entry === 'string') {
        return { id: `mirror-${idx + 1}`, label: `Mirror ${idx + 1}`, kind: 'mirror', baseUrl: entry.trim() }
      }
      if (!entry || typeof entry !== 'object') {
        throw new Error(`Invalid mirror entry at index ${idx} in CAGE_UPDATE_MIRRORS`)
      }
      return {
        id: entry.id ?? `mirror-${idx + 1}`,
        label: entry.label ?? `Mirror ${idx + 1}`,
        kind: entry.kind ?? 'mirror',
        baseUrl: entry.baseUrl,
      }
    })
  }
  return trimmed
    .split(',')
    .map(item => item.trim())
    .filter(Boolean)
    .map((baseUrl, idx) => ({
      id: `mirror-${idx + 1}`,
      label: `Mirror ${idx + 1}`,
      kind: 'mirror',
      baseUrl,
    }))
}

export function resolveUpdateConfig(env = process.env, options = {}) {
  const root = options.root ?? REPO_ROOT
  const fileOverride = (env.CAGE_UPDATE_CONFIG ?? '').trim()
  if (fileOverride) {
    const filePath = resolve(root, fileOverride)
    const config = JSON.parse(readFileSync(filePath, 'utf8'))
    const summary = validateUpdateConfig(config)
    return { config, source: 'file', path: filePath, ...summary }
  }

  const jsonOverride = (env.CAGE_UPDATE_CONFIG_JSON ?? '').trim()
  if (jsonOverride) {
    let config
    try {
      config = JSON.parse(jsonOverride)
    } catch (err) {
      throw new Error(`CAGE_UPDATE_CONFIG_JSON must be valid JSON: ${err.message}`)
    }
    const summary = validateUpdateConfig(config)
    return { config, source: 'env-json', ...summary }
  }

  const basePath = join(root, 'release/update.json')
  const base = JSON.parse(readFileSync(basePath, 'utf8'))

  const publicKeysRaw = (env.CAGE_UPDATE_PUBLIC_KEYS ?? '').trim()
  const mirrorsRaw = (env.CAGE_UPDATE_MIRRORS ?? '').trim()
  const publishersRaw = (env.CAGE_WINDOWS_PUBLISHERS ?? '').trim()
  const defaultSourceRaw = (env.CAGE_UPDATE_DEFAULT_SOURCE ?? '').trim()
  const explicitRepo = (env.CAGE_RELEASE_REPOSITORY ?? '').trim()
  const repo = explicitRepo || (env.GITHUB_REPOSITORY ?? '').trim()

  const hasDynamicEnv = Boolean(
    publicKeysRaw ||
    mirrorsRaw ||
    publishersRaw ||
    defaultSourceRaw ||
    explicitRepo ||
    (repo && Array.isArray(base.sources) && base.sources.length === 0),
  )

  if (!hasDynamicEnv) {
    const summary = validateUpdateConfig(base)
    return { config: base, source: 'repo-default', path: basePath, ...summary }
  }

  const publicKeys = publicKeysRaw ? parseJsonArray(publicKeysRaw, 'CAGE_UPDATE_PUBLIC_KEYS') : base.publicKeys
  const windowsPublishers = publishersRaw
    ? parseJsonArray(publishersRaw, 'CAGE_WINDOWS_PUBLISHERS')
    : base.windowsPublishers

  let sources
  if (explicitRepo || mirrorsRaw || !Array.isArray(base.sources) || base.sources.length === 0) {
    sources = []
    if (repo) {
      if (!REPO_SLUG_RE.test(repo)) {
        throw new Error(`Invalid repository identifier for update config: ${repo}`)
      }
      sources.push({
        id: 'github',
        label: 'GitHub Releases',
        kind: 'github-releases',
        feedUrl: `https://github.com/${repo}/releases/latest/download/release.json`,
        assetPrefix: `https://github.com/${repo}/releases/download/`,
        redirectHosts: [...GITHUB_REDIRECT_HOSTS],
      })
    }
    sources.push(...parseMirrors(mirrorsRaw))
  } else {
    sources = base.sources
  }

  const config = {
    schema: 1,
    defaultSource: defaultSourceRaw || base.defaultSource || 'auto',
    sources,
    publicKeys,
    windowsPublishers,
  }
  const summary = validateUpdateConfig(config)
  return { config, source: 'env', ...summary }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const args = process.argv.slice(2)
  const outIdx = args.indexOf('--output')
  const outputPath = outIdx >= 0 ? args[outIdx + 1] : ''
  if (!outputPath) {
    console.error('Usage: node scripts/release/render-update-config.mjs --output <path> [--github-env]')
    process.exit(2)
  }
  const resolved = resolveUpdateConfig(process.env)
  const absOut = resolve(outputPath)
  const text = `${JSON.stringify(resolved.config, null, 2)}\n`
  mkdirSync(dirname(absOut), { recursive: true })
  writeFileSync(absOut, text, 'utf8')
  const sha256 = createHash('sha256').update(text).digest('hex')
  if (args.includes('--github-env') && process.env.GITHUB_ENV) {
    appendFileSync(process.env.GITHUB_ENV, `CAGE_UPDATE_CONFIG=${absOut}\n`, 'utf8')
  }
  console.log(
    `Rendered update config (${resolved.source}): path=${absOut} sources=${resolved.sourceCount} activeKeys=${resolved.activeKeyCount} sha256=${sha256.slice(0, 12)}`,
  )
}
