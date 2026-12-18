// Stage 3: Idempotent, atomic GitHub Release publisher with monotonic stable `latest` promotion.
import { spawnSync } from 'node:child_process'
import { createHash } from 'node:crypto'
import { appendFileSync, existsSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join, resolve } from 'node:path'
import { pathToFileURL } from 'node:url'
import { parseStrictSemver } from '../ci/check-release-contracts.mjs'
import { compareSemver } from './manifest.mjs'

function sha256File(path) {
  return createHash('sha256').update(readFileSync(path)).digest('hex')
}

function defaultGhRunner(args, { allowFailure = false } = {}) {
  const result = spawnSync('gh', args, { encoding: 'utf8' })
  if (!allowFailure && result.status !== 0) {
    throw new Error(`gh ${args.join(' ')} failed (${result.status}): ${result.stderr || result.stdout}`)
  }
  return result
}

export function shouldPromoteLatest(version, existingReleases) {
  const current = parseStrictSemver(version)
  if (!current || current.prerelease) return false
  for (const rel of existingReleases) {
    if (rel.isDraft || rel.isPrerelease) continue
    if (typeof rel.tagName !== 'string' || !rel.tagName.startsWith('v')) continue
    const parsed = parseStrictSemver(rel.tagName.slice(1))
    if (!parsed || parsed.prerelease) continue
    if (compareSemver(current, parsed) <= 0) return false
  }
  return true
}

export function buildLocalInventory(assetsDir, channel) {
  const checksumsPath = join(assetsDir, 'release-checksums.json')
  const sumsPath = join(assetsDir, 'SHA256SUMS')
  if (!existsSync(checksumsPath) || !existsSync(sumsPath)) {
    throw new Error('Release directory must contain release-checksums.json and SHA256SUMS')
  }
  const checksums = JSON.parse(readFileSync(checksumsPath, 'utf8'))
  if (checksums.schema !== 1 || !Array.isArray(checksums.files)) {
    throw new Error('Invalid release-checksums.json')
  }
  if (channel === 'prerelease' && existsSync(join(assetsDir, 'release.json'))) {
    throw new Error('Prerelease channel must NEVER publish release.json')
  }

  const allFiles = readdirSync(assetsDir)
    .filter(name => statSync(join(assetsDir, name)).isFile())
    .sort()
  const declaredAssets = new Set(checksums.files.map(f => f.file))
  const allowedMeta = new Set([
    'SHA256SUMS',
    'SHA256SUMS.sig',
    'release-checksums.json',
    ...(channel === 'stable' ? ['release.json'] : ['release-prerelease.json']),
  ])

  const inventory = new Map()
  for (const name of allFiles) {
    if (!declaredAssets.has(name) && !allowedMeta.has(name)) {
      throw new Error(`Undeclared file in release directory: ${name}`)
    }
    const full = join(assetsDir, name)
    const bytes = readFileSync(full)
    inventory.set(name, { path: full, size: bytes.length, sha256: createHash('sha256').update(bytes).digest('hex') })
  }
  for (const file of checksums.files) {
    const entry = inventory.get(file.file)
    if (!entry) throw new Error(`Missing declared asset in release directory: ${file.file}`)
    if (entry.size !== file.size || entry.sha256 !== file.sha256) {
      throw new Error(`Local asset mismatch against release-checksums.json: ${file.file}`)
    }
  }
  if (channel === 'stable' && !inventory.has('release.json')) {
    throw new Error('Stable release must include signed release.json')
  }
  if (channel === 'stable' && !inventory.has('SHA256SUMS.sig')) {
    throw new Error('Stable release must include SHA256SUMS.sig')
  }

  // Upload order: payload assets first, checksum metadata next, release manifest strictly LAST.
  const manifestNames = ['release.json', 'release-prerelease.json']
  const metadataNames = ['SHA256SUMS', 'release-checksums.json', 'SHA256SUMS.sig']
  const primaryAssets = allFiles.filter(n => !metadataNames.includes(n) && !manifestNames.includes(n))
  const orderedMeta = metadataNames.filter(n => inventory.has(n))
  const orderedManifest = manifestNames.filter(n => inventory.has(n))
  return {
    checksums,
    inventory,
    uploadOrder: [...primaryAssets, ...orderedMeta, ...orderedManifest],
  }
}

export function publishGitHubRelease({
  assetsDir,
  tag,
  channel,
  repo,
  notesFile = '',
  gh = defaultGhRunner,
}) {
  if (!tag.startsWith('v')) throw new Error(`Invalid release tag: ${tag}`)
  const parsed = parseStrictSemver(tag.slice(1))
  if (!parsed) throw new Error(`Tag is not strict SemVer: ${tag}`)
  const expectedChannel = parsed.prerelease ? 'prerelease' : 'stable'
  if (channel !== expectedChannel) {
    throw new Error(`Channel '${channel}' does not match tag '${tag}' (expected '${expectedChannel}')`)
  }

  const { inventory, uploadOrder } = buildLocalInventory(assetsDir, channel)
  const view = gh(['release', 'view', tag, '--repo', repo, '--json', 'isDraft,isPrerelease,assets'], { allowFailure: true })

  let existing = null
  if (view.status === 0) {
    existing = JSON.parse(view.stdout)
  }

  if (existing && !existing.isDraft) {
    // Idempotent retry verification: verify full asset inventory byte-for-byte, never mutate a published release.
    const wantPrerelease = channel === 'prerelease'
    if (Boolean(existing.isPrerelease) !== wantPrerelease) {
      throw new Error(`Published release ${tag} prerelease flag mismatch: expected ${wantPrerelease}, got ${existing.isPrerelease}`)
    }
    const remoteNames = (existing.assets ?? []).map(a => a.name).sort()
    const localNames = [...inventory.keys()].sort()
    if (JSON.stringify(remoteNames) !== JSON.stringify(localNames)) {
      throw new Error(`Published release ${tag} asset inventory mismatch: remote=${JSON.stringify(remoteNames)} local=${JSON.stringify(localNames)}`)
    }
    const verifyDir = mkdtempSync(join(tmpdir(), 'cage-verify-release-'))
    try {
      gh(['release', 'download', tag, '--repo', repo, '--dir', verifyDir])
      for (const [name, local] of inventory.entries()) {
        const downloaded = join(verifyDir, name)
        if (!existsSync(downloaded)) {
          throw new Error(`Published release ${tag} failed to download asset: ${name}`)
        }
        const remoteSha = sha256File(downloaded)
        if (remoteSha !== local.sha256) {
          throw new Error(`Published release ${tag} asset digest mismatch for ${name}`)
        }
      }
    } finally {
      rmSync(verifyDir, { recursive: true, force: true })
    }
    return { status: 'already-published', tag, channel, promotedLatest: false }
  }

  if (!existing) {
    const createArgs = ['release', 'create', tag, '--repo', repo, '--title', `Cage ${parsed.raw}`, '--draft']
    if (channel === 'prerelease') createArgs.push('--prerelease')
    if (notesFile) createArgs.push('--notes-file', notesFile)
    else createArgs.push('--generate-notes')
    gh(createArgs)
  }

  // Upload assets strictly in order so `release.json` is uploaded LAST.
  for (const name of uploadOrder) {
    gh(['release', 'upload', tag, inventory.get(name).path, '--repo', repo, '--clobber'])
  }

  let promotedLatest = false
  if (channel === 'stable') {
    const listRes = gh(['release', 'list', '--repo', repo, '--limit', '100', '--json', 'tagName,isDraft,isPrerelease'])
    const existingReleases = JSON.parse(listRes.stdout || '[]')
    promotedLatest = shouldPromoteLatest(parsed.raw, existingReleases)
  }

  const editArgs = ['release', 'edit', tag, '--repo', repo, '--draft=false']
  if (channel === 'prerelease') {
    editArgs.push('--prerelease', '--latest=false')
  } else {
    editArgs.push('--prerelease=false', promotedLatest ? '--latest' : '--latest=false')
  }
  gh(editArgs)

  return { status: 'published', tag, channel, promotedLatest }
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) {
  const args = process.argv.slice(2)
  const val = (flag) => args.includes(flag) ? args[args.indexOf(flag) + 1] : ''
  const assetsDir = resolve(val('--assets') || '')
  const tag = val('--tag') || process.env.GITHUB_REF_NAME || ''
  const channel = val('--channel') || process.env.CAGE_RELEASE_CHANNEL || ''
  const repo = val('--repo') || process.env.GITHUB_REPOSITORY || ''
  const notesFile = val('--notes-file') ? resolve(val('--notes-file')) : ''
  const result = publishGitHubRelease({ assetsDir, tag, channel, repo, notesFile })
  console.log(`GitHub Release ${result.tag}: status=${result.status} channel=${result.channel} promotedLatest=${result.promotedLatest}`)
  if (process.env.GITHUB_OUTPUT) {
    appendFileSync(process.env.GITHUB_OUTPUT, `promoted_latest=${result.promotedLatest}\nstatus=${result.status}\n`, 'utf8')
  }
}
