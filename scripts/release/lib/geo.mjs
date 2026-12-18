// Resolve and copy opt-in local GeoData files for desktop packaging.
// Never downloads third-party databases; when unset, packaging proceeds without GeoData.
import { copyFileSync, lstatSync, mkdirSync, readdirSync, rmSync, statSync } from 'node:fs'
import { join, resolve } from 'node:path'

export const GEO_DATA_FILES = Object.freeze(['asn.mmdb', 'geoip.mmdb', 'geosite.dat'])

const DATA_FILE_TARGETS = new Map([
  ['geoip.mmdb', 'geoip.mmdb'],
  ['country.mmdb', 'geoip.mmdb'],
  ['geosite.dat', 'geosite.dat'],
  ['asn.mmdb', 'asn.mmdb'],
  ['geolite2-asn.mmdb', 'asn.mmdb'],
])

const LICENSE_NAMES = new Set(['license', 'license.txt'])
const NOTICE_NAMES = new Set(['notice', 'notice.txt'])

export function extractGeoDirArg(argv) {
  let geoDir
  const restArgs = []
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i]
    if (arg === '--geo-dir') {
      const next = argv[i + 1]
      if (!next || next.startsWith('--')) {
        throw new Error('Missing value for --geo-dir')
      }
      geoDir = next
      i++
    } else if (arg.startsWith('--geo-dir=')) {
      const val = arg.slice('--geo-dir='.length)
      if (!val) throw new Error('Missing value for --geo-dir')
      geoDir = val
    } else {
      restArgs.push(arg)
    }
  }
  return { geoDir, restArgs }
}

function assertRegularNonEmptyFile(fullPath, label) {
  const stat = lstatSync(fullPath)
  if (stat.isSymbolicLink()) {
    throw new Error(`GeoData ${label} must not be a symlink: ${fullPath}`)
  }
  if (!stat.isFile()) {
    throw new Error(`GeoData ${label} must be a regular file: ${fullPath}`)
  }
  if (stat.size === 0) {
    throw new Error(`GeoData ${label} is empty: ${fullPath}`)
  }
  return stat
}

export function resolveGeoBundle(dirArg, env = process.env) {
  const raw = (dirArg ?? env?.CAGE_BUNDLE_GEO_DIR ?? '').trim()
  if (!raw) return null

  const sourceDir = resolve(raw)
  const dirStat = statSync(sourceDir, { throwIfNoEntry: false })
  if (!dirStat || !dirStat.isDirectory()) {
    throw new Error(`GeoData directory does not exist: ${sourceDir}`)
  }

  const dataByTarget = new Map()
  let licenseFile = null
  let noticeFile = null

  for (const entry of readdirSync(sourceDir).sort()) {
    const lower = entry.toLowerCase()
    const full = join(sourceDir, entry)

    if (DATA_FILE_TARGETS.has(lower)) {
      const stat = assertRegularNonEmptyFile(full, `file '${entry}'`)
      const target = DATA_FILE_TARGETS.get(lower)
      if (dataByTarget.has(target)) {
        throw new Error(
          `Ambiguous GeoData input for ${target}: both ${dataByTarget.get(target).sourceName} and ${entry} exist in ${sourceDir}`,
        )
      }
      dataByTarget.set(target, { name: target, source: full, sourceName: entry, size: stat.size })
    } else if (LICENSE_NAMES.has(lower)) {
      const stat = assertRegularNonEmptyFile(full, `license '${entry}'`)
      if (licenseFile) {
        throw new Error(
          `Ambiguous GeoData license file in ${sourceDir}: both ${licenseFile.sourceName} and ${entry} exist`,
        )
      }
      licenseFile = { name: 'LICENSE', source: full, sourceName: entry, size: stat.size }
    } else if (NOTICE_NAMES.has(lower)) {
      const stat = assertRegularNonEmptyFile(full, `notice '${entry}'`)
      if (noticeFile) {
        throw new Error(
          `Ambiguous GeoData notice file in ${sourceDir}: both ${noticeFile.sourceName} and ${entry} exist`,
        )
      }
      noticeFile = { name: 'NOTICE', source: full, sourceName: entry, size: stat.size }
    }
  }

  if (dataByTarget.size === 0) {
    throw new Error(
      `No recognized GeoData files (geoip.mmdb/country.mmdb, geosite.dat, asn.mmdb) found in ${sourceDir}`,
    )
  }

  const dataFiles = [...dataByTarget.values()].sort((a, b) => a.name.localeCompare(b.name))
  return { sourceDir, dataFiles, licenseFile, noticeFile }
}

export function copyGeoBundle(bundle, targetDir) {
  rmSync(targetDir, { recursive: true, force: true })
  if (!bundle) return []

  mkdirSync(targetDir, { recursive: true })
  const files = [
    ...bundle.dataFiles,
    ...(bundle.licenseFile ? [bundle.licenseFile] : []),
    ...(bundle.noticeFile ? [bundle.noticeFile] : []),
  ]
  for (const file of files) {
    copyFileSync(file.source, join(targetDir, file.name))
  }
  return files.map((file) => file.name)
}
