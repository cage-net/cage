import { readdirSync, readFileSync, statSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const desktopDir = fileURLToPath(new URL('..', import.meta.url))
const localesDir = resolve(desktopDir, 'src/locales')
const srcDir = resolve(desktopDir, 'src')

const BASE_LOCALE = 'en'
const TARGET_LOCALES = ['zh-CN']
const strictCjk = process.argv.includes('--strict-cjk')
const reportCjk = strictCjk || process.argv.includes('--cjk')

let errors = 0
function fail(message) {
  console.error(`ERROR: ${message}`)
  errors++
}

function flattenKeys(obj, prefix = '', out = new Map()) {
  if (typeof obj !== 'object' || obj === null || Array.isArray(obj)) {
    fail(`Expected object at "${prefix || '<root>'}", got ${Array.isArray(obj) ? 'array' : typeof obj}`)
    return out
  }
  for (const [key, value] of Object.entries(obj)) {
    const full = prefix ? `${prefix}.${key}` : key
    if (typeof value === 'string') {
      out.set(full, value)
    } else if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      flattenKeys(value, full, out)
    } else {
      fail(`Unsupported value type at "${full}": ${typeof value}`)
    }
  }
  return out
}

function extractPlaceholders(text) {
  const vars = new Set()
  for (const match of text.matchAll(/\{\{\s*([^},\s]+)(?:,[^}]*)?\s*\}\}/g)) {
    vars.add(match[1])
  }
  return [...vars].sort()
}

function listJsonFiles(dir) {
  return readdirSync(dir)
    .filter((name) => name.endsWith('.json'))
    .sort()
}

const baseDir = join(localesDir, BASE_LOCALE)
const baseFiles = listJsonFiles(baseDir)

for (const locale of TARGET_LOCALES) {
  const targetDir = join(localesDir, locale)
  const targetFiles = listJsonFiles(targetDir)

  for (const file of baseFiles) {
    if (!targetFiles.includes(file)) fail(`[${locale}] Missing namespace file: ${file}`)
  }
  for (const file of targetFiles) {
    if (!baseFiles.includes(file)) fail(`[${locale}] Extra namespace file not in ${BASE_LOCALE}: ${file}`)
  }

  for (const file of baseFiles) {
    if (!targetFiles.includes(file)) continue
    const baseData = JSON.parse(readFileSync(join(baseDir, file), 'utf8'))
    const targetData = JSON.parse(readFileSync(join(targetDir, file), 'utf8'))
    const baseMap = flattenKeys(baseData)
    const targetMap = flattenKeys(targetData)

    // Allow i18next plural variants (_one/_other/_zero) where EN has _one/_other and zh-CN only needs _other (or vice versa)
    const pluralStem = (key) => key.replace(/_(zero|one|two|few|many|other)$/, '')
    const isPluralVariant = (key) => /_(zero|one|two|few|many|other)$/.test(key)
    const basePluralStems = new Set([...baseMap.keys()].filter(isPluralVariant).map(pluralStem))
    const targetPluralStems = new Set([...targetMap.keys()].filter(isPluralVariant).map(pluralStem))

    for (const [key, baseValue] of baseMap) {
      if (baseValue.trim() === '') fail(`[${BASE_LOCALE}/${file}] Empty value for "${key}"`)
      if (!targetMap.has(key)) {
        if (isPluralVariant(key) && targetPluralStems.has(pluralStem(key))) continue
        fail(`[${locale}/${file}] Missing key "${key}"`)
        continue
      }
      const targetValue = targetMap.get(key)
      if (targetValue.trim() === '') fail(`[${locale}/${file}] Empty value for "${key}"`)

      const baseVars = extractPlaceholders(baseValue)
      const targetVars = extractPlaceholders(targetValue)
      if (baseVars.join(',') !== targetVars.join(',')) {
        fail(
          `[${locale}/${file}] Placeholder mismatch at "${key}": ${BASE_LOCALE}=[${baseVars.join(', ')}] vs ${locale}=[${targetVars.join(', ')}]`,
        )
      }
    }

    for (const key of targetMap.keys()) {
      if (!baseMap.has(key)) {
        if (isPluralVariant(key) && basePluralStems.has(pluralStem(key))) continue
        fail(`[${locale}/${file}] Extra key not in ${BASE_LOCALE}: "${key}"`)
      }
    }
  }
}

if (reportCjk) {
  const CJK_RE = /[\u4e00-\u9fff]/
  const SKIP_DIRS = new Set(['locales', 'mock'])
  const ALLOW_FILES = new Set([
    'lib/countries.ts', // zh-CN short region display names & alias resolution
    'lib/i18n.ts', // native language names ("简体中文")
  ])

  function walk(dir, files = []) {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry)
      const st = statSync(full)
      if (st.isDirectory()) {
        if (!SKIP_DIRS.has(entry)) walk(full, files)
      } else if ((entry.endsWith('.ts') || entry.endsWith('.tsx')) && !entry.endsWith('.generated.ts')) {
        files.push(full)
      }
    }
    return files
  }

  let totalLines = 0
  const hits = []
  for (const file of walk(srcDir)) {
    const rel = relative(srcDir, file).replace(/\\/g, '/')
    if (ALLOW_FILES.has(rel)) continue
    const content = readFileSync(file, 'utf8')
    // Strip block comments and line comments naively while preserving line numbers
    let inBlock = false
    const lineNums = []
    content.split('\n').forEach((line, idx) => {
      let s = line
      if (inBlock) {
        const end = s.indexOf('*/')
        if (end === -1) return
        s = s.slice(end + 2)
        inBlock = false
      }
      // Remove inline /* ... */ and JSX {/* ... */}
      s = s.replace(/\{\/\*[\s\S]*?\*\/\}/g, '').replace(/\/\*[\s\S]*?\*\//g, '')
      const blockStart = s.indexOf('/*')
      if (blockStart !== -1) {
        s = s.slice(0, blockStart)
        inBlock = true
      }
      // Strip // comments outside quotes (best-effort)
      const trimmed = s.trim()
      if (trimmed.startsWith('//') || trimmed.startsWith('*')) return
      const commentIdx = s.search(/(^|[^:\\])\/\//)
      if (commentIdx !== -1) s = s.slice(0, commentIdx + 1)
      if (CJK_RE.test(s)) {
        lineNums.push(idx + 1)
      }
    })
    if (lineNums.length > 0) {
      totalLines += lineNums.length
      hits.push({ rel, count: lineNums.length, sample: lineNums.slice(0, 5) })
    }
  }

  if (hits.length > 0) {
    hits.sort((a, b) => b.count - a.count)
    console.log(`\nHardcoded CJK lines: ${totalLines} across ${hits.length} files`)
    for (const h of hits.slice(0, 30)) {
      console.log(`  ${String(h.count).padStart(4)}  ${h.rel} (L${h.sample.join(', L')})`)
    }
    if (hits.length > 30) console.log(`  ... and ${hits.length - 30} more files`)
    if (strictCjk) fail(`Found ${totalLines} hardcoded CJK lines across ${hits.length} files`)
  } else {
    console.log('Hardcoded CJK check: 0 files remaining.')
  }
}

// Verify Rust backend message key references stay synchronized with en/backend.json.
if (baseFiles.includes('backend.json')) {
  const backendKeys = flattenKeys(JSON.parse(readFileSync(join(baseDir, 'backend.json'), 'utf8')))
  const rustDir = resolve(desktopDir, 'src-tauri/src')
  const serviceDirs = [
    resolve(desktopDir, '../../crates/service/runtime/src'),
    resolve(desktopDir, '../../crates/service/runtime-api/src'),
    resolve(desktopDir, '../../crates/service/control/src'),
  ]
  const rustFiles = []
  function walkRust(dir) {
    for (const entry of readdirSync(dir)) {
      const full = join(dir, entry)
      const st = statSync(full)
      if (st.isDirectory()) walkRust(full)
      else if (entry.endsWith('.rs') && !entry.endsWith('tests.rs')) rustFiles.push(full)
    }
  }
  walkRust(rustDir)
  for (const dir of serviceDirs) walkRust(dir)

  const usedKeys = new Set()
  const knownPrefixes = Object.keys(JSON.parse(readFileSync(join(baseDir, 'backend.json'), 'utf8')))
  const prefixPattern = knownPrefixes.join('|')
  const dottedKeyRe = new RegExp(`"((?:${prefixPattern})\\.[a-zA-Z0-9_]+(?:\\.[a-zA-Z0-9_]+)*)"`, 'g')
  const featureRe = /(?:unsupported_capability|vpn_unsupported)\(\s*"([a-zA-Z0-9_]+)"\s*\)/g
  for (const file of rustFiles) {
    const content = readFileSync(file, 'utf8')
    const rel = relative(resolve(desktopDir, '../..'), file).replace(/\\/g, '/')
    for (const m of content.matchAll(dottedKeyRe)) {
      const key = m[1]
      if (/\.(json|log|sqlite3|toml|yaml|yml|txt|db|sock|pid|pem|key|crt|der)$/.test(key)) continue
      usedKeys.add(key)
      if (!backendKeys.has(key)) fail(`[rust] Unknown backend.json key "${key}" in ${rel}`)
    }
    for (const m of content.matchAll(featureRe)) {
      const key = `capability.features.${m[1]}`
      usedKeys.add(key)
      if (!backendKeys.has(key)) fail(`[rust] Unknown capability feature key "${key}" in ${rel}`)
    }
  }
  for (const key of backendKeys.keys()) {
    if (!usedKeys.has(key)) fail(`[rust] Unused backend.json key "${key}"`)
  }
}

if (errors > 0) {
  console.error(`\ni18n check failed with ${errors} error(s).`)
  process.exit(1)
}
console.log(`i18n check passed (${baseFiles.length} namespaces verified across ${[BASE_LOCALE, ...TARGET_LOCALES].join(', ')}).`)
