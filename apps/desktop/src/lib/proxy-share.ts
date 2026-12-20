import type { ProxyNode, Settings } from '@/types'
import i18n from './i18n'
import { RESERVED_NAMES } from './proxies'
import { randomUuid } from './uuid'

export const MAX_QR_BYTES = 2000

export type ProxyShare = {
  uri?: string
  note?: string
  error?: string
}

export type UriImportItem = {
  line: number
  raw: string
  proxy?: ProxyNode
  error?: string
}

export function isQrTooLong(uri: string): boolean {
  return new TextEncoder().encode(uri).length > MAX_QR_BYTES
}

/** Collects all names occupied by proxies, endpoints, and proxy groups in the config. */
export function collectOutboundNames(settings: Pick<Settings, 'proxies' | 'endpoints' | 'proxyGroups'>): string[] {
  return [
    ...settings.proxies.map((item) => item.name),
    ...(settings.endpoints ?? []).map((item) => item.name),
    ...(settings.proxyGroups ?? []).map((item) => item.name),
  ]
}

function truncateChars(value: string, maxChars: number): string {
  return Array.from(value).slice(0, maxChars).join('')
}

/** Generates a proxy name that does not collide with existing outbounds or built-in policies, and registers it in `takenLower`. */
export function resolveUniqueProxyName(desired: string, takenLower: Set<string>): string {
  const raw = desired.trim() || i18n.t('proxies:share.defaultImportedName')
  const normalized = raw.toLowerCase().startsWith('tag:') ? i18n.t('proxies:share.tagPrefixName', { name: raw }) : raw
  const base = truncateChars(normalized, 64)
  const isTaken = (name: string) => {
    const lower = name.toLowerCase()
    return takenLower.has(lower) || RESERVED_NAMES.includes(name.toUpperCase())
  }
  if (!isTaken(base)) {
    takenLower.add(base.toLowerCase())
    return base
  }
  for (let suffix = 2; ; suffix++) {
    const tail = ` ${suffix}`
    const head = truncateChars(base, Math.max(1, 64 - Array.from(tail).length))
    const candidate = `${head}${tail}`
    if (!isTaken(candidate)) {
      takenLower.add(candidate.toLowerCase())
      return candidate
    }
  }
}

/** Normalizes batch-parsed nodes: assigns fresh IDs, resolves name collisions automatically, and aggregates invalid-line errors. */
export function prepareImportedProxies(
  items: UriImportItem[],
  existingNames: Iterable<string>,
): {
  proxies: ProxyNode[]
  errors: Array<{ line: number; message: string }>
  renamedCount: number
} {
  const takenLower = new Set<string>()
  for (const name of existingNames) {
    const trimmed = name.trim()
    if (trimmed) takenLower.add(trimmed.toLowerCase())
  }
  const proxies: ProxyNode[] = []
  const errors: Array<{ line: number; message: string }> = []
  let renamedCount = 0

  for (const item of items) {
    if (item.proxy) {
      const uniqueName = resolveUniqueProxyName(item.proxy.name, takenLower)
      if (uniqueName !== item.proxy.name) renamedCount++
      proxies.push({
        ...item.proxy,
        id: randomUuid(),
        name: uniqueName,
      })
    } else if (item.error) {
      errors.push({ line: item.line, message: item.error })
    }
  }
  return { proxies, errors, renamedCount }
}
