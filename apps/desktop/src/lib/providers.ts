import { useCallback, useEffect, useState } from 'react'
import { backend } from './backend'
import { normalizeNodeLabel } from './countries'
import i18n from './i18n'
import type { NamedScript, Provider, ProviderSnapshot, ProxyNode, RuleSet } from '@/types'

export const resourceName = (resource: {
  name: string
  displayName?: string
}) => resource.displayName ?? resource.name
export const nodeName = (resource: { name: string; displayName?: string; country?: string }) => normalizeNodeLabel(resourceName(resource), resource.country).name
export const resourceRef = (
  provider: string,
  resource: { id?: string; name: string },
) => `${provider}/${resource.id ?? resource.name}`

export function sourceId(preferred: string | undefined, used: Set<string>): string {
  const slug = preferred?.toLowerCase().replace(/[^a-z0-9_-]/g, '-')
  const base = slug && /^[a-z]/.test(slug) && !['local', 'all', 'direct', 'reject', 'pass'].includes(slug)
    ? slug.slice(0, 26)
    : 'provider'
  for (let suffix = 1; ; suffix++) {
    const candidate = suffix === 1 ? base : `${base}-${suffix}`
    if (!used.has(candidate)) return candidate
  }
}

export async function refreshProviderSource(id: string): Promise<ProviderSnapshot> {
  if (!backend) throw new Error(i18n.t('proxies:errors.backendUnavailable'))
  try {
    const snapshots = await backend.providers({ operation: 'update', id })
    const updated = snapshots.find(snapshot => snapshot.id === id)
    if (updated?.error) throw new Error(updated.error)
    if (!updated?.lastUpdatedAt) throw new Error(i18n.t('proxies:providers.errors.notFetchedYet'))
    return updated
  } finally {
    window.dispatchEvent(new Event('cage-providers-updated'))
  }
}

export function remoteResources(
  providers: Provider[],
  snapshots: ProviderSnapshot[],
) {
  const proxies: ProxyNode[] = []
  const ruleSets: RuleSet[] = []
  const scripts: NamedScript[] = []
  for (const provider of providers) {
    const snapshot = snapshots.find(
      (s) => s.id === provider.id && s.url === provider.url,
    )
    if (!snapshot?.lastUpdatedAt) continue
    for (const proxy of snapshot.resources.proxies)
      proxies.push({
        ...proxy,
        id: snapshot.nodeIds?.[resourceRef(provider.id, proxy)] ?? proxy.id,
        name: resourceRef(provider.id, proxy),
        dialer: !proxy.dialer || proxy.dialer.toUpperCase() === 'DIRECT' ? proxy.dialer : (() => {
          const upstream = snapshot.resources.proxies.find((p) => p.name.toLowerCase() === proxy.dialer!.toLowerCase() || p.id?.toLowerCase() === proxy.dialer!.toLowerCase())
          return upstream ? resourceRef(provider.id, upstream) : proxy.dialer
        })(),
        displayName: proxy.name,
        providerId: provider.id,
        providerName: provider.name,
        tags: proxy.tags ?? [],
      })
    for (const set of snapshot.resources.ruleSets)
      ruleSets.push({
        ...set,
        name: resourceRef(provider.id, set),
        displayName: set.name,
        providerId: provider.id,
        providerName: provider.name,
      })
    for (const script of snapshot.resources.scripts ?? [])
      scripts.push({
        ...script,
        name: resourceRef(provider.id, script),
        displayName: script.name,
        providerId: provider.id,
        providerName: provider.name,
      })
  }
  return { proxies, ruleSets, scripts }
}

export function useProviders(providers: Provider[] = []) {
  const [snapshots, setSnapshots] = useState<ProviderSnapshot[]>([])
  const [error, setError] = useState<string | null>(null)
  const [updating, setUpdating] = useState<string | null>(null)
  const key = JSON.stringify(providers.map(({ id, url, format }) => [id, url, format ?? 'auto']))
  const read = useCallback(async () => {
    if (!backend) return
    try {
      setSnapshots(await backend.providers({ operation: 'read' }))
      setError(null)
    } catch (reason) {
      setError(String(reason))
    }
  }, [])
  useEffect(() => {
    if (!providers.length) return
    let active = true
    const load = async () => {
      if (!backend) return
      try {
        const data = await backend.providers({ operation: 'read' })
        if (active) {
          setSnapshots(data)
          setError(null)
        }
      } catch (reason) {
        if (active) setError(String(reason))
      }
    }
    void load()
    const timer = setInterval(() => void load(), 5000)
    window.addEventListener('cage-providers-updated', load)
    return () => {
      active = false
      clearInterval(timer)
      window.removeEventListener('cage-providers-updated', load)
    }
  }, [key, providers.length]) // Content changes do not alter source definitions; refresh on a fixed interval.
  const update = async (id: string) => {
    if (!backend || updating) return
    setUpdating(id)
    setError(null)
    try {
      setSnapshots(await backend.providers({ operation: 'update', id }))
      window.dispatchEvent(new Event('cage-providers-updated'))
    } catch (reason) {
      setError(String(reason))
    } finally {
      setUpdating(null)
    }
  }
  return {
    snapshots,
    error,
    updating,
    update,
    read,
    ...remoteResources(providers, snapshots),
  }
}

export function providerUpdateLabel(value?: import('@/types').ProviderUpdate) {
  if (!value || value.mode === 'direct') return i18n.t('proxies:providers.update.direct')
  const outbound = value.outbound || i18n.t('proxies:providers.update.noOutbound')
  return value.mode === 'direct-first' ? i18n.t('proxies:providers.update.directFirstWithOutbound', { outbound }) : outbound
}
