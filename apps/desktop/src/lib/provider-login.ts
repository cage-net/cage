import { invoke, isTauri } from '@tauri-apps/api/core'
import { backend } from '@/lib/backend'
import type { ConfigDocument, ProviderSource } from '@/lib/config-v1.generated'
import i18n from '@/lib/i18n'
import { activeProfile, editProfile, readProfiles } from '@/lib/profiles'
import { refreshProviderSource, sourceId } from '@/lib/providers'
import { initialSettings, toEngineConfig } from '@/lib/settings'
import type { DiscoveryDocument } from '@/types'

export function supportsProviderLogin(discovery: DiscoveryDocument): boolean {
  const auth = discovery.capabilities.auth
  return Boolean(isTauri() && auth?.methods?.includes('oauth2_pkce') &&
    auth.authorizationServer && auth.clientId && discovery.capabilities.nodes)
}

export async function signInToProvider(discovery: DiscoveryDocument, attempt: string): Promise<string> {
  const auth = discovery.capabilities.auth
  const resource = discovery.capabilities.nodes?.endpoint
  if (!supportsProviderLogin(discovery) || !auth?.authorizationServer || !auth.clientId || !resource) {
    throw new Error(i18n.t('proxies:providers.errors.browserLoginUnsupported'))
  }
  return invoke('provider_sign_in', { attempt, issuer: auth.authorizationServer, clientId: auth.clientId, resource })
}

export function cancelProviderLogin(attempt: string): Promise<void> {
  return invoke('cancel_provider_sign_in', { attempt })
}

export async function addDiscoveredProvider(
  discovery: DiscoveryDocument,
  credentials: Pick<ProviderSource, 'authorization' | 'oauthCredentialId'>,
): Promise<void> {
  const endpoint = discovery.capabilities.nodes?.endpoint
  if (!backend || !endpoint) throw new Error(i18n.t('proxies:providers.errors.noNodeSubscription'))
  const saved = await backend.savedConfig()
  const status = await backend.status()
  const profiles = await readProfiles((saved as ConfigDocument | null) ?? toEngineConfig(initialSettings(true)))
  const profile = activeProfile(profiles)
  if (!profile) throw new Error(i18n.t('proxies:errors.readCurrentProfileFailed'))

  const sources = profile.config.provider?.sources ?? []
  const previous = sources.find(source => source.url === endpoint)
  const id = previous?.id ?? sourceId(discovery.provider.id, new Set(sources.map(source => source.id)))
  const source: ProviderSource = {
    ...previous,
    id,
    name: discovery.provider.name || new URL(discovery.issuer).hostname,
    url: endpoint,
    authorization: credentials.authorization,
    oauthCredentialId: credentials.oauthCredentialId,
    updateIntervalHours: previous?.updateIntervalHours ?? discovery.provider.updateIntervalHours ?? 24,
  }
  const config = {
    ...profile.config,
    provider: {
      ...profile.config.provider,
      sources: previous ? sources.map(item => item.id === id ? source : item) : [...sources, source],
    },
  }
  await editProfile({ operation: 'save', id: profile.id, expected: profile.revision, config }, profile.id, status)
  await refreshProviderSource(id)
}
