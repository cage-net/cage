import type { EndpointNode, ProxyConfig, ProxyGroup, ProxyNode } from '@/types'
import { backend } from './backend'
import i18n from './i18n'

export type OutboundResource = 'proxy' | 'group' | 'endpoint'
type Outbound = ProxyNode | ProxyGroup | EndpointNode
export type OutboundEdit = { config: ProxyConfig; resource: OutboundResource; original: string; replacement?: Outbound }
export type OutboundEditResult = {
  references: { rules: number; dialers: number; groups: string[]; routing: number; providers: number }
  config?: ProxyConfig
}

export async function editOutbound(request: OutboundEdit): Promise<OutboundEditResult> {
  if (backend) return backend.editOutbound(request)
  const { previewOutboundEdit } = await import('./mock/outbound-edit')
  return previewOutboundEdit(request)
}

export async function renamedOutbound(config: ProxyConfig, resource: OutboundResource, original: string, replacement: Outbound) {
  const result = await editOutbound({ config, resource, original, replacement })
  if (!result.config) throw new Error(i18n.t('common:form.saveFailed'))
  return result.config
}

export async function deletionReason(config: ProxyConfig, resource: OutboundResource, original: string): Promise<string | null> {
  const { references } = await editOutbound({ config, resource, original })
  if (references.groups.length) return i18n.t('proxies:deletion.inGroups', { name: original, groups: [...new Set(references.groups)].join(i18n.t('proxies:listSeparator')) })
  if (references.routing) return i18n.t('proxies:deletion.inRouting', { name: original, count: references.routing })
  if (references.dialers) return i18n.t('proxies:deletion.inDialers', { name: original, count: references.dialers })
  if (references.providers) return i18n.t('proxies:deletion.inProviders', { name: original })
  if (references.rules) return i18n.t('proxies:deletion.inRules', { name: original, count: references.rules })
  return null
}
