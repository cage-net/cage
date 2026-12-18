import type { Backend } from './backend'
import type { ProxyStatus, Settings } from '../types'
import { i18n } from './i18n'
import { ruleFields } from './rules'

/** Connected UI only reloads config when the backend config changes; desktop startup may still use an offline draft. */
export async function readBackendConfig(
  backend: Pick<Backend, 'status' | 'savedConfig' | 'ownsConfig'>,
  previous?: ProxyStatus,
) {
  const status = await backend.status()
  const sameInstance = status.instanceId === previous?.instanceId
  const sameRevision = status.revision === previous?.revision
  if (previous && sameInstance && sameRevision && status.enabled === previous.enabled) return { status, config: null }
  const changedWhileDisabled = !!status.instanceId && sameInstance && !sameRevision
  if (!status.enabled && !backend.ownsConfig && !changedWhileDisabled) return { status, config: null }
  const config = await backend.savedConfig()
  if (status.enabled && config === null) throw new Error(i18n.t('profiles:errors.readCurrentConfigFailed'))
  // Config and status are fetched separately; verify no config update or backend restart occurred in between.
  const current = await backend.status()
  if (current.instanceId !== status.instanceId || current.revision !== status.revision || current.enabled !== status.enabled) {
    throw new Error(i18n.t('profiles:errors.backendConfigChanged'))
  }
  return { status: current, config }
}

/** Preserves locally modified rule fields as a draft while adopting backend-saved values for all other fields. */
export function preserveRuleDraft(current: Settings, applied: Settings, incoming: Settings): Settings {
  const draft = ruleFields(current)
  const baseline = ruleFields(applied)
  const next = { ...incoming }
  const preserve = <K extends keyof typeof draft>(field: K) => {
    if (JSON.stringify(draft[field]) !== JSON.stringify(baseline[field])) next[field] = current[field]
  }
  for (const field of Object.keys(draft) as (keyof typeof draft)[]) preserve(field)
  return next
}
