import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { backend } from '../lib/backend'
import type { EventPage } from '../lib/runtime-events'
import { usePageVisible } from './use-page-visible'

/** Queries only events within the current chart window; skips unsupported requests on older backends. */
export function useRuntimeEvents(since?: number, until?: number) {
  const { t } = useTranslation('observability')
  const visible = usePageVisible()
  const [record, setRecord] = useState<{ key: string; page: EventPage | null; errorKey: 'events.markersUnsupported' | 'events.markersUnavailable' | '' } | null>(null)
  // Overview ticks every second; quantize to 10-second windows so markers do not cancel in-flight requests on every sample.
  const from = since === undefined ? undefined : Math.floor(since / 10_000) * 10_000
  const to = until === undefined ? undefined : Math.ceil(until / 10_000) * 10_000
  const key = JSON.stringify([from, to])
  useEffect(() => {
    if (!backend || !visible || from === undefined || to === undefined || to <= from) return
    let active = true
    let timer: ReturnType<typeof setTimeout>
    const load = async () => {
      try {
        const status = await backend!.status()
        if (!status.capabilities?.includes('runtimeEvents')) { if (active) setRecord({ key, page: null, errorKey: 'events.markersUnsupported' }); return }
        const page = await backend!.runtimeEvents({ operation: 'read', query: { since: Math.max(from, to - 7 * 86_400_000), until: to, limit: 200 } })
        if (active) setRecord({ key, page, errorKey: '' })
      } catch { if (active) setRecord({ key, page: null, errorKey: 'events.markersUnavailable' }) }
      finally { if (active) timer = setTimeout(load, 10_000) }
    }
    void load()
    return () => { active = false; clearTimeout(timer) }
  }, [from, to, key, visible])
  return record?.key === key ? { key: record.key, page: record.page, error: record.errorKey ? t(record.errorKey) : '' } : null
}
