import { useSyncExternalStore } from 'react'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { clearSiteCategories } from './geo'
import { clearIpInfo } from './ip-info'
import { remoteAddress } from './remote-backends'

type GeoFile = { bytes: number; modified: number | null; valid: boolean; source: 'local' | 'default' | 'provider' }
export type GeoStatus = Record<'ip' | 'site' | 'asn', GeoFile | null>
type GeoState = {
  status?: GeoStatus
  checkFailed?: boolean
  action?: 'download' | 'import'
  result?: 'downloaded' | 'unchanged' | 'downloadFailed' | 'imported' | 'importedNeedsExtension' | 'importFailed' | 'fileTooLarge'
  error?: string
  revision: number
}

export const localGeo = isTauri() && !remoteAddress
let state: GeoState = { revision: 0 }
const subscribers = new Set<() => void>()
function publish(patch: Partial<GeoState>) {
  state = { ...state, ...patch }
  subscribers.forEach(notify => notify())
}

let requestId = 0
async function refresh(force = false) {
  const id = ++requestId
  const status = await invoke<GeoStatus>('geo_data_status').catch(() => undefined)
  if (id !== requestId) return
  if (force || JSON.stringify(status) !== JSON.stringify(state.status)) {
    clearSiteCategories()
    clearIpInfo()
    publish({ status, checkFailed: !status, revision: state.revision + 1 })
  } else if (!status) {
    publish({ checkFailed: true })
  }
}

function checkStatus() {
  if (!state.action) void refresh()
}

function subscribe(notify: () => void) {
  if (!isTauri()) return () => {}
  subscribers.add(notify)
  if (subscribers.size === 1) {
    checkStatus()
    window.addEventListener('focus', checkStatus)
    window.addEventListener('cage-providers-updated', checkStatus)
  }
  return () => {
    subscribers.delete(notify)
    if (!subscribers.size) {
      window.removeEventListener('focus', checkStatus)
      window.removeEventListener('cage-providers-updated', checkStatus)
    }
  }
}

export function useGeoData() {
  const current = useSyncExternalStore(subscribe, () => state)
  return {
    ...current,
    missingIp: localGeo && !!current.status && !current.status.ip?.valid,
    ready: !!current.status?.ip?.valid && !!current.status.site?.valid,
  }
}

export async function downloadGeo() {
  if (!localGeo || state.action) return
  publish({ action: 'download', result: undefined, error: undefined })
  try {
    const changed = await invoke<boolean>('providers', { request: { operation: 'updateGeo' } })
    await refresh(true)
    window.dispatchEvent(new Event('cage-providers-updated'))
    const ready = state.status?.ip?.valid && state.status.site?.valid
    publish({ result: !ready ? 'downloadFailed' : changed ? 'downloaded' : 'unchanged' })
  } catch (error) {
    await refresh()
    publish({ result: 'downloadFailed', error: String(error) })
  } finally {
    publish({ action: undefined })
  }
}

export async function importGeo(file: File, usesExtension: boolean) {
  if (state.action) return
  if (file.size > 64 * 1024 * 1024) {
    publish({ result: 'fileTooLarge', error: undefined })
    return
  }
  publish({ action: 'import', result: undefined, error: undefined })
  try {
    const error = await invoke<string | null>('import_geo_data', await file.arrayBuffer(), {
      headers: { 'x-cage-geo-file': file.name.toLowerCase() },
    })
    await refresh(true)
    publish(error && usesExtension ? { result: 'importedNeedsExtension', error } : { result: 'imported' })
  } catch (error) {
    publish({ result: 'importFailed', error: String(error) })
  } finally {
    publish({ action: undefined })
  }
}
