import { invoke } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { useSyncExternalStore } from 'react'

export type ProviderAppLink =
  | { kind: 'addProvider'; url: string; host: string; name: string | null; id: string | null; format: string | null; interval: number | null; authMode: string | null }
  | { kind: 'discoverProvider'; host: string }

type AppLink = ProviderAppLink | { kind: 'open' }

let pending: ProviderAppLink | null = null
const listeners = new Set<() => void>()

function update(link: ProviderAppLink | null) {
  pending = link
  for (const listener of listeners) listener()
}

function subscribe(listener: () => void) {
  listeners.add(listener)
  return () => { listeners.delete(listener) }
}

export function useProviderAppLink() {
  return useSyncExternalStore(subscribe, () => pending)
}

export function consumeProviderAppLink(link: ProviderAppLink) {
  if (pending !== link) return false
  update(null)
  return true
}

export function listenForAppLinks(open: (link: AppLink) => void) {
  let requests = Promise.resolve()
  const drain = () => {
    requests = requests.then(async () => {
      const link = await invoke<AppLink | null>('take_app_link')
      if (!link) return
      update(link.kind === 'open' ? null : link)
      open(link)
    }).catch((error) => { console.warn('Unable to receive a Cage link', error) })
  }
  void listen('app-link-received', drain).then(drain).catch((error) => {
    console.warn('Unable to listen for Cage links', error)
  })
}
