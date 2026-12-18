import { useSyncExternalStore } from 'react'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { emit, listen } from '@tauri-apps/api/event'
import { createLocaleStore, parseLocalePreference, type LocalePreference } from '@/lib/i18n'

const LOCALE_CHANGED_EVENT = 'locale-changed'

const store = createLocaleStore(window)

let unlistenEvent: (() => void) | undefined

if (isTauri()) {
  const pushNativeLocale = (preference: LocalePreference, locale: string) => {
    void invoke('set_locale', { preference, locale }).catch(() => {})
  }

  void store.ready.then(() => {
    const current = store.getSnapshot()
    pushNativeLocale(current.preference, current.locale)
  })

  void listen<{ preference?: string }>(LOCALE_CHANGED_EVENT, ({ payload }) => {
    const next = parseLocalePreference(payload?.preference)
    if (next !== store.getSnapshot().preference) {
      void store.syncExternal(next)
    }
  }).then((stop) => {
    unlistenEvent = stop
  }).catch(() => {})
}

if (import.meta.hot) {
  import.meta.hot.dispose(() => {
    unlistenEvent?.()
    store.dispose()
  })
}

export const localeReady = store.ready

export async function setLocalePreference(next: LocalePreference): Promise<void> {
  await store.setPreference(next)
  if (isTauri()) {
    const current = store.getSnapshot()
    void invoke('set_locale', { preference: current.preference, locale: current.locale }).catch(() => {})
    void emit(LOCALE_CHANGED_EVENT, { preference: current.preference }).catch(() => {})
  }
}

export function useLocale() {
  const { preference, locale } = useSyncExternalStore(store.subscribe, store.getSnapshot)
  return { preference, locale, setPreference: setLocalePreference }
}
