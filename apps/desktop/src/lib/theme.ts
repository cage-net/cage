export type ThemePreference = 'system' | 'light' | 'dark'

export const THEME_STORAGE_KEY = 'cage-theme'

function parseTheme(value: string | null): ThemePreference {
  return value === 'light' || value === 'dark' ? value : 'system'
}

export function createThemeStore(target: Window) {
  const media = target.matchMedia('(prefers-color-scheme: dark)')
  const listeners = new Set<() => void>()
  const read = () => {
    try { return parseTheme(target.localStorage.getItem(THEME_STORAGE_KEY)) }
    catch { return 'system' as const }
  }
  let preference = read()
  const apply = () => {
    const dark = preference === 'dark' || (preference === 'system' && media.matches)
    target.document.documentElement.classList.toggle('dark', dark)
    target.document.documentElement.style.colorScheme = dark ? 'dark' : 'light'
  }
  const update = (next: ThemePreference) => {
    preference = next
    apply()
    listeners.forEach((listener) => listener())
  }
  const sync = (event: StorageEvent) => {
    if (event.storageArea === target.localStorage && (event.key === THEME_STORAGE_KEY || event.key === null)) {
      update(read())
    }
  }
  apply()
  media.addEventListener('change', apply)
  target.addEventListener('storage', sync)
  return {
    getSnapshot: () => preference,
    subscribe: (listener: () => void) => {
      listeners.add(listener)
      return () => { listeners.delete(listener) }
    },
    setPreference: (next: ThemePreference) => {
      try { target.localStorage.setItem(THEME_STORAGE_KEY, next) }
      catch { /* When storage is unavailable, still allow changing appearance for the current window. */ }
      update(next)
    },
    dispose: () => {
      media.removeEventListener('change', apply)
      target.removeEventListener('storage', sync)
      listeners.clear()
    },
  }
}
