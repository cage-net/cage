import { useSyncExternalStore } from 'react'
import { isTauri } from '@tauri-apps/api/core'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { createThemeStore } from '../lib/theme'

// Apply theme before initial render; shared entry point for both the main window and tray panel.
const theme = createThemeStore(window)

if (isTauri()) {
  const syncWindow = () => {
    const preference = theme.getSnapshot()
    void getCurrentWindow().setTheme(preference === 'system' ? null : preference).catch(console.error)
  }
  syncWindow()
  theme.subscribe(syncWindow)
}

if (import.meta.hot) import.meta.hot.dispose(() => theme.dispose())

export function useTheme() {
  return { preference: useSyncExternalStore(theme.subscribe, theme.getSnapshot), setPreference: theme.setPreference }
}
