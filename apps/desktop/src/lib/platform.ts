import { isTauri } from '@tauri-apps/api/core'

export const isWindowsDesktop = isTauri() && /Windows/.test(navigator.userAgent)
export const isMacDesktop = isTauri() && /Mac/.test(navigator.userAgent)
