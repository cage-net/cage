import { useSyncExternalStore } from 'react'

const subscribe = (onChange: () => void) => {
  document.addEventListener('visibilitychange', onChange)
  return () => document.removeEventListener('visibilitychange', onChange)
}

const isVisible = () => document.visibilityState === 'visible'

/** Whether the page is visible. Returns false when the window is hidden or minimized so polling pauses. */
export function usePageVisible() {
  return useSyncExternalStore(subscribe, isVisible)
}
