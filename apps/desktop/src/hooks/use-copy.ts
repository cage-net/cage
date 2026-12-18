import { useCallback, useEffect, useRef, useState } from 'react'

/** Writes text to the clipboard; `copied` tracks the most recently copied key and resets after `resetMs`. */
export function useCopy(resetMs = 1500) {
  const [copied, setCopied] = useState<string | null>(null)
  const timer = useRef<number | undefined>(undefined)

  useEffect(() => () => window.clearTimeout(timer.current), [])

  const copy = useCallback(
    async (text: string, key = text) => {
      try {
        await navigator.clipboard.writeText(text)
      } catch {
        return false
      }
      setCopied(key)
      window.clearTimeout(timer.current)
      timer.current = window.setTimeout(() => setCopied(null), resetMs)
      return true
    },
    [resetMs],
  )

  return { copied, copy }
}
