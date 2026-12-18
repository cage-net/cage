import { useCallback, useEffect, useState } from 'react'
import type { ProxyLogEvent } from '@/types'
import { backend } from '@/lib/backend'

/** Subscribes to the backend proxy log stream, batching updates per animation frame and keeping only the latest 200 entries. */
export function useProxyLogs(initialEvents: ProxyLogEvent[]) {
  const [events, setEvents] = useState<ProxyLogEvent[]>(initialEvents)
  const [logError, setLogError] = useState('')

  useEffect(() => {
    if (!backend) return
    let closed = false
    let unsubscribe: (() => void) | null = null
    let frame = 0
    let pending: ProxyLogEvent[] = []

    const onEvent = (event: ProxyLogEvent) => {
      if (closed) return
      pending.push(event)
      // Animation frames may pause while the window is hidden; cap pending events to the latest 200 as well.
      if (pending.length > 200) pending.splice(0, pending.length - 200)
      if (frame) return
      frame = window.requestAnimationFrame(() => {
        const batch = pending
        pending = []
        frame = 0
        setEvents((current) => {
          const next = [...current]
          const positions = new Map(next.map((item, index) => [item.id, index]))
          for (const item of batch) {
            const index = positions.get(item.id)
            if (index === undefined) {
              positions.set(item.id, next.push(item) - 1)
            } else {
              next[index] = item
            }
          }
          return next.slice(-200)
        })
      })
    }

    void backend.subscribeLogs(onEvent)
      .then((cancel) => {
        if (closed) {
          cancel()
        } else {
          unsubscribe = cancel
          setLogError('')
        }
      })
      .catch((err) => {
        if (!closed) setLogError(String(err))
      })

    return () => {
      closed = true
      if (frame) window.cancelAnimationFrame(frame)
      unsubscribe?.()
    }
  }, [])

  const clearEvents = useCallback(() => {
    setEvents([])
    setLogError('')
  }, [])

  return { events, logError, clearEvents }
}
