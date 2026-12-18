import { useEffect, useRef, useState, type PointerEvent } from 'react'
import { cn } from '@/lib/utils'

type Pending = { from: number; startY: number; y: number; to: number; active: boolean }

/**
 * Drag-to-reorder for lists: hold the drag handle and drag vertically; release to commit via `onMove(from, to)`, or press Escape to cancel.
 * Bind `listRef` to the list container and mark each row with `data-sort-row`; auto-scrolls when dragging near scroll container edges.
 */
export function useDragSort<T extends HTMLElement>({
  disabled,
  onMove,
}: {
  disabled?: boolean
  onMove: (from: number, to: number) => void
}) {
  const listRef = useRef<T>(null)
  const pending = useRef<Pending | null>(null)
  const [drag, setDrag] = useState<{ from: number; to: number } | null>(null)

  const update = (y: number) => {
    const current = pending.current
    const rows = listRef.current?.querySelectorAll<HTMLElement>('[data-sort-row]')
    if (!current || !rows?.length) return
    current.y = y
    if (!current.active && Math.abs(y - current.startY) < 4) return
    current.active = true
    let before = rows.length
    for (let index = 0; index < rows.length; index++) {
      const rect = rows[index].getBoundingClientRect()
      if (y < rect.top + rect.height / 2) {
        before = index
        break
      }
    }
    current.to = before > current.from ? before - 1 : before
    setDrag((state) => state?.from === current.from && state.to === current.to
      ? state : { from: current.from, to: current.to })
  }

  const finish = (event: PointerEvent<HTMLElement>, cancelled = false) => {
    const current = pending.current
    pending.current = null
    setDrag(null)
    if (event.currentTarget.hasPointerCapture(event.pointerId)) {
      event.currentTarget.releasePointerCapture(event.pointerId)
    }
    if (cancelled || disabled || !current?.active || current.from === current.to) return
    onMove(current.from, current.to)
  }

  useEffect(() => {
    if (!drag) return
    let scrollParent = listRef.current?.parentElement ?? null
    while (scrollParent && !/(auto|scroll)/.test(getComputedStyle(scrollParent).overflowY)) {
      scrollParent = scrollParent.parentElement
    }
    let frame = 0
    const scroll = () => {
      const current = pending.current
      if (!current) return
      if (scrollParent) {
        const rect = scrollParent.getBoundingClientRect()
        const edge = 40
        const speed = current.y < rect.top + edge
          ? -Math.min(12, (rect.top + edge - current.y) / 4)
          : current.y > rect.bottom - edge
            ? Math.min(12, (current.y - rect.bottom + edge) / 4) : 0
        if (speed) {
          scrollParent.scrollTop += speed
          update(current.y)
        }
      }
      frame = requestAnimationFrame(scroll)
    }
    const cancel = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        pending.current = null
        setDrag(null)
      }
    }
    frame = requestAnimationFrame(scroll)
    window.addEventListener('keydown', cancel)
    return () => {
      cancelAnimationFrame(frame)
      window.removeEventListener('keydown', cancel)
    }
  }, [drag])

  /** Pointer event handlers for the drag handle. */
  const handleProps = (position: number) => ({
    onPointerDown: (event: PointerEvent<HTMLElement>) => {
      if (disabled || !event.isPrimary || event.button !== 0) return
      event.preventDefault()
      event.currentTarget.focus()
      event.currentTarget.setPointerCapture(event.pointerId)
      pending.current = { from: position, startY: event.clientY, y: event.clientY, to: position, active: false }
    },
    onPointerMove: (event: PointerEvent<HTMLElement>) => update(event.clientY),
    onPointerUp: (event: PointerEvent<HTMLElement>) => finish(event),
    onPointerCancel: (event: PointerEvent<HTMLElement>) => finish(event, true),
    onLostPointerCapture: (event: PointerEvent<HTMLElement>) => finish(event, true),
  })

  /** Row classes: dims the dragged row and renders a drop indicator line. Rows must be positioned elements. */
  const rowClass = (position: number) => cn(
    drag?.from === position && 'opacity-40',
    drag && drag.to !== drag.from && drag.to === position && (
      drag.to < drag.from
        ? 'before:absolute before:inset-x-0 before:-top-1 before:h-0.5 before:bg-primary'
        : 'after:absolute after:inset-x-0 after:-bottom-1 after:h-0.5 after:bg-primary'
    )
  )

  return { listRef, handleProps, rowClass }
}

/** Moves the item at index `from` to index `to`. */
export function moveItem<T>(items: T[], from: number, to: number): T[] {
  const next = [...items]
  const [moved] = next.splice(from, 1)
  next.splice(to, 0, moved)
  return next
}
