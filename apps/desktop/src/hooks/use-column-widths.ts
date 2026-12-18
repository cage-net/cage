import { useRef, useState, type KeyboardEvent, type PointerEvent } from 'react'

export interface ColumnSpec {
  key: string
  /** Default width; when omitted, the column flexes to fill remaining space. */
  width?: number
  min: number
}

const KEY_STEP = 16

function loadWidths(storageKey: string, columns: ColumnSpec[]) {
  let saved: Record<string, unknown> = {}
  try {
    const value: unknown = JSON.parse(localStorage.getItem(storageKey) ?? '{}')
    if (value && typeof value === 'object') saved = value as Record<string, unknown>
  } catch {
    /* No saved column widths. */
  }
  const widths: Record<string, number> = {}
  for (const column of columns) {
    if (column.width === undefined) continue
    const value = saved[column.key]
    widths[column.key] = typeof value === 'number' && Number.isFinite(value)
      ? Math.max(column.min, Math.round(value))
      : column.width
  }
  return widths
}

/**
 * Resizable table columns: drag header dividers to resize, double-click to reset to default width,
 * or use arrow keys to nudge; widths are persisted locally under `storageKey`.
 * Dividers on either side of a flexible column resize the adjacent fixed-width column.
 */
export function useColumnWidths(storageKey: string, columns: ColumnSpec[]) {
  const [widths, setWidths] = useState(() => loadWidths(storageKey, columns))
  const [dragging, setDragging] = useState<string | null>(null)
  const drag = useRef<{ startX: number; start: number } | null>(null)

  const resize = (column: ColumnSpec, width: number, persist = false) => {
    const next = { ...widths, [column.key]: Math.max(column.min, Math.round(width)) }
    setWidths(next)
    if (!persist) return
    try { localStorage.setItem(storageKey, JSON.stringify(next)) }
    catch { /* When storage is unavailable, column widths persist only for the current session. */ }
  }

  const minWidth = columns.reduce((sum, column) => sum + (widths[column.key] ?? column.min), 0)

  /** Resize handle props for the divider on the right side of column `index`. */
  const resizer = (index: number) => {
    const fixed = columns[index].width !== undefined
    const column = fixed ? columns[index] : columns[index + 1]
    const sign = fixed ? 1 : -1
    const widthAt = (x: number) => drag.current ? drag.current.start + sign * (x - drag.current.startX) : widths[column.key]
    const end = (event: PointerEvent<HTMLElement>, persist: boolean) => {
      if (!drag.current) return
      if (persist) resize(column, widthAt(event.clientX), true)
      drag.current = null
      setDragging(null)
      document.documentElement.style.cursor = ''
      if (event.currentTarget.hasPointerCapture(event.pointerId)) {
        event.currentTarget.releasePointerCapture(event.pointerId)
      }
    }

    return {
      width: widths[column.key],
      min: column.min,
      dragging: dragging === column.key,
      onPointerDown: (event: PointerEvent<HTMLElement>) => {
        if (event.button !== 0) return
        event.preventDefault()
        event.currentTarget.setPointerCapture(event.pointerId)
        drag.current = { startX: event.clientX, start: widths[column.key] }
        setDragging(column.key)
        document.documentElement.style.cursor = 'col-resize'
      },
      onPointerMove: (event: PointerEvent<HTMLElement>) => {
        if (drag.current) resize(column, widthAt(event.clientX))
      },
      onPointerUp: (event: PointerEvent<HTMLElement>) => end(event, true),
      onPointerCancel: (event: PointerEvent<HTMLElement>) => end(event, true),
      onDoubleClick: () => resize(column, column.width!, true),
      onKeyDown: (event: KeyboardEvent<HTMLElement>) => {
        const step = event.key === 'ArrowRight' ? KEY_STEP : event.key === 'ArrowLeft' ? -KEY_STEP : 0
        if (!step) return
        event.preventDefault()
        resize(column, widths[column.key] + sign * step, true)
      },
    }
  }

  return { widths, minWidth, resizer }
}

export type ColumnResizerProps = ReturnType<ReturnType<typeof useColumnWidths>['resizer']>
