import { useEffect, useState } from 'react'
import { createPortal } from 'react-dom'
import type { StatusSlot, StatusSlotState } from '@/lib/proxy-status-bars'
import { cn } from '@/lib/utils'

const SLOT_COLORS: Record<StatusSlotState, string> = {
  empty: 'bg-muted-foreground/15 dark:bg-muted-foreground/20',
  ok: 'bg-success',
  degraded: 'bg-amber-500 dark:bg-amber-400',
  failed: 'bg-destructive',
  unavailable: 'bg-muted-foreground/40',
}

type HoveredSlot = {
  index: number
  tooltip: string
  left: number
  top: number
  bottom: number
}

export function ProxyStatusBars({ bars, className }: { bars: { summary: string; slots: StatusSlot[] }; className?: string }) {
  const [hovered, setHovered] = useState<HoveredSlot | null>(null)

  useEffect(() => {
    if (!hovered) return
    const dismiss = () => setHovered(null)
    window.addEventListener('scroll', dismiss, { capture: true, passive: true })
    window.addEventListener('resize', dismiss, { passive: true })
    return () => {
      window.removeEventListener('scroll', dismiss, { capture: true })
      window.removeEventListener('resize', dismiss)
    }
  }, [hovered])

  const placeBelow = hovered ? hovered.top < 72 : false

  return (
    <div
      role="img"
      aria-label={bars.summary}
      onMouseLeave={() => setHovered(null)}
      className={cn('flex shrink-0 items-center', className)}
    >
      {bars.slots.map((slot, index) => (
        <span
          key={index}
          onMouseEnter={(event) => {
            const rect = event.currentTarget.getBoundingClientRect()
            setHovered({
              index,
              tooltip: slot.tooltip,
              left: rect.left + rect.width / 2,
              top: rect.top,
              bottom: rect.bottom,
            })
          }}
          className="px-[1.5px] py-1"
        >
          <span
            className={cn(
              'block h-4 w-1 transition-transform duration-100',
              SLOT_COLORS[slot.state],
              hovered?.index === index && 'scale-y-125',
            )}
          />
        </span>
      ))}
      {hovered && createPortal(
        <div
          role="tooltip"
          style={{
            left: hovered.left,
            top: placeBelow ? hovered.bottom + 8 : hovered.top - 8,
          }}
          className={cn(
            'pointer-events-none fixed z-50 -translate-x-1/2 whitespace-nowrap rounded-md bg-popover px-2.5 py-1 text-xs text-popover-foreground shadow-md ring-1 ring-border select-none',
            !placeBelow && '-translate-y-full',
          )}
        >
          {hovered.tooltip}
        </div>,
        document.body,
      )}
    </div>
  )
}
