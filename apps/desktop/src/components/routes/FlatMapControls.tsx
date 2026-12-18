import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Minus, Plus, RotateCcw, X } from 'lucide-react'
import { MAX_ZOOM, MIN_ZOOM, type RouteCanvasHover } from './RouteCanvas'

const ZOOM_STEP = 0.25

/** Floating tooltip that automatically flips quadrants based on the canvas hover position. */
export function MapTooltip({
  hover,
  className = 'max-w-64',
  children,
}: {
  hover: RouteCanvasHover
  className?: string
  children: ReactNode
}) {
  const style = {
    left: hover.x > hover.width * 0.62 ? hover.x - 12 : hover.x + 12,
    top: hover.y < 84 ? hover.y + 12 : hover.y - 12,
    transform: `translate(${hover.x > hover.width * 0.62 ? '-100%' : '0'}, ${hover.y < 84 ? '0' : '-100%'})`,
  }
  return (
    <div
      className={`pointer-events-none absolute z-20 rounded-md bg-popover px-2.5 py-2 text-xs text-popover-foreground shadow-sm ring-1 ring-border ${className}`}
      style={style}
    >
      {children}
    </div>
  )
}

/** Active focus indicator with clear button in the top-left corner of the map. */
export function MapFocusBadge({ label, onClear }: { label: string; onClear: () => void }) {
  const { t } = useTranslation('shell')
  return (
    <div className="absolute top-3 left-3 z-10 flex items-center gap-1.5 rounded-lg bg-background/80 px-2.5 py-1 text-xs text-foreground backdrop-blur-sm ring-1 ring-border">
      <span className="max-w-52 truncate">{t('routes.focused', { label })}</span>
      <button
        type="button"
        onClick={onClear}
        aria-label={t('routes.clearFocus')}
        className="cursor-pointer rounded p-0.5 text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
      >
        <X className="size-3.5" />
      </button>
    </div>
  )
}

/** Zoom and view-reset controls in the bottom-right corner of the flat map. */
export function FlatMapZoomControls({
  zoom,
  onZoomChange,
  onReset,
}: {
  zoom: number
  onZoomChange: (next: number) => void
  onReset: () => void
}) {
  const { t } = useTranslation('shell')
  return (
    <div className="absolute right-3 bottom-3 z-10 flex items-center gap-0.5 rounded-lg bg-background/80 p-1 backdrop-blur-sm ring-1 ring-border">
      <button
        type="button"
        onClick={() => onZoomChange(Math.max(MIN_ZOOM, Math.round((zoom - ZOOM_STEP) * 100) / 100))}
        disabled={zoom <= MIN_ZOOM}
        aria-label={t('routes.zoomOut')}
        title={t('routes.zoomOut')}
        className="flex size-7 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:cursor-default disabled:opacity-40"
      >
        <Minus className="size-3.5" />
      </button>
      <button
        type="button"
        onClick={() => onZoomChange(Math.min(MAX_ZOOM, Math.round((zoom + ZOOM_STEP) * 100) / 100))}
        disabled={zoom >= MAX_ZOOM}
        aria-label={t('routes.zoomIn')}
        title={t('routes.zoomIn')}
        className="flex size-7 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground disabled:cursor-default disabled:opacity-40"
      >
        <Plus className="size-3.5" />
      </button>
      <button
        type="button"
        onClick={onReset}
        aria-label={t('routes.resetView')}
        title={t('routes.resetView')}
        className="flex size-7 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
      >
        <RotateCcw className="size-3.5" />
      </button>
    </div>
  )
}
