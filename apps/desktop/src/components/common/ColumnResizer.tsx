import { useTranslation } from 'react-i18next'
import type { ColumnResizerProps } from '@/hooks/use-column-widths'
import { cn } from '@/lib/utils'

/** Right-edge divider on a table header column for drag-resizing column width; the host header cell must be positioned. */
export function ColumnResizer({ width, min, dragging, ...handlers }: ColumnResizerProps) {
  const { t } = useTranslation('common')
  return (
    <div
      role="separator"
      aria-orientation="vertical"
      aria-label={t('table.resizeColumn')}
      aria-valuenow={width}
      aria-valuemin={min}
      tabIndex={0}
      data-dragging={dragging || undefined}
      {...handlers}
      className="group/resizer absolute inset-y-0 right-0 z-10 flex w-3 translate-x-1/2 cursor-col-resize touch-none select-none justify-center outline-none"
    >
      <span
        className={cn(
          'my-auto h-4 w-px bg-border transition-[height,background-color]',
          'group-hover/resizer:h-full group-hover/resizer:bg-ring group-focus-visible/resizer:h-full group-focus-visible/resizer:bg-ring',
          dragging && 'h-full bg-ring',
        )}
      />
    </div>
  )
}
