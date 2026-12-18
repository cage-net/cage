import type { ReactNode } from 'react'
import { cn } from '@/lib/utils'

/** Metric display item with a label, primary value, and optional detail text or color dot. */
export function Metric({
  label,
  value,
  detail,
  dot,
  inlineDetail = false,
  className,
}: {
  label: string
  value: ReactNode
  detail?: ReactNode
  dot?: string
  inlineDetail?: boolean
  className?: string
}) {
  return (
    <div className={cn('min-w-0 py-1', className)}>
      <div className={cn('flex items-center gap-1.5 text-xs text-muted-foreground', inlineDetail && 'justify-between gap-2')}>
        <span className="flex shrink-0 items-center gap-1.5">
          {dot && <span className={cn('size-2 shrink-0 rounded-[2px]', dot)} />}
          <span>{label}</span>
        </span>
        {inlineDetail && detail && (
          <span className="min-w-0 truncate text-right tabular-nums text-muted-foreground">{detail}</span>
        )}
      </div>
      <div className={cn('truncate text-2xl font-semibold tabular-nums text-foreground', inlineDetail ? 'mt-1' : 'mt-1.5')}>
        {value}
      </div>
      {!inlineDetail && detail && <div className="mt-1 truncate text-xs tabular-nums text-muted-foreground">{detail}</div>}
    </div>
  )
}
