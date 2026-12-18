import type { ReactNode } from 'react'
import { Label } from '@/components/ui/label'
import { useFieldRowLayout } from '@/lib/field-layout'
import { cn } from '@/lib/utils'

/** Form field with label, control, and optional hint or trailing action; supports stacked and horizontal layouts. */
export function Field({
  id,
  label,
  hint,
  action,
  children,
  className,
}: {
  id?: string
  label: string
  hint?: string
  action?: ReactNode
  children: ReactNode
  className?: string
}) {
  if (useFieldRowLayout()) {
    return (
      <div className={cn('flex items-start justify-between gap-8 py-2.5', className)}>
        <div className="min-w-0 flex-1 pt-1.5">
          <Label htmlFor={id} className="text-[13px] font-normal">
            {label}
          </Label>
          {hint && <p className="mt-1 text-xs leading-relaxed text-muted-foreground">{hint}</p>}
        </div>
        <div className="w-72 shrink-0">{children}</div>
      </div>
    )
  }
  return (
    <div className={cn('space-y-1.5', className)}>
      {action ? (
        <div className="flex min-h-5 items-center justify-between gap-3">
          <Label htmlFor={id} className="text-xs font-normal text-muted-foreground">
            {label}
          </Label>
          {action}
        </div>
      ) : (
        <Label htmlFor={id} className="text-xs font-normal text-muted-foreground">
          {label}
        </Label>
      )}
      {children}
      {hint && <p className="text-xs text-muted-foreground">{hint}</p>}
    </div>
  )
}
