import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, Copy } from 'lucide-react'
import { useCopy } from '@/hooks/use-copy'
import { cn } from '@/lib/utils'

interface CopyableProps {
  value: string
  children?: ReactNode
  truncate?: boolean
  /** Always show the copy button; defaults to showing on hover. */
  persistent?: boolean
  className?: string
  actions?: ReactNode
}

/** Selectable text followed by a copy button that briefly displays a checkmark after copying. */
export function Copyable({ value, children, truncate, persistent, className, actions }: CopyableProps) {
  const { t } = useTranslation('common')
  const { copied, copy } = useCopy()
  const done = copied !== null

  return (
    <span className={cn('group/copy inline-flex max-w-full items-center gap-1 align-middle', className)}>
      <span className={cn('min-w-0 select-text', truncate ? 'truncate' : 'break-all')}>{children ?? value}</span>
      <button
        type="button"
        aria-label={done ? t('actions.copied') : t('actions.copy')}
        title={done ? t('actions.copied') : t('actions.copy')}
        onClick={(event) => {
          event.stopPropagation()
          void copy(value)
        }}
        className={cn(
          'inline-flex size-5 shrink-0 cursor-pointer items-center justify-center rounded text-muted-foreground transition-opacity outline-none hover:bg-muted hover:text-foreground focus-visible:opacity-100 focus-visible:ring-1 focus-visible:ring-brand',
          !persistent && !done && 'opacity-0 group-hover/copy:opacity-100',
        )}
      >
        {done ? <Check className="size-3.5 text-emerald-600" /> : <Copy className="size-3.5" />}
      </button>
      {actions}
    </span>
  )
}
