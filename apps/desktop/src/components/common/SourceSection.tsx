import type { ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Search, X } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'

export interface SourceFilterOption {
  id: string
  label: string
  count: number
  warn?: boolean
}

interface SourceFilterBarProps {
  label: string
  options: SourceFilterOption[]
  value: string
  onChange: (id: string) => void
  search?: {
    value: string
    onChange: (value: string) => void
    placeholder?: string
  }
  trailing?: ReactNode
  borderless?: boolean
}

/** Source filter pill bar and search input. */
export function SourceFilterBar({
  label,
  options,
  value,
  onChange,
  search,
  trailing,
  borderless,
}: SourceFilterBarProps) {
  const { t } = useTranslation('common')
  return (
    <div className="flex flex-wrap items-center justify-between gap-2.5">
      <div role="tablist" aria-label={label} className="flex flex-wrap items-center gap-1.5">
        {options.map((option) => {
          const active = option.id === value
          return (
            <button
              key={option.id}
              type="button"
              role="tab"
              aria-selected={active}
              onClick={() => onChange(option.id)}
              className={cn(
              'inline-flex h-8 cursor-pointer items-center gap-1.5 rounded-lg px-2.5 text-xs font-medium transition-colors outline-none focus-visible:ring-1 focus-visible:ring-brand',
              borderless ? (active ? 'bg-muted font-semibold text-foreground' : 'text-muted-foreground hover:bg-muted/60 hover:text-foreground') : active
                  ? 'border border-brand bg-brand text-brand-foreground'
                  : 'border border-border bg-card text-foreground hover:bg-muted dark:bg-secondary/60 dark:hover:bg-secondary',
              )}
            >
              <span className="tabular-nums">{option.label} ({option.count})</span>
              {option.warn && (
                <span aria-hidden className="size-1.5 rounded-full bg-amber-500" />
              )}
            </button>
          )
        })}
        {trailing}
      </div>
      {search && (
        <div className="relative w-full sm:w-56">
          <Search className="pointer-events-none absolute top-1/2 left-2.5 size-3.5 -translate-y-1/2 text-muted-foreground" />
          <input
            type="text"
            aria-label={search.placeholder ?? t('labels.filter')}
            value={search.value}
            placeholder={search.placeholder ?? t('labels.filterPlaceholder')}
            onChange={(event) => search.onChange(event.target.value)}
            className={cn(
              'h-8 w-full min-w-0 rounded-lg pr-7 pl-8 text-xs text-foreground transition-colors outline-none placeholder:text-muted-foreground',
              borderless ? 'bg-muted/65 focus-visible:ring-1 focus-visible:ring-brand'
                : 'border border-input bg-transparent focus-visible:border-brand dark:bg-input/30',
            )}
          />
          {search.value !== '' && (
            <button
              type="button"
              aria-label={t('actions.clearFilter')}
              onClick={() => search.onChange('')}
              className="absolute top-1/2 right-2 -translate-y-1/2 cursor-pointer rounded p-0.5 text-muted-foreground hover:text-foreground"
            >
              <X className="size-3" />
            </button>
          )}
        </div>
      )}
    </div>
  )
}

interface SourceSectionCardProps {
  title: string
  badge?: string
  status?: ReactNode
  hint?: string
  action?: ReactNode
  tone?: 'default' | 'warning'
  children: ReactNode
  borderless?: boolean
}

/** Card container for resources grouped by source. */
export function SourceSectionCard({
  title,
  badge,
  status,
  hint,
  action,
  tone = 'default',
  children,
  borderless,
}: SourceSectionCardProps) {
  return (
    <div className={cn('overflow-hidden rounded-xl bg-card', !borderless && 'border border-border')}>
      <div
        className={cn(
          'flex flex-wrap items-center justify-between gap-2 px-3.5 py-2',
          !borderless && 'border-b border-border',
          tone === 'warning' ? 'bg-amber-500/10' : borderless ? 'bg-muted/50' : 'bg-muted/35',
        )}
      >
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[13px] font-semibold text-foreground">{title}</span>
          {badge && (
            <Badge variant={borderless ? 'secondary' : 'outline'} className="bg-background/60 font-normal text-muted-foreground">
              {badge}
            </Badge>
          )}
          {status}
        </div>
        {(hint || action) && (
          <div className="flex items-center gap-2">
            {hint && <span className="text-xs text-muted-foreground">{hint}</span>}
            {action}
          </div>
        )}
      </div>
      {children}
    </div>
  )
}
