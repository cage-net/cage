import { useEffect, useMemo, useRef, useState, type KeyboardEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Search, X } from 'lucide-react'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { cn } from '@/lib/utils'

export interface PickerItem {
  value: string
  label: string
  labelClassName?: string
  description?: string
  meta?: string
  metaClassName?: string
  icon?: ReactNode
  keywords?: string
}

export interface PickerGroup {
  label: string
  items: PickerItem[]
}

interface GroupedPickerDialogProps {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  description?: string
  value: string
  groups: PickerGroup[]
  searchPlaceholder?: string
  emptyText?: string
  caseInsensitive?: boolean
  onSelect: (value: string) => void
}

/** Grouped picker dialog with search filtering and Up/Down keyboard navigation. */
export function GroupedPickerDialog({
  open,
  onOpenChange,
  title,
  description,
  value,
  groups,
  searchPlaceholder,
  emptyText,
  caseInsensitive = false,
  onSelect,
}: GroupedPickerDialogProps) {
  const { t } = useTranslation('common')
  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="flex max-h-[min(34rem,calc(100dvh-2rem))] max-w-lg flex-col overflow-hidden p-0">
        {open && (
          <PickerBody
            title={title}
            description={description}
            value={value}
            groups={groups}
            searchPlaceholder={searchPlaceholder ?? t('actions.search')}
            emptyText={emptyText ?? t('labels.noOptions')}
            caseInsensitive={caseInsensitive}
            onClose={() => onOpenChange(false)}
            onSelect={(selected) => {
              onSelect(selected)
              onOpenChange(false)
            }}
          />
        )}
      </DialogContent>
    </Dialog>
  )
}

function PickerBody({
  title,
  description,
  value,
  groups,
  searchPlaceholder,
  emptyText,
  caseInsensitive,
  onClose,
  onSelect,
}: Omit<GroupedPickerDialogProps, 'open' | 'onOpenChange'> & { onClose: () => void }) {
  const { t } = useTranslation('common')
  const [query, setQuery] = useState('')
  const [activeIndex, setActiveIndex] = useState(-1)
  const inputRef = useRef<HTMLInputElement>(null)

  const matchesValue = (candidate: string) =>
    caseInsensitive ? candidate.toLowerCase() === value.toLowerCase() : candidate === value

  const filteredGroups = useMemo(() => {
    const term = query.trim().toLocaleLowerCase()
    if (!term) return groups.filter((group) => group.items.length > 0)
    return groups
      .map((group) => ({
        ...group,
        items: group.items.filter((item) =>
          item.label.toLocaleLowerCase().includes(term)
          || item.value.toLocaleLowerCase().includes(term)
          || (item.description?.toLocaleLowerCase().includes(term) ?? false)
          || (item.keywords?.toLocaleLowerCase().includes(term) ?? false)
          || group.label.toLocaleLowerCase().includes(term)),
      }))
      .filter((group) => group.items.length > 0)
  }, [groups, query])

  const flatItems = useMemo(
    () => filteredGroups.flatMap((group) => group.items),
    [filteredGroups],
  )

  useEffect(() => {
    const timer = requestAnimationFrame(() => inputRef.current?.focus())
    return () => cancelAnimationFrame(timer)
  }, [])

  const handleKeyDown = (event: KeyboardEvent<HTMLInputElement>) => {
    if (flatItems.length === 0) return
    if (event.key === 'ArrowDown') {
      event.preventDefault()
      setActiveIndex((prev) => (prev + 1) % flatItems.length)
    } else if (event.key === 'ArrowUp') {
      event.preventDefault()
      setActiveIndex((prev) => (prev <= 0 ? flatItems.length - 1 : prev - 1))
    } else if (event.key === 'Enter') {
      const target = flatItems[activeIndex >= 0 ? activeIndex : 0]
      if (target) {
        event.preventDefault()
        onSelect(target.value)
      }
    }
  }

  let cursor = 0

  return (
    <>
      <div className="flex items-center justify-between gap-3 border-b border-border px-4 py-3">
        <DialogTitle className="text-[15px] font-semibold">{title}</DialogTitle>
        <DialogDescription className="sr-only">{description ?? title}</DialogDescription>
        <button
          type="button"
          onClick={onClose}
          className="cursor-pointer rounded-md px-1.5 py-0.5 text-xs text-muted-foreground transition-colors hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand"
        >
          {t('actions.close')}
        </button>
      </div>

      <div className="flex items-center gap-2 border-b border-border px-4">
        <Search className="size-3.5 shrink-0 text-muted-foreground" />
        <input
          ref={inputRef}
          type="text"
          aria-label={searchPlaceholder}
          value={query}
          placeholder={searchPlaceholder}
          onChange={(event) => {
            setQuery(event.target.value)
            setActiveIndex(0)
          }}
          onKeyDown={handleKeyDown}
          className="h-9 min-w-0 flex-1 bg-transparent text-[13px] text-foreground placeholder:text-muted-foreground focus:outline-none"
        />
        {query !== '' && (
          <button
            type="button"
            aria-label={t('actions.clearSearch')}
            onClick={() => {
              setQuery('')
              setActiveIndex(-1)
              inputRef.current?.focus()
            }}
            className="cursor-pointer rounded p-0.5 text-muted-foreground hover:text-foreground"
          >
            <X className="size-3.5" />
          </button>
        )}
      </div>

      <div className="min-h-0 flex-1 space-y-3 overflow-y-auto p-2.5">
        {filteredGroups.length === 0 ? (
          <div className="py-8 text-center text-[13px] text-muted-foreground">
            {query.trim() ? t('labels.noMatch') : emptyText}
          </div>
        ) : (
          filteredGroups.map((group) => (
            <div key={group.label} className="space-y-1">
              <div className="px-2.5 pt-1 text-xs font-medium text-muted-foreground">
                {group.label}
              </div>
              <div className="space-y-0.5">
                {group.items.map((item) => {
                  const index = cursor++
                  const selected = matchesValue(item.value)
                  const highlighted = index === activeIndex
                  return (
                    <button
                      key={`${group.label}:${item.value}`}
                      type="button"
                      onMouseEnter={() => setActiveIndex(index)}
                      onClick={() => onSelect(item.value)}
                      className={cn(
                        'flex w-full cursor-pointer items-center justify-between gap-3 rounded-lg px-2.5 py-2 text-left text-[13px] transition-colors outline-none',
                        selected
                          ? 'bg-brand text-brand-foreground'
                          : highlighted
                            ? 'bg-accent text-accent-foreground'
                            : 'text-foreground hover:bg-accent hover:text-accent-foreground',
                      )}
                    >
                      <span className="flex min-w-0 flex-1 items-center gap-2">
                        {item.icon}
                        <span className="min-w-0 flex-1 space-y-0.5">
                          <span className={cn('block truncate', item.labelClassName)}>
                            {item.label}
                          </span>
                          {item.description && (
                            <span
                              className={cn(
                                'block truncate text-xs',
                                selected ? 'text-brand-foreground/80' : 'text-muted-foreground',
                              )}
                            >
                              {item.description}
                            </span>
                          )}
                        </span>
                      </span>
                      {item.meta && (
                        <span
                          className={cn(
                            'shrink-0 text-xs tabular-nums',
                            selected ? 'text-brand-foreground/85' : (item.metaClassName ?? 'text-muted-foreground'),
                          )}
                        >
                          {item.meta}
                        </span>
                      )}
                    </button>
                  )
                })}
              </div>
            </div>
          ))
        )}
      </div>
    </>
  )
}
