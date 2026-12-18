import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Combobox } from '@base-ui/react/combobox'
import { Check, ChevronDown, Search } from 'lucide-react'
import { cn } from '@/lib/utils'
import type { Option } from '@/lib/rules'

const optionMatches = (option: Option, query: string) => {
  const term = query.trim().toLocaleLowerCase()
  return option.label.toLocaleLowerCase().includes(term) || option.value.toLocaleLowerCase().includes(term)
}

/** Searchable option list; an existing value not in options is preserved verbatim as an item. */
export function OptionCombobox({
  label,
  value,
  options,
  placeholder,
  empty,
  disabled,
  triggerClassName,
  hideChevron = false,
  allowCustom = false,
  required = true,
  onChange,
}: {
  label: string
  value: string
  options: Option[]
  placeholder: string
  /** Message shown when there are no options or no matching results. */
  empty?: string
  disabled?: boolean
  triggerClassName?: string
  hideChevron?: boolean
  /** Allow selecting a custom value typed into the search input. */
  allowCustom?: boolean
  required?: boolean
  onChange: (value: string) => void
}) {
  const { t } = useTranslation('common')
  const [query, setQuery] = useState('')
  const known = options.find((option) => option.value.toLowerCase() === value.toLowerCase())
  const available = value !== '' && !known ? [{ value, label: value }, ...options] : options
  const custom = query.trim()
  const items = allowCustom && custom && !available.some((item) => item.value.toLowerCase() === custom.toLowerCase())
    ? [{ value: custom, label: custom }, ...available]
    : available
  const selected = known ?? items.find((option) => option.value === value) ?? null

  return (
    <Combobox.Root
      items={items}
      value={selected}
      onValueChange={(option) => { if (option) onChange(option.value) }}
      itemToStringLabel={(option) => option.label}
      itemToStringValue={(option) => option.value}
      isItemEqualToValue={(option, current) => option.value === current.value}
      filter={optionMatches}
      inputValue={query}
      onInputValueChange={setQuery}
      onOpenChange={() => setQuery('')}
      disabled={disabled}
      autoHighlight
    >
      <Combobox.Trigger
        aria-label={label}
        aria-invalid={required && value === ''}
        className={cn(
          'flex h-8 w-full min-w-0 items-center gap-2 rounded-lg border border-input bg-transparent px-2.5 text-[13px] cursor-pointer outline-none focus-visible:border-brand disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive dark:bg-input/30',
          triggerClassName,
        )}
      >
        <span className={cn('flex-1 truncate text-left', !selected && 'text-muted-foreground')}>
          {selected?.label ?? placeholder}
        </span>
        {!hideChevron && <ChevronDown className="size-3.5 shrink-0 text-muted-foreground" />}
      </Combobox.Trigger>
      <Combobox.Portal>
        <Combobox.Positioner sideOffset={4} align="start" className="z-50">
          <Combobox.Popup className="w-(--anchor-width) min-w-52 max-h-(--available-height) overflow-hidden rounded-lg bg-popover text-popover-foreground shadow-md ring-1 ring-foreground/10">
            <div className="flex items-center gap-2 border-b border-border px-2.5">
              <Search className="size-3.5 shrink-0 text-muted-foreground" />
              <Combobox.Input
                aria-label={t('labels.searchField', { label })}
                placeholder={t('actions.search')}
                className="h-9 min-w-0 flex-1 bg-transparent text-[13px] outline-none"
              />
            </div>
            <Combobox.Empty className="px-3 text-[13px] text-muted-foreground empty:hidden not-empty:py-3">
              {empty ?? t('labels.noMatch')}
            </Combobox.Empty>
            <Combobox.List className="max-h-64 scroll-py-1 overflow-y-auto overscroll-none p-1 empty:p-0">
              {(option: Option) => (
                <Combobox.Item
                  key={option.value}
                  value={option}
                  className="flex cursor-default items-center gap-2 rounded-md px-2 py-1.5 text-[13px] outline-none select-none data-highlighted:bg-accent data-highlighted:text-accent-foreground"
                >
                  <span className="flex-1">{option.label}</span>
                  <Combobox.ItemIndicator><Check className="size-3.5" /></Combobox.ItemIndicator>
                </Combobox.Item>
              )}
            </Combobox.List>
          </Combobox.Popup>
        </Combobox.Positioner>
      </Combobox.Portal>
    </Combobox.Root>
  )
}
