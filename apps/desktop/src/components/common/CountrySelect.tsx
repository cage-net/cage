import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Combobox } from '@base-ui/react/combobox'
import { Check, ChevronDown, Search } from 'lucide-react'
import { getCountryOptions, getUnspecifiedCountry, countryFromCode, countryMatches, type Country } from '@/lib/countries'
import { useLocale } from '@/hooks/use-locale'
import { CountryFlag } from './CountryFlag'

export function CountrySelect({ id, value, onChange, disabled, placeholder }: {
  id: string
  value: string
  onChange: (code: string) => void
  disabled?: boolean
  placeholder?: string
}) {
  const { t } = useTranslation('common')
  const { locale } = useLocale()
  const [query, setQuery] = useState('')
  const options = getCountryOptions(locale)
  const selected = countryFromCode(value, locale) ?? getUnspecifiedCountry(locale)

  return (
    <Combobox.Root
      disabled={disabled}
      items={options}
      value={selected}
      onValueChange={(country) => onChange(country?.code ?? '')}
      itemToStringLabel={(country) => country.name}
      itemToStringValue={(country) => country.code}
      filter={countryMatches}
      inputValue={query}
      onInputValueChange={setQuery}
      onOpenChange={() => setQuery('')}
      autoHighlight
    >
      <Combobox.Trigger
        id={id}
        className="flex h-8 w-full items-center gap-2 rounded-lg border border-input bg-background px-2.5 text-[13px] cursor-pointer outline-none focus-visible:border-brand"
      >
        <CountryFlag code={selected.code} decorative />
        <span className="flex-1 text-left">{!value && placeholder ? placeholder : selected.name}</span>
        <ChevronDown className="size-3.5 text-muted-foreground" />
      </Combobox.Trigger>
      <Combobox.Portal>
        <Combobox.Positioner sideOffset={4} align="start" className="z-50">
          <Combobox.Popup className="w-(--anchor-width) min-w-52 max-h-(--available-height) overflow-hidden rounded-lg bg-popover text-popover-foreground shadow-md ring-1 ring-foreground/10">
            <div className="flex items-center gap-2 border-b border-border px-2.5">
              <Search className="size-3.5 shrink-0 text-muted-foreground" />
              <Combobox.Input
                aria-label={t('country.searchPlaceholder')}
                placeholder={t('country.searchPlaceholder')}
                className="h-9 min-w-0 flex-1 bg-transparent text-[13px] outline-none"
              />
            </div>
            <Combobox.Empty className="px-3 text-[13px] text-muted-foreground empty:hidden not-empty:py-3">
              {t('labels.noMatch')}
            </Combobox.Empty>
            <Combobox.List className="max-h-64 scroll-py-1 overflow-y-auto overscroll-none p-1 empty:p-0">
              {(country: Country) => (
                <Combobox.Item
                  key={country.code}
                  value={country}
                  className="flex cursor-default items-center gap-2 rounded-md px-2 py-1.5 text-[13px] outline-none select-none data-highlighted:bg-accent data-highlighted:text-accent-foreground"
                >
                  <CountryFlag code={country.code} decorative />
                  <span className="flex-1">{country.name}</span>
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
