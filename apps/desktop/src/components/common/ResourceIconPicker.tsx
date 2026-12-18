import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Popover } from '@base-ui/react/popover'
import { ChevronDown, Search } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Field } from './Field'
import { getResourceIcons } from '@/lib/resource-icons'
import { ResourceIcon, type ResourceIconKind } from './ResourceIcon'

export function ResourceIconPicker({ kind, value, onChange, disabled }: {
  kind: ResourceIconKind
  value?: string
  onChange: (value: string | undefined) => void
  disabled?: boolean
}) {
  const { t } = useTranslation('common')
  const id = useId()
  const [query, setQuery] = useState('')
  const filter = query.trim().toLowerCase()
  const icons = getResourceIcons()
  const selected = icons.find((option) => option.id === value)
  const options = icons.filter(({ label, id, keywords }) =>
    `${label} ${id} ${keywords}`.toLowerCase().includes(filter),
  )

  return (
    <Field id={id} label={t('iconPicker.label')}>
      <Popover.Root onOpenChange={(open) => { if (open) setQuery('') }}>
        <Popover.Trigger
          id={id}
          type="button"
          disabled={disabled}
          aria-describedby={`${id}-value`}
          render={<Button variant="outline" size="sm" className="w-full justify-start px-2 font-normal" />}
        >
          <span className="grid size-5 shrink-0 place-items-center rounded-full bg-foreground/[0.06]">
            <ResourceIcon kind={kind} icon={value} className="size-3.5" />
          </span>
          <span id={`${id}-value`} className="truncate">{selected?.label ?? t('iconPicker.defaultIcon')}</span>
          <ChevronDown aria-hidden="true" className="ml-auto size-3.5 text-muted-foreground" />
        </Popover.Trigger>
        <Popover.Portal>
          <Popover.Positioner align="end" sideOffset={6} collisionPadding={8} className="z-[60]">
            <Popover.Popup
              aria-label={t('iconPicker.selectAria')}
              className="max-h-(--available-height) w-88 max-w-(--available-width) overflow-auto rounded-xl border border-border bg-popover p-3 text-popover-foreground shadow-lg outline-none"
            >
              <div className="mb-2.5 flex items-center gap-2">
                <div className="relative min-w-0 flex-1">
                  <Search aria-hidden="true" className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
                  <Input type="search" aria-label={t('iconPicker.searchPlaceholder')} placeholder={t('iconPicker.searchPlaceholder')} className="pl-8" value={query} onChange={(event) => setQuery(event.target.value)} />
                </div>
                <Popover.Close
                  type="button"
                  render={<Button variant="ghost" size="xs" className="text-brand" />}
                  onClick={() => onChange(undefined)}
                >
                  {t('iconPicker.useDefault')}
                </Popover.Close>
              </div>
              {options.length === 0 ? (
                <p role="status" className="py-3 text-center text-xs text-muted-foreground">{t('iconPicker.empty')}</p>
              ) : (
                <div className="grid grid-cols-[repeat(auto-fill,minmax(3.65rem,1fr))] gap-1">
                  {options.map(({ id, label, icon: Icon }) => (
                    <Popover.Close
                      key={id}
                      type="button"
                      aria-pressed={value === id}
                      className="group/icon grid min-h-14 cursor-pointer justify-items-center gap-1 rounded-lg p-1 text-[11px] leading-tight text-muted-foreground outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand aria-pressed:font-medium aria-pressed:text-brand"
                      onClick={() => onChange(id)}
                    >
                      <span className="grid size-8 place-items-center rounded-full bg-foreground/[0.06] text-foreground group-hover/icon:bg-brand/10 group-hover/icon:text-brand group-aria-pressed/icon:bg-brand/10 group-aria-pressed/icon:text-brand group-aria-pressed/icon:ring-1 group-aria-pressed/icon:ring-inset group-aria-pressed/icon:ring-brand">
                        <Icon className="size-4" aria-hidden="true" />
                      </span>
                      {label}
                    </Popover.Close>
                  ))}
                </div>
              )}
            </Popover.Popup>
          </Popover.Positioner>
        </Popover.Portal>
      </Popover.Root>
    </Field>
  )
}
