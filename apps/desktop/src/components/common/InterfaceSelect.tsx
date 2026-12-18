import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { backend } from '@/lib/backend'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import type { NetworkService } from '@/types'

/** Sentinel value for the "Unspecified" option; never collides with an interface name. */
const NONE = '\u0000'

const loadServices = () => backend?.networkServices().catch((): NetworkService[] => []) ?? Promise.resolve([])

/** Selects a network interface by service name; preserves other saved values (such as raw device names) as an extra option. */
export function InterfaceSelect({
  id,
  value,
  optional,
  disabled,
  invalid,
  className,
  onChange,
}: {
  id?: string
  value: string
  /** Include an "Unspecified" option mapped to an empty string when optional. */
  optional?: boolean
  disabled?: boolean
  invalid?: boolean
  className?: string
  onChange: (value: string) => void
}) {
  const { t } = useTranslation('common')
  const [services, setServices] = useState<NetworkService[]>([])

  useEffect(() => {
    let active = true
    void loadServices().then((list) => { if (active) setServices(list) })
    return () => { active = false }
  }, [])

  const known = services.some((service) => service.name.toLowerCase() === value.toLowerCase())
  const items = [
    ...(optional ? [{ value: NONE, label: t('labels.unspecified') }] : []),
    ...(value !== '' && !known ? [{ value, label: value }] : []),
    ...services.map((service) => ({
      value: service.name,
      label: service.available
        ? t('labels.interfaceConnected', { name: service.name, device: service.device })
        : t('labels.interfaceDisconnected', { name: service.name, device: service.device }),
    })),
  ]
  const current = value === '' ? (optional ? NONE : '') : (services.find((service) => service.name.toLowerCase() === value.toLowerCase())?.name ?? value)
  const label = items.find((item) => item.value === current)?.label

  return (
    <Select
      value={current}
      items={items}
      disabled={disabled}
      onOpenChange={(open) => { if (open) void loadServices().then(setServices) }}
      onValueChange={(next) => { if (next !== null) onChange(next === NONE ? '' : next) }}
    >
      <SelectTrigger id={id} aria-label={t('labels.interface')} aria-invalid={invalid} className={className ?? 'w-full min-w-0'}>
        <SelectValue className="min-w-0">
          {label ? <span className="truncate">{label}</span> : <span className="text-muted-foreground">{t('labels.selectInterface')}</span>}
        </SelectValue>
      </SelectTrigger>
      {/* Options may refresh after opening; anchoring below the trigger avoids accidental selection on mouse release. */}
      <SelectContent alignItemWithTrigger={false}>
        {items.map((item) => (
          <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}
