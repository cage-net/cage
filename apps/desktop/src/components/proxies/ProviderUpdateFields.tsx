import { useTranslation } from 'react-i18next'
import type { ProviderUpdate } from '@/types'
import { providerUpdateLabel } from '@/lib/providers'
import { Field } from '@/components/common/Field'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'

export function ProviderUpdateFields({ id, value, inherited, options, onChange }: {
  id: string
  value?: ProviderUpdate
  inherited?: ProviderUpdate | null
  options: { value: string; label: string }[]
  onChange: (value: ProviderUpdate | undefined) => void
}) {
  const { t } = useTranslation('proxies')
  const modes = [
    { value: 'direct', label: t('providers.update.direct') },
    { value: 'outbound', label: t('providers.update.outbound') },
    { value: 'direct-first', label: t('providers.update.directFirst') },
  ] as const
  const canInherit = inherited !== undefined
  const choices = [...(canInherit ? [{ value: 'inherit', label: t('providers.update.inherit') }] : []), ...modes]
  const selected = value && value.mode !== 'direct' ? value.outbound : ''
  const outbounds = selected && !options.some((option) => option.value === selected)
    ? [{ value: selected, label: selected }, ...options] : options
  return <>
    <Field id={`${id}-mode`} label={t('providers.update.label')} hint={!value && canInherit ? t('providers.update.globalHint', { label: providerUpdateLabel(inherited ?? undefined) }) : value?.mode === 'direct-first' ? t('providers.update.directFirstHint') : undefined}>
      <Select value={value?.mode ?? (canInherit ? 'inherit' : 'direct')} items={choices}
        onValueChange={(mode) => {
          if (mode === 'inherit') onChange(undefined)
          else if (mode === 'direct') onChange({ mode })
          else if (mode === 'outbound' || mode === 'direct-first') onChange({ mode, outbound: selected })
        }}>
        <SelectTrigger id={`${id}-mode`} className="w-full"><SelectValue /></SelectTrigger>
        <SelectContent>{choices.map((choice) => <SelectItem key={choice.value} value={choice.value}>{choice.label}</SelectItem>)}</SelectContent>
      </Select>
    </Field>
    {value && value.mode !== 'direct' && <Field id={`${id}-outbound`} label={t('providers.update.proxyOutboundLabel')} hint={options.length ? undefined : t('providers.update.noOutboundsHint')}>
      <Select value={selected || null} items={outbounds} onValueChange={(outbound) => { if (outbound) onChange({ ...value, outbound }) }}>
        <SelectTrigger id={`${id}-outbound`} className="w-full"><SelectValue placeholder={t('providers.update.selectOutboundPlaceholder')} /></SelectTrigger>
        <SelectContent>{outbounds.map((option) => <SelectItem key={option.value} value={option.value}>{option.label}</SelectItem>)}</SelectContent>
      </Select>
    </Field>}
  </>
}
