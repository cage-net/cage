import { useTranslation } from 'react-i18next'
import type { DnsConfig } from '@/types'
import { Segmented } from '@/components/ui/segmented'
import { Switch } from '@/components/ui/switch'
import { ListField, NumberField, TextField } from '@/components/common/ConfigForm'

type FakeIp = NonNullable<DnsConfig['fakeIp']>
type Mode = NonNullable<FakeIp['mode']>

export function DnsFakeIp({
  value,
  disabled,
  onChange,
}: {
  value: DnsConfig['fakeIp']
  disabled?: boolean
  onChange: (value: FakeIp) => void
}) {
  const { t } = useTranslation('dns')
  const modes: { value: Mode; label: string }[] = [
    { value: 'all', label: t('fakeIp.modes.all') },
    { value: 'include', label: t('fakeIp.modes.include') },
    { value: 'exclude', label: t('fakeIp.modes.exclude') },
  ]
  const fakeIp = value ?? {}
  const patch = (next: Partial<FakeIp>) => onChange({ ...fakeIp, ...next })
  const mode = fakeIp.mode ?? 'exclude'
  return (
    <section className="space-y-4 border-t border-border pt-6">
      <div className="flex min-h-8 items-center justify-between gap-4">
        <div>
          <h3 className="text-sm font-semibold">{t('fakeIp.title')}</h3>
          <p className="mt-0.5 text-xs text-muted-foreground">{t('fakeIp.description')}</p>
        </div>
        <Switch
          aria-label={t('fakeIp.enableAria')}
          checked={!!fakeIp.enabled}
          disabled={disabled}
          onCheckedChange={(enabled) => patch(value ? { enabled } : { enabled, mode: 'exclude', geosite: ['cn', 'private'] })}
        />
      </div>
      {fakeIp.enabled && (
        <div className="space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <span className="text-[13px]">{t('fakeIp.scopeLabel')}</span>
            <Segmented
              label={t('fakeIp.scopeLabel')}
              value={mode}
              disabled={disabled}
              options={modes}
              onChange={(nextMode) => patch({ mode: nextMode })}
            />
          </div>
          {mode !== 'all' && (
            <div className="grid gap-4 md:grid-cols-3">
              <ListField label={t('fakeIp.domainLabel')} value={fakeIp.domain} onChange={(domain) => patch({ domain })} placeholder="example.com" hint={t('fakeIp.domainHint')} />
              <ListField label={t('fakeIp.domainSuffixLabel')} value={fakeIp.domainSuffix} onChange={(domainSuffix) => patch({ domainSuffix })} placeholder="example.com" hint={t('fakeIp.domainSuffixHint')} />
              <ListField label={t('fakeIp.geositeLabel')} value={fakeIp.geosite} onChange={(geosite) => patch({ geosite })} placeholder="cn" hint={t('fakeIp.geositeHint')} />
            </div>
          )}
          <div className="grid gap-4 sm:grid-cols-3">
            <TextField label={t('fakeIp.ipv4RangeLabel')} value={fakeIp.inet4Range ?? ''} onChange={(inet4Range) => patch({ inet4Range })} placeholder="198.18.0.0/15" />
            <TextField label={t('fakeIp.ipv6RangeLabel')} value={fakeIp.inet6Range ?? ''} onChange={(inet6Range) => patch({ inet6Range })} hint={t('fakeIp.ipv6RangeHint')} />
            <NumberField label={t('fakeIp.ttlLabel')} value={fakeIp.ttl} onChange={(ttl) => patch({ ttl })} max={3600} placeholder="1" />
          </div>
        </div>
      )}
    </section>
  )
}
