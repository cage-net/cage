import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import type { Settings } from '@/types'

type Mode = NonNullable<Settings['applicationFilter']>['mode']

const MODE_IDS: readonly Mode[] = ['all', 'include', 'exclude']

function ModeIcon({ mode }: { mode: Mode }) {
  return (
    <svg viewBox="0 0 32 32" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round" className="size-8" aria-hidden="true">
      <rect x="3" y="3" width="10" height="10" rx="2" fill="currentColor" fillOpacity={mode === 'exclude' ? 0 : 0.15} />
      <rect x="19" y="3" width="10" height="10" rx="2" fill="currentColor" fillOpacity={mode === 'include' ? 0 : 0.15} opacity={mode === 'include' ? 0.35 : 1} />
      <rect x="3" y="19" width="10" height="10" rx="2" fill="currentColor" fillOpacity={mode === 'include' ? 0 : 0.15} opacity={mode === 'include' ? 0.35 : 1} />
      {mode === 'all' ? (
        <rect x="19" y="19" width="10" height="10" rx="2" fill="currentColor" fillOpacity="0.15" />
      ) : (
        <>
          <circle cx="24" cy="24" r="6" />
          {mode === 'include' ? <path d="m21 24 2 2 4-4" /> : <path d="M21 24h6" />}
        </>
      )}
    </svg>
  )
}

export function ApplicationFilterMode({ value, onChange }: { value: Mode; onChange: (mode: Mode) => void }) {
  const { t } = useTranslation('settings')
  const id = useId()
  return (
    <fieldset className="space-y-2">
      <legend className="text-xs text-muted-foreground">{t('network.appFilter.scopeLegend')}</legend>
      <div className="grid gap-3 sm:grid-cols-3">
        {MODE_IDS.map((mode) => (
          <label key={mode} className="relative min-w-0">
            <input
              type="radio"
              name={id}
              value={mode}
              checked={value === mode}
              onChange={() => onChange(mode)}
              aria-labelledby={`${id}-${mode}-title`}
              aria-describedby={`${id}-${mode}-description`}
              className="peer sr-only"
            />
            <span className="flex h-full cursor-pointer items-center gap-3 rounded-xl border border-border bg-card p-4 transition-colors hover:border-primary/40 peer-checked:border-primary peer-checked:bg-primary/5 peer-focus-visible:ring-1 peer-focus-visible:ring-brand peer-disabled:cursor-not-allowed peer-disabled:opacity-50">
              <span className={`shrink-0 ${value === mode ? 'text-primary' : 'text-muted-foreground'}`}>
                <ModeIcon mode={mode} />
              </span>
              <span className="min-w-0 space-y-1 pr-3">
                <span id={`${id}-${mode}-title`} className="block text-[13px] font-medium">{t(`network.appFilter.modes.${mode}.title`)}</span>
                <span id={`${id}-${mode}-description`} className="block text-xs leading-relaxed text-muted-foreground">{t(`network.appFilter.modes.${mode}.description`)}</span>
              </span>
              <svg viewBox="0 0 16 16" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true" className={`absolute top-3 right-3 size-4 text-primary ${value === mode ? '' : 'invisible'}`}>
                <path d="m3.5 8 3 3 6-6" />
              </svg>
            </span>
          </label>
        ))}
      </div>
    </fieldset>
  )
}
