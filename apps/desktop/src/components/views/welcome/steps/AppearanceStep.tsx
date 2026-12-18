import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { Check } from 'lucide-react'
import { useTheme } from '@/hooks/use-theme'
import { useLocale } from '@/hooks/use-locale'
import { LOCALE_NATIVE_NAMES } from '@/lib/i18n'
import type { ThemePreference } from '@/lib/theme'
import { cn } from '@/lib/utils'

const THEME_OPTIONS: readonly ThemePreference[] = ['light', 'dark', 'system']

function CageMark() {
  return (
    <div
      aria-hidden="true"
      className="mx-auto mb-5 flex size-12 items-center justify-center rounded-[14px] border border-border bg-card shadow-xs"
    >
      <svg viewBox="0 0 64 64" className="size-9 fill-foreground" fill="none">
        <g transform="translate(32 32) rotate(-45) translate(-32 -32)">
          <rect x="15.5" y="16.5" width="21.5" height="7" rx="2.1" />
          <rect x="15.5" y="28.5" width="33" height="7" rx="2.1" />
          <rect x="27" y="40.5" width="21.5" height="7" rx="2.1" />
        </g>
      </svg>
    </div>
  )
}

/** Miniature Cage desktop UI preview illustrating light and dark themes. */
function MiniWindow({ tone }: { tone: 'light' | 'dark' }) {
  const dark = tone === 'dark'
  return (
    <div
      className={cn(
        'flex h-full w-full p-2',
        dark ? 'bg-[#1b1d24]' : 'bg-[#f1f3f7]',
      )}
    >
      {/* Mini sidebar */}
      <div className="flex w-[28%] shrink-0 flex-col justify-between pr-2">
        <div className="space-y-2">
          <div className="flex items-center gap-1 pt-0.5">
            <span className={cn('size-1.5 rounded-full', dark ? 'bg-white/20' : 'bg-black/15')} />
            <span className={cn('size-1.5 rounded-full', dark ? 'bg-white/15' : 'bg-black/12')} />
            <span className={cn('size-1.5 rounded-full', dark ? 'bg-white/15' : 'bg-black/12')} />
          </div>
          <div className="space-y-1">
            <div
              className={cn(
                'h-2.5 w-full rounded-[3px]',
                dark ? 'bg-white/12' : 'bg-black/8',
              )}
            />
            <div
              className={cn(
                'h-2 w-4/5 rounded-[3px]',
                dark ? 'bg-white/6' : 'bg-black/5',
              )}
            />
            <div
              className={cn(
                'h-2 w-3/4 rounded-[3px]',
                dark ? 'bg-white/6' : 'bg-black/5',
              )}
            />
          </div>
        </div>
        <div className="flex items-center justify-between gap-1 pt-1">
          <div className="flex items-end gap-[2px]">
            <span className="h-1.5 w-[2px] rounded-full bg-[#4f83f1]/60" />
            <span className="h-2.5 w-[2px] rounded-full bg-[#4f83f1]" />
            <span className="h-2 w-[2px] rounded-full bg-[#4f83f1]/80" />
          </div>
          <div className="flex h-2.5 w-5 items-center justify-end rounded-full bg-[#4f83f1] p-[2px]">
            <span className="size-1.5 rounded-full bg-white" />
          </div>
        </div>
      </div>

      {/* Mini elevated content pane */}
      <div
        className={cn(
          'flex min-w-0 flex-1 flex-col justify-between rounded-[7px] p-2 ring-1',
          dark
            ? 'bg-[#252832] ring-white/10'
            : 'bg-white ring-black/[0.06]',
        )}
      >
        <div className="grid grid-cols-2 gap-1.5">
          <div className="space-y-1">
            <div className={cn('h-1.5 w-6 rounded-full', dark ? 'bg-white/15' : 'bg-black/10')} />
            <div className={cn('h-2.5 w-11 rounded-[3px]', dark ? 'bg-white/30' : 'bg-black/20')} />
          </div>
          <div className="space-y-1">
            <div className={cn('h-1.5 w-7 rounded-full', dark ? 'bg-white/15' : 'bg-black/10')} />
            <div className={cn('h-2.5 w-9 rounded-[3px]', dark ? 'bg-white/25' : 'bg-black/15')} />
          </div>
        </div>

        {/* Mini throughput bars and route rows */}
        <div className="flex h-7 items-end gap-[3px] pt-2">
          {[32, 54, 42, 76, 60, 88, 66, 94, 52, 72].map((pct, index) => (
            <span
              key={index}
              style={{ height: `${pct}%` }}
              className={cn(
                'flex-1 rounded-t-[2px]',
                index === 7 || index === 5
                  ? 'bg-[#4f83f1]'
                  : index === 3
                    ? 'bg-[#e36a9a]/80'
                    : dark
                      ? 'bg-[#4f83f1]/35'
                      : 'bg-[#4f83f1]/30',
              )}
            />
          ))}
        </div>

        <div className="space-y-1 pt-1.5">
          <div className={cn('h-1.5 w-full rounded-full', dark ? 'bg-white/10' : 'bg-black/[0.07]')} />
          <div className={cn('h-1.5 w-2/3 rounded-full', dark ? 'bg-white/7' : 'bg-black/[0.05]')} />
        </div>
      </div>
    </div>
  )
}

function ThemePreview({ preference }: { preference: ThemePreference }) {
  return (
    <div
      aria-hidden="true"
      className="relative aspect-[16/10] w-full overflow-hidden rounded-lg border border-border/80 shadow-[0_1px_2px_rgba(0,0,0,0.04)]"
    >
      {preference === 'system' ? (
        <>
          <div className="absolute inset-0 [clip-path:inset(0_50%_0_0)]">
            <MiniWindow tone="light" />
          </div>
          <div className="absolute inset-0 [clip-path:inset(0_0_0_50%)]">
            <MiniWindow tone="dark" />
          </div>
          <div className="pointer-events-none absolute inset-y-0 left-1/2 w-px -translate-x-1/2 bg-border" />
        </>
      ) : (
        <MiniWindow tone={preference} />
      )}
    </div>
  )
}

export function AppearanceStep() {
  const { t } = useTranslation('settings')
  const groupId = useId()
  const languageId = useId()
  const { preference, setPreference } = useTheme()
  const { preference: localePreference, setPreference: setLocalePreference } = useLocale()

  return (
    <div className="flex flex-col items-center text-center">
      <CageMark />
      <h1 className="text-2xl font-semibold tracking-tight text-foreground">
        {t('welcome.appearance.title')}
      </h1>
      <p className="mt-2 max-w-md text-[13px] leading-relaxed text-muted-foreground">
        {t('welcome.appearance.subtitle')}
      </p>

      <div
        role="radiogroup"
        aria-label={t('appearance.themeAria')}
        className="mt-8 grid w-full grid-cols-1 gap-4 sm:grid-cols-3"
      >
        {THEME_OPTIONS.map((value) => {
          const selected = preference === value
          return (
            <label key={value} className="group relative min-w-0 cursor-pointer text-left">
              <input
                type="radio"
                name={groupId}
                value={value}
                checked={selected}
                onChange={() => setPreference(value)}
                className="peer sr-only"
              />
              <span
                className={cn(
                  'flex flex-col rounded-xl border p-2.5 transition-all',
                  'peer-focus-visible:ring-2 peer-focus-visible:ring-brand peer-focus-visible:ring-offset-2 peer-focus-visible:ring-offset-background',
                  selected
                    ? 'border-brand bg-brand/[0.04] ring-1 ring-brand/25'
                    : 'border-border bg-card hover:border-foreground/20 hover:bg-muted/35',
                )}
              >
                <ThemePreview preference={value} />
                <span className="mt-3 flex items-center justify-between gap-2 px-1">
                  <span className="min-w-0 truncate text-[13px] font-medium text-foreground">
                    {t(`appearance.themes.${value}`)}
                  </span>
                  <span
                    aria-hidden="true"
                    className={cn(
                      'flex size-4.5 shrink-0 items-center justify-center rounded-full border transition-colors',
                      selected
                        ? 'border-brand bg-brand text-brand-foreground'
                        : 'border-muted-foreground/30 bg-transparent group-hover:border-muted-foreground/55',
                    )}
                  >
                    {selected && <Check className="size-3" strokeWidth={2.5} />}
                  </span>
                </span>
              </span>
            </label>
          )
        })}
      </div>

      <div className="mt-6 flex flex-col items-center gap-2">
        <span id={`${languageId}-label`} className="text-xs text-muted-foreground">
          {t('appearance.language')}
        </span>
        <div
          role="radiogroup"
          aria-labelledby={`${languageId}-label`}
          className="inline-grid grid-cols-3 gap-0.5 rounded-lg bg-muted p-0.5"
        >
          {([
            { value: 'system', label: t('appearance.languageSystem') },
            { value: 'en', label: LOCALE_NATIVE_NAMES.en },
            { value: 'zh-CN', label: LOCALE_NATIVE_NAMES['zh-CN'] },
          ] as const).map(({ value, label }) => (
            <label key={value} className="min-w-0">
              <input
                type="radio"
                name={languageId}
                value={value}
                checked={localePreference === value}
                onChange={() => { void setLocalePreference(value) }}
                className="peer sr-only"
              />
              <span className="flex h-7 min-w-22 cursor-pointer items-center justify-center rounded-md px-3 text-xs text-muted-foreground transition-colors hover:text-foreground peer-checked:bg-card dark:peer-checked:bg-[color-mix(in_oklch,var(--muted),var(--foreground)_12%)] peer-checked:font-medium peer-checked:text-foreground peer-checked:shadow-xs peer-focus-visible:ring-1 peer-focus-visible:ring-brand">
                <span className="truncate">{label}</span>
              </span>
            </label>
          ))}
        </div>
      </div>
    </div>
  )
}
