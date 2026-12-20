import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { Cable, Check, Globe, Info, Network, Waypoints } from 'lucide-react'
import type { CaptureMode } from '@/lib/capture-settings'
import type { NetFilterComponentStatus } from '@/lib/netfilter-component'
import { isMacDesktop, isWindowsDesktop } from '@/lib/platform'
import { i18n } from '@/lib/i18n'
import { NetFilterComponentPanel } from '@/components/shared/NetFilterComponentPanel'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'

const CAPTURE_OPTIONS: ReadonlyArray<{
  value: CaptureMode
  recommended?: boolean
  icon: typeof Network
}> = [
  { value: 'transparent', recommended: true, icon: Network },
  { value: 'vpn', icon: Globe },
  { value: 'tun', icon: Cable },
  { value: 'systemProxy', icon: Waypoints },
]

function modeHint(mode: CaptureMode, netfilterStatus?: NetFilterComponentStatus | null): string {
  if (mode === 'systemProxy') return i18n.t('settings:welcome.capture.hints.systemProxy')
  if (mode === 'tun') return i18n.t('settings:welcome.capture.hints.tun')
  if (isWindowsDesktop) {
    if (mode === 'transparent') {
      if (netfilterStatus?.installed) {
        const version = netfilterStatus.version ? `DLL v${netfilterStatus.version}` : i18n.t('settings:welcome.capture.deployed')
        return i18n.t('settings:welcome.capture.hints.windowsTransparentReady', {
          version,
          driverName: netfilterStatus.driverName,
        })
      }
      return i18n.t('settings:welcome.capture.hints.windowsTransparentMissing')
    }
    return i18n.t('settings:welcome.capture.hints.windowsVpn')
  }
  if (isMacDesktop) return i18n.t('settings:welcome.capture.hints.macos')
  return i18n.t('settings:welcome.capture.hints.other')
}

export function CaptureStep({
  value,
  supported,
  message,
  netfilterStatus,
  onNetfilterChange,
  onChange,
}: {
  value?: CaptureMode
  supported: readonly CaptureMode[]
  message?: string
  netfilterStatus?: NetFilterComponentStatus | null
  onNetfilterChange?: (status: NetFilterComponentStatus) => void
  onChange: (mode: CaptureMode) => void
}) {
  const { t } = useTranslation('settings')
  const groupId = useId()
  const showNetfilterImporter = Boolean(
    isWindowsDesktop && value === 'transparent' && netfilterStatus && !netfilterStatus.installed && onNetfilterChange,
  )

  return (
    <div className="flex flex-col items-center text-center">
      <h1 className="text-2xl font-semibold tracking-tight text-foreground">
        {t('welcome.capture.title')}
      </h1>
      <p className="mt-2 max-w-md text-[13px] leading-relaxed text-muted-foreground">
        {t('welcome.capture.subtitle')}
      </p>

      <div
        role="radiogroup"
        aria-label={t('capture.title')}
        className="mt-8 grid w-full grid-cols-1 gap-3.5 sm:grid-cols-2"
      >
        {CAPTURE_OPTIONS.filter((option) => supported.includes(option.value)).map((option) => {
          const Icon = option.icon
          const selected = value === option.value
          return (
            <label key={option.value} className="group relative min-w-0 cursor-pointer text-left">
              <input
                type="radio"
                name={groupId}
                value={option.value}
                checked={selected}
                onChange={() => onChange(option.value)}
                className="peer sr-only"
              />
              <span
                className={cn(
                  'flex h-full items-start gap-3.5 rounded-xl border p-4 transition-all',
                  'peer-focus-visible:ring-2 peer-focus-visible:ring-brand peer-focus-visible:ring-offset-2 peer-focus-visible:ring-offset-background',
                  selected
                    ? 'border-brand bg-brand/[0.04] ring-1 ring-brand/25'
                    : 'border-border bg-card hover:border-foreground/20 hover:bg-muted/35',
                )}
              >
                <span
                  aria-hidden="true"
                  className={cn(
                    'mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border transition-colors',
                    selected
                      ? 'border-brand/25 bg-brand/10 text-brand'
                      : 'border-border bg-muted/60 text-muted-foreground group-hover:text-foreground',
                  )}
                >
                  <Icon className="size-4.5" strokeWidth={1.75} />
                </span>
                <span className="min-w-0 flex-1 pr-5">
                  <span className="flex flex-wrap items-center gap-1.5">
                    <span className="text-[13px] font-medium text-foreground">{t(`capture.modes.${option.value}.title`)}</span>
                    {option.recommended && !(isWindowsDesktop && option.value === 'transparent' && netfilterStatus && !netfilterStatus.installed) && (
                      <Badge
                        variant="secondary"
                        className="h-4.5 bg-brand/12 px-1.5 text-[11px] font-normal text-brand"
                      >
                        {t('capture.recommended')}
                      </Badge>
                    )}
                    {isWindowsDesktop && option.value === 'transparent' && netfilterStatus && (
                      netfilterStatus.installed ? (
                        netfilterStatus.version && (
                          <Badge
                            variant="secondary"
                            className="h-4.5 px-1.5 font-mono text-[11px] font-normal text-muted-foreground"
                          >
                            DLL v{netfilterStatus.version}
                          </Badge>
                        )
                      ) : (
                        <Badge
                          variant="outline"
                          className="h-4.5 border-amber-500/40 bg-amber-500/10 px-1.5 text-[11px] font-normal text-amber-600 dark:text-amber-400"
                        >
                          {t('capture.missingComponent')}
                        </Badge>
                      )
                    )}
                  </span>
                  <span className="mt-1.5 block text-xs leading-relaxed text-muted-foreground">
                    {t(`capture.modes.${option.value}.description`)}
                  </span>
                </span>
                <span
                  aria-hidden="true"
                  className={cn(
                    'absolute top-3.5 right-3.5 flex size-4.5 items-center justify-center rounded-full border transition-colors',
                    selected
                      ? 'border-brand bg-brand text-brand-foreground'
                      : 'border-muted-foreground/30 bg-transparent group-hover:border-muted-foreground/55',
                  )}
                >
                  {selected && <Check className="size-3" strokeWidth={2.5} />}
                </span>
              </span>
            </label>
          )
        })}
      </div>

      {showNetfilterImporter && netfilterStatus && onNetfilterChange ? (
        <NetFilterComponentPanel status={netfilterStatus} onStatusChange={onNetfilterChange} />
      ) : (
        <div
          role="status"
          className="mt-4 flex w-full items-start gap-2.5 rounded-xl border border-border bg-muted/40 px-4 py-3 text-left text-xs leading-relaxed text-muted-foreground"
        >
          <Info aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-muted-foreground/80" />
          <span>{message || (value ? modeHint(value, netfilterStatus) : t('welcome.capture.selectPrompt'))}</span>
        </div>
      )}
    </div>
  )
}
