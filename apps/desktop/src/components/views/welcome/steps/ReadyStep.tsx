import { useTranslation } from 'react-i18next'
import { Check, PanelTop } from 'lucide-react'
import { useTheme } from '@/hooks/use-theme'
import { isMacDesktop } from '@/lib/platform'
import { GeoDownload } from '@/components/shared/GeoDownload'
import { Switch } from '@/components/ui/switch'
import {
  getCaptureModeLabel,
  getImportMethodLabel,
  getRoutingModeLabel,
  getThemeLabel,
  type WelcomeDraft,
  type WelcomeStepId,
} from './index'

export function ReadyStep({
  draft,
  readOnly,
  onChangeDraft,
  onJumpToStep,
}: {
  draft: WelcomeDraft & { nodeRoutingMode: NonNullable<WelcomeDraft['nodeRoutingMode']>; blockStun: boolean; dnsLogs: boolean }
  readOnly: boolean
  onChangeDraft: (patch: Partial<WelcomeDraft>) => void
  onJumpToStep: (step: WelcomeStepId) => void
}) {
  const { t } = useTranslation('settings')
  const { preference } = useTheme()
  const isNodeSource = draft.importMethod === 'subscription' || draft.importMethod === 'uri'
  const methodLabel = draft.importMethod ? getImportMethodLabel(draft.importMethod) : ''
  const importSummary = draft.importMethod === 'provider'
    ? draft.providerConnected && draft.providerHost
      ? `${methodLabel} · ${draft.providerHost}`
      : draft.providerHost
        ? t('welcome.ready.pendingSignIn', { method: methodLabel, host: draft.providerHost })
        : methodLabel
    : draft.importMethod
      ? draft.imported?.method === draft.importMethod
        ? isNodeSource ? `${methodLabel} · ${getRoutingModeLabel(draft.nodeRoutingMode)}` : methodLabel
        : t('welcome.ready.incomplete', { method: methodLabel })
      : t('welcome.ready.skipImport')

  const summaryRows: ReadonlyArray<{
    label: string
    value: string
    step: WelcomeStepId
  }> = [
    { label: t('welcome.ready.rows.theme'), value: getThemeLabel(preference), step: 'appearance' },
    { label: t('welcome.ready.rows.capture'), value: draft.captureMode ? getCaptureModeLabel(draft.captureMode) : t('welcome.ready.currentCaptureMode'), step: 'capture' },
    { label: t('welcome.ready.rows.import'), value: importSummary, step: 'import' },
  ]

  return (
    <div className="flex flex-col items-center text-center">
      <div
        aria-hidden="true"
        className="mx-auto mb-5 flex size-12 items-center justify-center rounded-[14px] border border-brand/25 bg-brand/10 text-brand"
      >
        <Check className="size-6" strokeWidth={2.25} />
      </div>
      <h1 className="text-2xl font-semibold tracking-tight text-foreground">
        {t('welcome.ready.title')}
      </h1>
      <p className="mt-2 max-w-lg text-[13px] leading-relaxed text-muted-foreground">
        {t('welcome.ready.subtitle')}
      </p>

      <div className="mt-7 w-full space-y-3.5 text-left">
        {/* Selected configuration summary */}
        <dl className="divide-y divide-border rounded-xl border border-border bg-card text-[13px]">
          {summaryRows.map((row) => (
            <div key={row.step} className="flex items-center justify-between gap-4 px-4 py-3">
              <dt className="shrink-0 text-muted-foreground">{row.label}</dt>
              <dd className="flex min-w-0 items-center gap-3">
                <span className="truncate font-medium text-foreground">{row.value}</span>
                <button
                  type="button"
                  onClick={() => onJumpToStep(row.step)}
                  className="shrink-0 cursor-pointer text-xs text-muted-foreground transition-colors hover:text-brand"
                >
                  {t('welcome.ready.adjust')}
                </button>
              </dd>
            </div>
          ))}
        </dl>

        {/* Lightweight common preferences */}
        <div className="divide-y divide-border rounded-xl border border-border bg-card text-[13px]">
          <GeoDownload placement="welcome" />
          <div className="flex items-center justify-between gap-6 px-4 py-3">
            <div className="min-w-0">
              <div className="font-medium text-foreground">{t('network.privacy.blockStun')}</div>
              <p className="mt-0.5 text-xs text-muted-foreground">
                {t('network.privacy.blockStunHint')}
              </p>
            </div>
            <Switch
              aria-label={t('network.privacy.blockStun')}
              checked={draft.blockStun}
              disabled={readOnly}
              onCheckedChange={(blockStun) => onChangeDraft({ blockStun })}
            />
          </div>
          {isMacDesktop && (
            <div className="flex items-center justify-between gap-6 px-4 py-3">
              <div className="min-w-0">
                <div className="font-medium text-foreground">{t('system.dnsLog.toggle')}</div>
                <p className="mt-0.5 text-xs text-muted-foreground">
                  {t('system.dnsLog.hint')}
                </p>
              </div>
              <Switch
                aria-label={t('system.dnsLog.toggle')}
                checked={draft.dnsLogs}
                onCheckedChange={(dnsLogs) => onChangeDraft({ dnsLogs })}
              />
            </div>
          )}
        </div>

        {/* System tray persistence notice */}
        <div className="flex items-center gap-2.5 rounded-xl border border-border bg-muted/40 px-4 py-3 text-xs leading-relaxed text-muted-foreground">
          <PanelTop aria-hidden="true" className="size-3.5 shrink-0 text-muted-foreground/80" />
          <span>
            {isMacDesktop ? t('welcome.ready.trayHintMac') : t('welcome.ready.trayHintOther')}
          </span>
        </div>
      </div>
    </div>
  )
}
