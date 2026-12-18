import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import {
  Check,
  ClipboardPaste,
  CloudDownload,
  FileUp,
  Info,
  Link2,
  LogIn,
} from 'lucide-react'
import type { RoutingMode } from '@/types'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'
import { ProviderConnectPanel } from './ProviderConnectPanel'
import { ImportActions } from './ImportActions'
import type { ImportMethodId } from './index'

const SECONDARY_IMPORT_OPTIONS: ReadonlyArray<{
  id: Exclude<ImportMethodId, 'provider'>
  icon: typeof Link2
}> = [
  { id: 'subscription', icon: Link2 },
  { id: 'uri', icon: ClipboardPaste },
  { id: 'file', icon: FileUp },
  { id: 'sync', icon: CloudDownload },
]

const NODE_ROUTING_MODES: readonly RoutingMode[] = ['global', 'rule', 'direct']

export function ImportStep({
  selectedMethod,
  providerHost,
  providerConnected,
  imported,
  nodeRoutingMode,
  onSelectMethod,
  onChangeProvider,
  onChangeNodeRoutingMode,
  onImported,
}: {
  selectedMethod: ImportMethodId | null
  providerHost: string
  providerConnected: boolean
  imported: boolean
  nodeRoutingMode: RoutingMode
  onSelectMethod: (method: ImportMethodId | null) => void
  onChangeProvider: (next: { providerHost: string; providerConnected: boolean }) => void
  onChangeNodeRoutingMode: (mode: RoutingMode) => void
  onImported: (method: Exclude<ImportMethodId, 'provider'>, outbound?: string) => void
}) {
  const { t } = useTranslation('settings')
  const routingGroupId = useId()
  const providerSelected = selectedMethod === 'provider'
  const isNodeSource = selectedMethod === 'subscription' || selectedMethod === 'uri'
  const activeRoutingHint = t(`welcome.import.routing.${nodeRoutingMode}.hint`)

  return (
    <div className="flex flex-col items-center text-center">
      <h1 className="text-2xl font-semibold tracking-tight text-foreground">
        {t('welcome.import.title')}
      </h1>
      <p className="mt-2 max-w-md text-[13px] leading-relaxed text-muted-foreground">
        {t('welcome.import.subtitle')}
      </p>

      {/* Primary option: sign in with a provider (expands inline) */}
      <div
        className={cn(
          'mt-6 w-full overflow-hidden rounded-xl border text-left transition-all',
          providerSelected
            ? 'border-brand bg-brand/[0.03] ring-1 ring-brand/25'
            : 'border-border bg-card hover:border-foreground/20 hover:bg-muted/35',
        )}
      >
        <button
          type="button"
          aria-expanded={providerSelected}
          onClick={() => onSelectMethod(providerSelected ? null : 'provider')}
          className="group relative flex w-full cursor-pointer items-start gap-3.5 p-4 text-left outline-none focus-visible:ring-2 focus-visible:ring-inset focus-visible:ring-brand"
        >
          <span
            aria-hidden="true"
            className={cn(
              'mt-0.5 flex size-9 shrink-0 items-center justify-center rounded-lg border transition-colors',
              providerSelected
                ? 'border-brand/25 bg-brand/10 text-brand'
                : 'border-border bg-muted/60 text-muted-foreground group-hover:text-foreground',
            )}
          >
            <LogIn className="size-4.5" strokeWidth={1.75} />
          </span>
          <span className="min-w-0 flex-1 pr-6">
            <span className="flex flex-wrap items-center gap-2">
              <span className="text-[13px] font-medium text-foreground">{t('welcome.import.methods.provider')}</span>
              <Badge
                variant="secondary"
                className="h-4.5 bg-brand/12 px-1.5 text-[11px] font-normal text-brand"
              >
                {t('capture.recommended')}
              </Badge>
              {providerConnected && providerHost && !providerSelected && (
                <Badge
                  variant="outline"
                  className="h-4.5 border-brand/30 px-1.5 text-[11px] font-normal text-brand"
                >
                  {t('welcome.import.providerConnected', { host: providerHost })}
                </Badge>
              )}
            </span>
            <span className="mt-1 block text-xs leading-relaxed text-muted-foreground">
              {t('welcome.import.providerDescription')}
            </span>
          </span>
          <span
            aria-hidden="true"
            className={cn(
              'absolute top-4 right-4 flex size-4.5 items-center justify-center rounded-full border transition-colors',
              providerSelected
                ? 'border-brand bg-brand text-brand-foreground'
                : 'border-muted-foreground/30 bg-transparent group-hover:border-muted-foreground/55',
            )}
          >
            {providerSelected && <Check className="size-3" strokeWidth={2.5} />}
          </span>
        </button>

        <div
          inert={!providerSelected}
          aria-hidden={!providerSelected}
          className={cn(
            'grid transition-[grid-template-rows,opacity] duration-200 ease-out motion-reduce:transition-none',
            providerSelected ? 'grid-rows-[1fr] opacity-100' : 'pointer-events-none grid-rows-[0fr] opacity-0',
          )}
        >
          <div className="min-h-0 overflow-hidden">
            <div className="border-t border-border/70 px-4 py-3.5">
              <ProviderConnectPanel
                host={providerHost}
                connected={providerConnected}
                onChange={onChangeProvider}
              />
            </div>
          </div>
        </div>
      </div>

      {/* Divider */}
      <div className="my-3.5 flex w-full items-center gap-3" aria-hidden="true">
        <span className="h-px flex-1 bg-border" />
        <span className="text-[11px] text-muted-foreground">{t('welcome.import.divider')}</span>
        <span className="h-px flex-1 bg-border" />
      </div>

      {/* Secondary options: 4 manual/legacy import methods (2×2) */}
      <div className="grid w-full grid-cols-1 gap-3 sm:grid-cols-2">
        {SECONDARY_IMPORT_OPTIONS.map((option) => {
          const Icon = option.icon
          const selected = selectedMethod === option.id
          return (
            <button
              key={option.id}
              type="button"
              aria-pressed={selected}
              onClick={() => onSelectMethod(selected ? null : option.id)}
              className={cn(
                'group relative flex h-full cursor-pointer items-start gap-3 rounded-xl border p-3.5 text-left transition-all outline-none',
                'focus-visible:ring-2 focus-visible:ring-brand focus-visible:ring-offset-2 focus-visible:ring-offset-background',
                selected
                  ? 'border-brand bg-brand/[0.04] ring-1 ring-brand/25'
                  : 'border-border bg-card hover:border-foreground/20 hover:bg-muted/35',
              )}
            >
              <span
                aria-hidden="true"
                className={cn(
                  'mt-0.5 flex size-8.5 shrink-0 items-center justify-center rounded-lg border transition-colors',
                  selected
                    ? 'border-brand/25 bg-brand/10 text-brand'
                    : 'border-border bg-muted/60 text-muted-foreground group-hover:text-foreground',
                )}
              >
                <Icon className="size-4" strokeWidth={1.75} />
              </span>
              <span className="min-w-0 flex-1 pr-5">
                <span className="block text-[13px] font-medium text-foreground">
                  {t(`welcome.import.methods.${option.id}`)}
                </span>
                <span className="mt-1 block text-xs leading-relaxed text-muted-foreground">
                  {t(`welcome.import.descriptions.${option.id}`)}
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
            </button>
          )
        })}
      </div>

      {selectedMethod && selectedMethod !== 'provider' && (
        <div className="w-full">
          <ImportActions key={selectedMethod} method={selectedMethod} imported={imported}
            onImported={(outbound) => onImported(selectedMethod, outbound)} />
        </div>
      )}

      {/* Dynamic contextual hint at the bottom (shown when provider sign-in is not selected) */}
      {!providerSelected && (
        <div className="mt-3.5 w-full text-left">
          {isNodeSource ? (
            <div className="animate-in fade-in-0 slide-in-from-top-1 duration-200 rounded-xl border border-border bg-card px-4 py-3 motion-reduce:animate-none">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <span id={`${routingGroupId}-label`} className="text-xs font-medium text-foreground">
                  {t('welcome.import.routingLabel')}
                </span>
                <div
                  role="radiogroup"
                  aria-labelledby={`${routingGroupId}-label`}
                  className="inline-grid grid-cols-3 gap-0.5 rounded-lg bg-muted p-0.5"
                >
                  {NODE_ROUTING_MODES.map((mode) => (
                    <label key={mode} className="min-w-0">
                      <input
                        type="radio"
                        name={routingGroupId}
                        value={mode}
                        checked={nodeRoutingMode === mode}
                        onChange={() => onChangeNodeRoutingMode(mode)}
                        className="peer sr-only"
                      />
                      <span className="flex h-6.5 cursor-pointer items-center justify-center rounded-md px-2.5 text-xs text-muted-foreground transition-colors hover:text-foreground peer-checked:bg-card dark:peer-checked:bg-[color-mix(in_oklch,var(--muted),var(--foreground)_12%)] peer-checked:font-medium peer-checked:text-foreground peer-checked:shadow-xs peer-focus-visible:ring-1 peer-focus-visible:ring-brand">
                        {t(`welcome.import.routing.${mode}.label`)}
                      </span>
                    </label>
                  ))}
                </div>
              </div>
              {activeRoutingHint && (
                <p className="mt-2 text-xs text-muted-foreground">{activeRoutingHint}</p>
              )}
            </div>
          ) : (
            <div className="flex items-start gap-2.5 rounded-xl border border-border bg-muted/40 px-4 py-2.5 text-xs leading-relaxed text-muted-foreground">
              <Info aria-hidden="true" className="mt-0.5 size-3.5 shrink-0 text-muted-foreground/80" />
              <span>
                {selectedMethod === 'file' || selectedMethod === 'sync'
                  ? t('welcome.import.fileHint')
                  : t('welcome.import.skipHint')}
              </span>
            </div>
          )}
        </div>
      )}
    </div>
  )
}
