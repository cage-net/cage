import { Check, ChevronLeft, Globe, LoaderCircle } from 'lucide-react'
import { formatSpeed } from '@/types'
import { countryFlagUrl, countryFromCode, normalizeNodeLabel } from '@/lib/countries'
import { cn } from '@/lib/utils'
import { memberDotClass, type MemberRuntime } from './tray-helpers'

/** Download bars grow upward and upload bars downward around the midline, each scaled independently to its window peak. */
export function RateChart({ history }: { history: [number, number][] }) {
  const width = 272
  const height = 56
  const middle = 34
  const step = width / 60
  const peakDown = Math.max(1, ...history.map(([down]) => down))
  const peakUp = Math.max(1, ...history.map(([, up]) => up))
  const offset = 60 - history.length
  return (
    <svg viewBox={`0 0 ${width} ${height}`} preserveAspectRatio="none" className="mt-1 block h-12 w-full" aria-hidden="true">
      {history.map(([down, up], index) => {
        const x = (offset + index) * step
        const downHeight = Math.max(1, (down / peakDown) * (middle - 2))
        const upHeight = Math.max(1, (up / peakUp) * (height - middle - 2))
        return (
          <g key={index}>
            <rect x={x} y={middle - downHeight} width={step - 1} height={downHeight} rx={1} className="fill-brand/75" />
            <rect x={x} y={middle + 1} width={step - 1} height={upHeight} rx={1} className="fill-upload/75" />
          </g>
        )
      })}
      <line x1={0} x2={width} y1={middle + 0.5} y2={middle + 0.5} className="stroke-border" />
    </svg>
  )
}

export function Rate({ label, value, color, align = 'start' }: { label: string; value: number | null | undefined; color: string; align?: 'start' | 'end' }) {
  const [number, unit] = value == null ? ['—', ''] : formatSpeed(value).split(' ')
  return (
    <div className={cn('min-w-0', align === 'end' && 'text-right')}>
      <div className={cn('flex items-center gap-1.5 text-[11px] text-muted-foreground', align === 'end' && 'justify-end')}>
        <span className={cn('size-1.5 rounded-[2px]', color)} />
        {label}
      </div>
      <div className="text-xl font-medium tabular-nums tracking-tight">
        {number}
        {unit && <span className="ml-0.5 text-[11px] font-normal text-muted-foreground">{unit}</span>}
      </div>
    </div>
  )
}

export function TrayNodeIcon({ name, code }: { name: string; code?: string }) {
  const country = countryFromCode(normalizeNodeLabel(name, code).country)
  return (
    <span className="flex w-4 shrink-0 items-center justify-center" aria-hidden="true">
      {country ? (
        <img
          src={countryFlagUrl(country)}
          alt=""
          width={16}
          height={12}
          className="h-3 w-4 rounded-[2px] object-cover ring-1 ring-foreground/10"
        />
      ) : (
        <Globe className="size-3.5 text-muted-foreground" strokeWidth={1.8} />
      )}
    </span>
  )
}

export function PageHeader({ title, onBack, disabled }: { title: string; onBack: () => void; disabled?: boolean }) {
  return (
    <button type="button" onClick={onBack} disabled={disabled} className="-ml-1 flex h-6.5 cursor-pointer items-center gap-1 rounded-md pr-2 pl-0.5 text-[13.5px] font-semibold hover:bg-foreground/[0.06] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:pointer-events-none">
      <ChevronLeft className="size-4 text-muted-foreground" aria-hidden="true" />
      {title}
    </button>
  )
}

export type OptionItem = {
  value: string
  label: string
  country?: string
  showIcon?: boolean
  state?: MemberRuntime['state']
  latency?: { text: string; className: string } | null
}

export function RadioOptionList({
  label,
  items,
  selected,
  disabled,
  readOnly,
  pending,
  emptyText,
  onSelect,
}: {
  label?: string
  items: OptionItem[]
  selected: string | null | undefined
  disabled: boolean
  readOnly?: boolean
  pending: boolean
  emptyText: string
  onSelect: (value: string) => void
}) {
  return (
    <ul role="radiogroup" aria-label={label} className="mt-2 min-h-0 flex-1 space-y-0.5 overflow-y-auto overscroll-contain pb-1">
      {items.length ? items.map((item) => {
        const chosen = item.value === selected
        const unhealthy = item.state === 'unhealthy'
        const displayLabel = item.showIcon ? normalizeNodeLabel(item.label, item.country).name : item.label
        return (
          <li key={item.value}>
            <button
              type="button"
              role="radio"
              aria-checked={chosen}
              disabled={disabled || readOnly}
              onClick={() => { if (!chosen && !readOnly) onSelect(item.value) }}
              className={cn(
                'flex h-8 w-full items-center gap-2 rounded-[7px] px-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand',
                chosen ? 'bg-brand/15' : !readOnly && 'cursor-pointer hover:bg-foreground/[0.06]',
                readOnly && 'cursor-default',
              )}
            >
              <span className="flex w-3.5 shrink-0 justify-center text-brand">
                {chosen ? (
                  pending ? <LoaderCircle className="size-3.5 animate-spin" /> : <Check className="size-3.5" strokeWidth={2.4} />
                ) : (
                  <span className={cn('size-1.5 rounded-full', item.state ? memberDotClass(item.state) : 'bg-muted-foreground/30')} aria-hidden="true" />
                )}
              </span>
              {item.showIcon && <TrayNodeIcon name={item.label} code={item.country} />}
              <span className={cn('min-w-0 flex-1 truncate text-[12.5px]', chosen && 'font-medium', unhealthy && 'text-muted-foreground')}>
                {displayLabel}
              </span>
              {item.latency && (
                <span className={cn('shrink-0 text-[11px] tabular-nums', item.latency.className)}>
                  {item.latency.text}
                </span>
              )}
            </button>
          </li>
        )
      }) : <li className="px-2 py-6 text-center text-xs text-muted-foreground">{emptyText}</li>}
    </ul>
  )
}
