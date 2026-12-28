import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowRight, ChevronsDownUp, ChevronsUpDown, Globe, Route } from 'lucide-react'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import { getRoutingModes, type RoutingChange, type RoutingView } from '@/lib/routing'
import type { RoutingMode } from '@/types'
import { cn } from '@/lib/utils'

const MODE_ICONS: Record<RoutingMode, typeof Globe> = {
  global: Globe,
  rule: Route,
  direct: ArrowRight,
}

const triggerClass =
  'border-transparent bg-foreground/[0.07] text-xs hover:bg-foreground/[0.1] dark:bg-foreground/[0.07] dark:hover:bg-foreground/[0.1]'

export function RoutingControl({ view, disabled, collapsed, hideOutbound, layout = 'horizontal', onChange }: {
  view: RoutingView | null
  disabled: boolean
  collapsed?: boolean
  hideOutbound?: boolean
  layout?: 'horizontal' | 'vertical'
  onChange: (change: RoutingChange) => void
}) {
  const { t } = useTranslation('common')
  const [expanded, setExpanded] = useState(false)
  const [popMode, setPopMode] = useState<RoutingMode | null>(null)
  const containerRef = useRef<HTMLDivElement>(null)
  const open = expanded && !disabled && !!view
  const routingModes = getRoutingModes()

  useEffect(() => {
    if (!open) return
    const onPointerDown = (event: PointerEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setExpanded(false)
      }
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') setExpanded(false)
    }
    window.addEventListener('pointerdown', onPointerDown)
    window.addEventListener('keydown', onKeyDown)
    return () => {
      window.removeEventListener('pointerdown', onPointerDown)
      window.removeEventListener('keydown', onKeyDown)
    }
  }, [open])

  const options = view?.mode === 'direct' ? view.directOptions : view?.globalOptions ?? []
  const selected = view?.mode === 'direct' ? view.directOutbound : view?.globalOutbound ?? ''
  const outboundItems = [
    ...(selected !== '' && !options.includes(selected) ? [{ value: selected, label: selected }] : []),
    ...options.map((name) => ({ value: name, label: name === 'DIRECT' ? t('labels.systemDefault') : name })),
  ]
  const selectedLabel = outboundItems.find((item) => item.value === selected)?.label ?? t('labels.unselected')
  const currentMode = view?.mode ?? 'rule'
  const ToggleIcon = open ? ChevronsDownUp : ChevronsUpDown

  const selectVerticalMode = (mode: RoutingMode) => {
    if (!open) {
      setExpanded(true)
      return
    }
    if (view?.mode !== mode) onChange({ mode })
    setExpanded(false)
  }

  const outboundControl = !hideOutbound && view && view.mode !== 'rule' && (
    collapsed ? (
      <Select value={selected || null} items={outboundItems} disabled={disabled}
        onValueChange={(next) => { if (next !== null && next !== selected) onChange({ outbound: next }) }}>
        <Tooltip>
          <TooltipTrigger
            render={
              <SelectTrigger size="sm" aria-label={t('routingMode.outboundAria', { mode: view.mode === 'global' ? t('routingMode.global.label') : t('routingMode.direct.label') })}
                className={cn(triggerClass, 'w-full justify-center gap-0.5 px-1.5 text-[11px] [&>svg]:size-3')}>
                <span className="truncate">{t('routingMode.outbound')}</span>
              </SelectTrigger>
            }
          />
          <TooltipContent side="right">
            <span>{view.mode === 'global' ? t('routingMode.globalOutbound') : t('routingMode.directOutbound')}: {selectedLabel}</span>
          </TooltipContent>
        </Tooltip>
        <SelectContent align="start" alignItemWithTrigger={false}>
          {outboundItems.map((item) => <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>)}
        </SelectContent>
      </Select>
    ) : (
      <div className="flex min-w-0 items-center gap-2 text-xs">
        <span className="shrink-0 text-muted-foreground">{t('routingMode.outbound')}</span>
        <Select value={selected || null} items={outboundItems} disabled={disabled}
          onValueChange={(next) => { if (next !== null && next !== selected) onChange({ outbound: next }) }}>
          <SelectTrigger size="sm" aria-label={t('routingMode.outboundAria', { mode: view.mode === 'global' ? t('routingMode.global.label') : t('routingMode.direct.label') })}
            className={cn(triggerClass, 'min-w-0 flex-1')}>
            <SelectValue placeholder={t('routingMode.selectOutbound')} />
          </SelectTrigger>
          <SelectContent align="start" alignItemWithTrigger={false}>
            {outboundItems.map((item) => <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>)}
          </SelectContent>
        </Select>
      </div>
    )
  )

  return <div ref={containerRef} className={cn('space-y-1.5', collapsed && 'flex flex-col items-center')}>
    {collapsed || layout === 'vertical' ? (
      <div role="radiogroup" aria-label={t('routingMode.ariaLabel')} className={cn(
        'flex flex-col rounded-xl bg-foreground/[0.07] p-1',
        collapsed ? 'w-10 items-center' : 'w-full',
      )}>
        {routingModes.map((mode) => {
          const Icon = MODE_ICONS[mode.value]
          const active = view?.mode === mode.value
          const shown = open || mode.value === currentMode
          const button = (
            <button
              type="button"
              role={open ? 'radio' : undefined}
              aria-checked={open ? active : undefined}
              aria-expanded={mode.value === currentMode ? open : undefined}
              aria-label={collapsed ? `${mode.label}: ${mode.description}` : undefined}
              tabIndex={shown ? 0 : -1}
              aria-hidden={!shown}
              disabled={disabled || !view}
              onClick={() => selectVerticalMode(mode.value)}
              className={cn(
                'flex cursor-pointer items-center rounded-lg transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-not-allowed disabled:opacity-60',
                collapsed ? 'size-8 justify-center' : 'h-7.5 w-full gap-2 px-2 text-left',
                open && active
                  ? 'bg-card/80 text-foreground shadow-xs dark:bg-foreground/[0.14]'
                  : active
                    ? 'text-foreground hover:bg-foreground/[0.05]'
                    : 'text-muted-foreground hover:text-foreground',
              )}
            >
              <Icon className={collapsed ? 'size-4' : 'size-3.5 shrink-0'} strokeWidth={collapsed ? 1.9 : 2} aria-hidden="true" />
              {!collapsed && (
                <>
                  <span className={cn('shrink-0 whitespace-nowrap text-xs', active && 'font-medium')}>{mode.label}</span>
                  <span className={cn('ml-auto min-w-0 truncate text-[11px]', active ? 'text-foreground/65' : 'text-muted-foreground/80')}>
                    {mode.description}
                  </span>
                  <ToggleIcon
                    className={cn('size-3.5 shrink-0 text-muted-foreground transition-opacity', mode.value === currentMode ? 'opacity-70' : 'opacity-0')}
                    aria-hidden="true"
                  />
                </>
              )}
            </button>
          )
          return (
            <div
              key={mode.value}
              className={cn(
                'grid transition-[grid-template-rows,opacity] duration-200 ease-out motion-reduce:transition-none',
                shown ? 'grid-rows-[1fr] opacity-100' : 'pointer-events-none grid-rows-[0fr] opacity-0',
              )}
            >
              <div className="min-h-0 overflow-hidden">
                {collapsed ? (
                  <Tooltip>
                    <TooltipTrigger render={button} />
                    <TooltipContent side="right">
                      <span className="font-medium">{mode.label}</span>
                      <span className="ml-1.5 text-muted-foreground">{mode.description}</span>
                    </TooltipContent>
                  </Tooltip>
                ) : button}
              </div>
            </div>
          )
        })}
      </div>
    ) : (
      <div role="radiogroup" aria-label={t('routingMode.ariaLabel')} className="relative grid grid-cols-3 rounded-[10px] bg-foreground/[0.065] p-[3px] ring-1 ring-inset ring-foreground/[0.07]">
        <div aria-hidden="true" className="pointer-events-none absolute inset-[3px] grid grid-cols-3">
          <div
            className={cn(
              'h-full w-full rounded-[7px] bg-card/85 shadow-xs transition-[transform,opacity] duration-[280ms] ease-[cubic-bezier(0.32,1.15,0.48,1)] motion-reduce:transition-none dark:bg-foreground/[0.15] dark:ring-1 dark:ring-inset dark:ring-foreground/[0.08]',
              !view && 'opacity-0',
            )}
            style={{ transform: `translateX(${Math.max(0, routingModes.findIndex((mode) => mode.value === currentMode)) * 100}%)` }}
          />
        </div>
        {routingModes.map((mode) => {
          const Icon = MODE_ICONS[mode.value]
          const active = view?.mode === mode.value
          return (
            <button key={mode.value} type="button" role="radio" aria-checked={active} title={mode.description}
              disabled={disabled || !view} onClick={() => {
                if (view?.mode !== mode.value) {
                  setPopMode(mode.value)
                  onChange({ mode: mode.value })
                }
              }}
              className={cn(
                'relative z-10 flex h-7 cursor-pointer items-center justify-center gap-1.5 rounded-[7px] px-1 text-center transition-colors duration-200 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-not-allowed disabled:opacity-60',
                active ? 'font-medium text-foreground' : 'text-muted-foreground hover:text-foreground',
              )}>
              <span
                className={cn('inline-flex shrink-0', active && popMode === mode.value && 'tray-mode-pop')}
                onAnimationEnd={() => { if (popMode === mode.value) setPopMode(null) }}
              >
                <Icon className="size-[13px]" strokeWidth={2} aria-hidden="true" />
              </span>
              <span className="text-xs leading-tight">{mode.label}</span>
            </button>
          )
        })}
      </div>
    )}
    {outboundControl}
  </div>
}
