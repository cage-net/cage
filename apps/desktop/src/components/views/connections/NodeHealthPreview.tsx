import { ArrowUpRight } from 'lucide-react'
import { useTranslation } from 'react-i18next'
import { CountryFlag } from '@/components/common/CountryFlag'
import { ProxyStatusBars } from '@/components/proxies/ProxyStatusBars'
import { Tooltip, TooltipContent, TooltipTrigger } from '@/components/ui/tooltip'
import type { NodeHealth } from '@/lib/node-health'
import { cn } from '@/lib/utils'

function NodeHealthTooltipCard({ health }: { health: NodeHealth }) {
  const { t } = useTranslation('connections')
  const isDown = health.status === 'down'
  return (
    <div className="w-60 space-y-2 py-0.5 text-left">
      <div className="flex items-center justify-between gap-2">
        <span className="flex min-w-0 items-center gap-1.5 font-medium text-popover-foreground">
          {health.country && <CountryFlag name={health.name} code={health.country} />}
          <span className="truncate">{health.name}</span>
        </span>
        <span
          className={cn(
            'shrink-0 rounded px-1.5 py-0.25 text-[10px] font-medium',
            isDown
              ? 'bg-destructive/15 text-destructive'
              : 'bg-amber-500/15 text-amber-700 dark:text-amber-400',
          )}
        >
          {health.label}
        </span>
      </div>
      <p className="text-[11px] leading-snug text-muted-foreground">{health.reason}</p>
      {health.bars.source !== 'none' && (
        <div className="space-y-1 border-t border-border/70 pt-1.5">
          <div className="flex items-center justify-between text-[10px] text-muted-foreground">
            <span>{t(health.bars.source === 'linkCheck' ? 'nodeHealth.tooltip.last24Checks' : 'nodeHealth.tooltip.last24hQuality')}</span>
            <span>{t('nodeHealth.tooltip.newestOnRight')}</span>
          </div>
          <ProxyStatusBars bars={health.bars} className="pointer-events-none justify-between" />
        </div>
      )}
      {health.affectedConnections > 0 && (
        <div className="text-[10px] text-muted-foreground tabular-nums">
          {t('nodeHealth.tooltip.affected', { count: health.affectedConnections })}
          {health.failedConnections > 0 ? t('nodeHealth.tooltip.failedSuffix', { count: health.failedConnections }) : ''}
        </div>
      )}
    </div>
  )
}

/** Inline node health dot beside policy columns or outbound detail chips (shown only when degraded/down; hover reveals a 24-slot status bar). */
export function NodeHealthDot({
  health,
  side = 'top',
}: {
  health?: NodeHealth
  side?: 'top' | 'bottom' | 'left' | 'right'
}) {
  const { t } = useTranslation('connections')
  if (!health || health.status === 'healthy') return null
  const isDown = health.status === 'down'
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          <span
            role="status"
            aria-label={t('nodeHealth.dotAria', { name: health.name, label: health.label })}
            className="inline-flex shrink-0 cursor-default items-center p-0.5"
          />
        }
      >
        <span
          className={cn(
            'size-1.5 rounded-full',
            isDown ? 'bg-destructive' : 'bg-amber-500 dark:bg-amber-400',
          )}
        />
      </TooltipTrigger>
      <TooltipContent side={side} className="p-2.5">
        <NodeHealthTooltipCard health={health} />
      </TooltipContent>
    </Tooltip>
  )
}

/** Lightweight degraded/down node alert strip above the connections table (returns null when all healthy, taking zero space). */
export function NodeOutageStrip({
  nodes,
  selectedNodeKey,
  onToggleNode,
  onNavigateProxies,
}: {
  nodes: NodeHealth[]
  selectedNodeKey: string | null
  onToggleNode: (nodeName: string) => void
  onNavigateProxies?: () => void
}) {
  const { t } = useTranslation('connections')
  if (nodes.length === 0) return null

  return (
    <div
      role="status"
      aria-label={t('nodeHealth.outageStripAria')}
      className="-mx-6 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5 border-y border-destructive/20 bg-destructive/[0.045] px-6 py-1.5 text-xs"
    >
      <div className="flex min-w-0 flex-wrap items-center gap-1.5">
        <span className="inline-flex shrink-0 items-center gap-1.5 font-medium text-destructive">
          <span className="size-1.5 rounded-full bg-destructive" aria-hidden="true" />
          {t('nodeHealth.outageLabel')}
        </span>
        {nodes.map((node) => {
          const active = selectedNodeKey === node.key
          return (
            <Tooltip key={node.key}>
              <TooltipTrigger
                render={
                  <button
                    type="button"
                    aria-pressed={active}
                    onClick={() => onToggleNode(node.name)}
                    className={cn(
                      'inline-flex cursor-pointer items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] transition-colors',
                      active
                        ? 'border-destructive/50 bg-destructive/15 font-medium text-destructive'
                        : 'border-destructive/25 bg-background/70 text-foreground hover:border-destructive/45 hover:bg-destructive/10',
                    )}
                  />
                }
              >
                {node.country && <CountryFlag name={node.name} code={node.country} />}
                <span className="font-medium">{node.name}</span>
                <span className="text-destructive/85">{node.label}</span>
                {node.affectedConnections > 0 && (
                  <span className="tabular-nums text-muted-foreground">
                    {node.affectedConnections}
                  </span>
                )}
              </TooltipTrigger>
              <TooltipContent side="bottom" className="p-2.5">
                <NodeHealthTooltipCard health={node} />
              </TooltipContent>
            </Tooltip>
          )
        })}
      </div>
      {onNavigateProxies && (
        <button
          type="button"
          onClick={onNavigateProxies}
          className="inline-flex shrink-0 cursor-pointer items-center gap-0.5 text-[11px] font-medium text-destructive/90 transition-colors hover:text-destructive"
        >
          <span>{t('details.goToProxies')}</span>
          <ArrowUpRight className="size-3.5" aria-hidden="true" />
        </button>
      )}
    </div>
  )
}
