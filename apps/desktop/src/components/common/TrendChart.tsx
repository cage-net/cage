import { useId, useMemo, useState, type MouseEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { RuntimeEventMarkers } from '@/components/common/RuntimeEventMarkers'
import { formatShortTime } from '@/lib/format'
import type { RuntimeEvent } from '@/lib/runtime-events'
import { cn } from '@/lib/utils'

export interface TrendPoint {
  time: number
  value: number
}

export interface TrendMarker {
  time: number
  dashed?: boolean
  title: string
}

export interface TrendChartProps {
  label: string
  summary: string
  segments: TrendPoint[][]
  since?: number
  until?: number
  events?: RuntimeEvent[]
  markers?: TrendMarker[]
  /** Minimum upper bound for the Y axis; defaults to 1. */
  floor?: number
  /** When true, renders dots and hover tooltips for every sample point; otherwise only renders dots for single-point segments. */
  showAllPoints?: boolean
  pointTitle?: (point: TrendPoint) => string
  formatTime?: (value: number) => string
  /** Formatter for the hover readout; enables the hover crosshair when provided. */
  formatValue?: (value: number) => string
  /** Externally controlled hover timestamp (for syncing crosshairs across multiple charts). */
  hoverTime?: number | null
  onHoverTimeChange?: (time: number | null) => void
  /** Tailwind text-* class for the line and fill color; defaults to text-brand. */
  colorClass?: string
  svgClassName?: string
  ariaLabel?: string
}

/** General segmented time-series line chart leaving gaps for missing intervals, with runtime events, vertical change markers, and synced hover readouts. */
export function TrendChart({
  label,
  summary,
  segments,
  since,
  until,
  events = [],
  markers = [],
  floor = 1,
  showAllPoints = false,
  pointTitle,
  formatTime = formatShortTime,
  formatValue,
  hoverTime,
  onHoverTimeChange,
  colorClass = 'text-brand',
  svgClassName = 'mt-2 h-24 w-full',
  ariaLabel,
}: TrendChartProps) {
  const { t } = useTranslation('common')
  const gradientId = useId().replace(/:/g, '')
  const [localHoverTime, setLocalHoverTime] = useState<number | null>(null)
  const activeHoverTime = hoverTime !== undefined ? hoverTime : localHoverTime
  const setHover = onHoverTimeChange ?? setLocalHoverTime

  const allPoints = useMemo(() => segments.flat(), [segments])
  const peak = Math.max(0, ...allPoints.map((point) => point.value))
  const maximum = Math.max(floor, peak) * 1.1
  const hasRange = since !== undefined && until !== undefined
  const width = hasRange ? Math.max(1, until - since) : 1
  const x = (time: number) => (hasRange ? ((time - since) / width) * 500 : 0)
  const y = (value: number) => 95 - (value / maximum) * 84

  const hoveredPoint = useMemo(() => {
    if (activeHoverTime == null || !allPoints.length || !hasRange) return null
    let best: TrendPoint | null = null
    let bestDist = Infinity
    for (const point of allPoints) {
      const dist = Math.abs(point.time - activeHoverTime)
      if (dist < bestDist) {
        best = point
        bestDist = dist
      }
    }
    // Treat gaps wider than 6% of the window as missing samples instead of snapping to distant points.
    if (!best || bestDist > width * 0.06) return null
    return best
  }, [activeHoverTime, allPoints, hasRange, width])

  const interactive = !!formatValue && hasRange && allPoints.length > 0
  const handleMouseMove = (event: MouseEvent<SVGSVGElement>) => {
    if (!interactive || since === undefined) return
    const rect = event.currentTarget.getBoundingClientRect()
    if (rect.width <= 0) return
    const ratio = Math.max(0, Math.min(1, (event.clientX - rect.left) / rect.width))
    setHover(since + ratio * width)
  }

  const readout =
    activeHoverTime != null && formatValue
      ? hoveredPoint
        ? `${formatTime(hoveredPoint.time)} · ${formatValue(hoveredPoint.value)}`
        : `${formatTime(activeHoverTime)} · ${t('labels.noSamples')}`
      : summary

  return (
    <figure className="min-w-0">
      <figcaption className="flex items-baseline justify-between gap-2 text-xs">
        <span className="truncate font-medium text-foreground">{label}</span>
        <span className="shrink-0 tabular-nums text-muted-foreground">{readout}</span>
      </figcaption>
      <svg
        viewBox="0 0 500 100"
        className={cn(svgClassName, interactive && 'cursor-crosshair select-none')}
        role="img"
        aria-label={ariaLabel ?? t('trendChart.ariaLabel', { label })}
        onMouseMove={interactive ? handleMouseMove : undefined}
        onMouseLeave={interactive ? () => setHover(null) : undefined}
      >
        <defs>
          <linearGradient id={`trend-grad-${gradientId}`} x1="0" y1="0" x2="0" y2="1">
            <stop offset="0%" stopColor="currentColor" stopOpacity="0.18" />
            <stop offset="100%" stopColor="currentColor" stopOpacity="0" />
          </linearGradient>
        </defs>
        {hasRange && <RuntimeEventMarkers events={events} since={since} until={until} />}
        <path d="M0 11 H500 M0 53 H500" stroke="currentColor" strokeDasharray="3 3" className="text-border/70" />
        <path d="M0 95 H500" stroke="currentColor" className="text-border" />
        {hasRange &&
          markers.map((marker) => {
            const posX = x(marker.time)
            return (
              <line
                key={marker.time}
                x1={posX}
                x2={posX}
                y1="5"
                y2="95"
                stroke="currentColor"
                strokeDasharray={marker.dashed ? '3 3' : undefined}
                className="text-muted-foreground/70"
              >
                <title>{marker.title}</title>
              </line>
            )
          })}
        {segments.map((segment, index) => {
          const polylinePoints = segment.map((point) => `${x(point.time)},${y(point.value)}`).join(' ')
          const areaPoints =
            segment.length > 1
              ? `${x(segment[0].time)},95 ${polylinePoints} ${x(segment[segment.length - 1].time)},95`
              : null
          return (
            <g key={index} className={colorClass}>
              {areaPoints && <polygon points={areaPoints} fill={`url(#trend-grad-${gradientId})`} />}
              {segment.length > 1 && (
                <polyline
                  fill="none"
                  stroke="currentColor"
                  strokeWidth="2"
                  strokeLinecap="round"
                  strokeLinejoin="round"
                  points={polylinePoints}
                />
              )}
              {showAllPoints
                ? segment.map((point) => (
                    <circle key={point.time} cx={x(point.time)} cy={y(point.value)} r="2" fill="currentColor">
                      {pointTitle && <title>{pointTitle(point)}</title>}
                    </circle>
                  ))
                : segment.length === 1 && (
                    <circle cx={x(segment[0].time)} cy={y(segment[0].value)} r="2.5" fill="currentColor" />
                  )}
            </g>
          )
        })}
        {activeHoverTime != null && hasRange && (
          <g className="pointer-events-none">
            <line
              x1={x(hoveredPoint ? hoveredPoint.time : activeHoverTime)}
              x2={x(hoveredPoint ? hoveredPoint.time : activeHoverTime)}
              y1="5"
              y2="95"
              stroke="currentColor"
              strokeDasharray="2 2"
              className="text-muted-foreground/70"
            />
            {hoveredPoint && (
              <circle
                cx={x(hoveredPoint.time)}
                cy={y(hoveredPoint.value)}
                r="3.5"
                fill="currentColor"
                stroke="var(--background)"
                strokeWidth="1.5"
                className={colorClass}
              />
            )}
          </g>
        )}
      </svg>
      {hasRange && (
        <div className="mt-1 flex justify-between text-[11px] tabular-nums text-muted-foreground">
          <span>{formatTime(since)}</span>
          <span>{formatTime(until)}</span>
        </div>
      )}
    </figure>
  )
}
