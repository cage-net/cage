import { useEffect, useId, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { DiagnosticSnapshot } from '@/lib/network-diagnostics'
import { alignFrame, chartFrame, interpolateFrame, smoothPath, type ChartFrame } from '@/lib/iperf3-chart'

const colors = { upload: '#3b82f6', download: '#a855f7' }

export function Iperf3RateChart({ report, duration }: { report: NonNullable<DiagnosticSnapshot['report']['iperf3']>; duration: number }) {
  const { t } = useTranslation('diagnostics')
  const id = useId().replace(/:/g, '')
  // Equal backend snapshots must not restart a finished animation.
  const targetKey = JSON.stringify(chartFrame(report, duration))
  const [shown, setShown] = useState<ChartFrame>(() => ({ upload: [], download: [], ceiling: JSON.parse(targetKey).ceiling }))
  const current = useRef(shown)
  useEffect(() => {
    const target: ChartFrame = JSON.parse(targetKey)
    const from = alignFrame(current.current, target)
    const media = window.matchMedia('(prefers-reduced-motion: reduce)')
    let frame = 0
    const finish = () => {
      cancelAnimationFrame(frame)
      current.current = target
      setShown(target)
    }
    const onPreference = () => { if (media.matches) finish() }
    if (media.matches) { finish(); return }
    media.addEventListener('change', onPreference)
    const start = performance.now()
    frame = requestAnimationFrame(function step(now) {
      const progress = Math.min(1, (now - start) / 700)
      current.current = interpolateFrame(from, target, 1 - (1 - progress) ** 3)
      setShown(current.current)
      if (progress < 1) frame = requestAnimationFrame(step)
    })
    return () => { cancelAnimationFrame(frame); media.removeEventListener('change', onPreference) }
  }, [targetKey])
  return <div>
    <div className="mb-1 flex justify-between text-[11px] text-muted-foreground"><span>{t('iperf3.chartTitle')}</span><span className="tabular-nums">{(shown.ceiling / 1e6).toFixed(1)} Mbps</span></div>
    <svg viewBox="0 0 600 170" preserveAspectRatio="none" className="h-40 w-full overflow-hidden" role="img" aria-label={t('iperf3.chartAria', { elapsed: Math.min(duration, report.elapsedSecs).toFixed(1) })}>
      <defs>{(['upload', 'download'] as const).map((key) => <linearGradient key={key} id={`${id}-${key}`} x1="0" y1="0" x2="0" y2="1"><stop offset="0%" stopColor={colors[key]} stopOpacity="0.22" /><stop offset="100%" stopColor={colors[key]} stopOpacity="0.02" /></linearGradient>)}</defs>
      {[10, 85, 160].map((at) => <line key={at} x1="0" x2="600" y1={at} y2={at} className="stroke-border" strokeDasharray="3 5" />)}
      {(['upload', 'download'] as const).map((key) => {
        const points = shown[key], last = points.at(-1)
        if (!last) return null
        const path = smoothPath(points)
        return <g key={key}><path d={`${path} L${last.x},160 L0,160 Z`} fill={`url(#${id}-${key})`} /><path data-rate={key} d={path} fill="none" stroke={colors[key]} strokeWidth="2" vectorEffect="non-scaling-stroke" /><circle cx={last.x} cy={last.y} r="2.5" fill={colors[key]} /></g>
      })}
    </svg>
    <div className="mt-1 flex justify-between text-[11px] tabular-nums text-muted-foreground"><span>{t('iperf3.seconds', { count: 0 })}</span><span>{t('iperf3.seconds', { count: duration })}</span></div>
  </div>
}
