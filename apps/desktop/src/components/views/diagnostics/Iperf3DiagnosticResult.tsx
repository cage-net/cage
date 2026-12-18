import { useTranslation } from 'react-i18next'
import { TweenedNumber } from '@/components/common/TweenedNumber'
import { formatNumber } from '@/lib/format'
import type { DiagnosticSnapshot, Iperf3Transfer } from '@/lib/network-diagnostics'
import { formatBytes } from '@/types'
import { Iperf3RateChart } from './Iperf3RateChart'

const rate = (value: number) => `${formatNumber(value / 1e6, { minimumFractionDigits: 1, maximumFractionDigits: 1 })} Mbps`
const peakRate = (transfer: Iperf3Transfer) => Math.max(0, ...transfer.intervals.map((v) => v.bitsPerSecond))
const currentRate = (transfer: Iperf3Transfer) => transfer.intervals.at(-1)?.bitsPerSecond ?? 0
const colors = { upload: '#3b82f6', download: '#a855f7' }

export function Iperf3DiagnosticResult({ snapshot }: { snapshot: DiagnosticSnapshot }) {
  const { t } = useTranslation(['diagnostics', 'common'])
  const report = snapshot.report.iperf3
  if (!report) return null
  const options = snapshot.params.iperf3
  const duration = options?.durationSecs ?? 10
  const measuring = snapshot.state === 'running' && snapshot.report.stage !== 'speedExchanging'
  const series = [
    ...(report.upload ? [{ key: 'upload' as const, label: t('common:direction.upload'), transfer: report.upload }] : []),
    ...(report.download ? [{ key: 'download' as const, label: t('common:direction.download'), transfer: report.download }] : []),
  ]
  const elapsed = Math.min(duration, report.elapsedSecs)
  const percent = Math.min(100, elapsed / duration * 100)
  return <div className="space-y-4 rounded-xl border border-border p-5">
    <div className={`grid gap-5 ${series.length > 1 ? 'sm:grid-cols-2' : ''}`}>
      {series.map(({ key, label, transfer }) => <div key={key}>
        <p className="flex items-center gap-2 text-xs text-muted-foreground"><span className="size-2 rounded-full" style={{ backgroundColor: colors[key] }} />{label} · {measuring ? t('iperf3.currentRate') : t('iperf3.averageRate')}</p>
        <div className="mt-2 text-3xl font-semibold tabular-nums tracking-tight"><TweenedNumber initialValue={0} value={measuring ? currentRate(transfer) : transfer.bitsPerSecond} format={rate} /></div>
        <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 text-xs text-muted-foreground"><span>{t('iperf3.peak')} <TweenedNumber initialValue={0} value={peakRate(transfer)} format={rate} /></span><span>{t('iperf3.transferred')} <TweenedNumber initialValue={0} value={transfer.bytes} format={formatBytes} /></span></div>
      </div>)}
    </div>
    <Iperf3RateChart report={report} duration={duration} />
    <div role="progressbar" aria-label={t('iperf3.progressAria')} aria-valuemin={0} aria-valuemax={duration} aria-valuenow={elapsed} className="h-1.5 overflow-hidden rounded-full bg-muted"><div className="h-full rounded-full bg-brand transition-[width] duration-700 ease-out motion-reduce:transition-none" style={{ width: `${percent}%` }} /></div>
    <div className="flex justify-between text-xs tabular-nums text-muted-foreground"><span>{t('iperf3.elapsed', { elapsed: elapsed.toFixed(1), duration })}</span><span>{t('iperf3.streamsPerDirection', { count: options?.streams ?? 1 })}</span></div>
    <div className={`grid gap-4 ${series.length > 1 ? 'sm:grid-cols-2' : ''}`}>{series.map(({ key, label, transfer }) => <dl key={key} className="grid grid-cols-2 gap-3 text-xs"><div><dt className="text-muted-foreground">{label} · {t('iperf3.localAverage')}</dt><dd className="mt-1 tabular-nums"><TweenedNumber initialValue={0} value={transfer.bitsPerSecond} format={rate} /></dd></div><div><dt className="text-muted-foreground">{label} · {t('iperf3.serverAverage')}</dt><dd className="mt-1 tabular-nums">{transfer.peerBitsPerSecond == null ? '—' : <TweenedNumber initialValue={0} value={transfer.peerBitsPerSecond} format={rate} />}</dd></div></dl>)}</div>
    <p className="text-xs leading-relaxed text-muted-foreground">{t('iperf3.footnote')}{series.length > 1 && t('iperf3.bidirectionalNote')}</p>
  </div>
}
