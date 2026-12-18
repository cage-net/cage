import { useTranslation } from 'react-i18next'
import { eventDetail, eventLabel, eventMarkers, eventTime, type RuntimeEvent } from '@/lib/runtime-events'

export function RuntimeEventMarkers({ events, since, until }: { events: RuntimeEvent[]; since: number; until: number }) {
  const { t } = useTranslation('common')
  const { markers, gaps } = eventMarkers(events, since, until)
  const summary = (group: RuntimeEvent[]) => group.length === 1
    ? `${eventTime(group[0].time)} · ${eventLabel(group[0])}${eventDetail(group[0]) ? ` · ${eventDetail(group[0])}` : ''}`
    : [
        t('runtimeMarkers.count', { count: group.length }),
        ...group.slice(0, 10).map((event) => `${eventTime(event.time)} · ${eventLabel(event)}`),
        ...(group.length > 10 ? [t('runtimeMarkers.more', { count: group.length - 10 })] : []),
      ].join('\n')

  return <g aria-label={t('runtimeMarkers.ariaLabel')} className="text-amber-600 dark:text-amber-400">
    {gaps.map((gap) => <rect key={gap.id} x={gap.start} y="3" width={Math.max(0, gap.end - gap.start)} height="92" fill="currentColor" opacity="0.08" />)}
    {markers.map(({ events: group, x }) => <g key={group[0].id}>
      <title>{summary(group)}</title>
      <line className="pointer-events-auto" x1={x} x2={x} y1="3" y2="95" stroke="currentColor" strokeDasharray="2 3" opacity="0.65" />
      <circle className="pointer-events-auto" cx={x} cy="4" r={group.length > 1 ? 3 : 2} fill="currentColor" />
    </g>)}
  </g>
}
