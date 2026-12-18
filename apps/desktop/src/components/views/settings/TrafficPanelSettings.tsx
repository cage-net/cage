import { useEffect, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { invoke } from '@tauri-apps/api/core'
import { ArrowDown, ArrowUp, Check, Link2, X } from 'lucide-react'
import { Section } from '@/components/common/ConfigForm'
import { cn } from '@/lib/utils'

const STYLES = [
  { id: 0, key: 'standard', size: 'h-[72px] w-[176px] rounded-[10px]' },
  { id: 1, key: 'compact', size: 'h-[46px] w-[137px] rounded-[9px]' },
  { id: 2, key: 'minimal', size: 'h-[23px] w-[114px] rounded-[8px]' },
] as const

type Style = (typeof STYLES)[number]
type PreviewItem = { icon: typeof ArrowDown; label: string; value: string }

function PreviewMetric({ metric, caption }: { metric: PreviewItem; caption: boolean }) {
  const Icon = metric.icon
  if (!caption) {
    return (
      <span className="flex items-center gap-0.5 whitespace-nowrap text-[8px] font-semibold tabular-nums">
        <Icon className="size-2 text-muted-foreground" />
        {metric.value}
      </span>
    )
  }
  return (
    <span className="flex flex-col gap-0.5">
      <span className="flex items-center gap-0.5 whitespace-nowrap text-[7px] text-muted-foreground">
        <Icon className="size-2" />
        {metric.label}
      </span>
      <span className="whitespace-nowrap text-[9px] font-semibold tabular-nums">{metric.value}</span>
    </span>
  )
}

function PanelPreview({ style }: { style: Style }) {
  const { t } = useTranslation(['settings', 'common'])
  const down: PreviewItem = { icon: ArrowDown, label: t('common:direction.download'), value: '128 KB/s' }
  const up: PreviewItem = { icon: ArrowUp, label: t('common:direction.upload'), value: '12 KB/s' }
  const count: PreviewItem = { icon: Link2, label: t('trafficPanel.preview.proxiedConnections'), value: '24' }
  const standard = style.id === 0
  const minimal = style.id === 2
  const status = <span className="size-1 shrink-0 rounded-full bg-brand" />
  const controls = (
    <span className="flex shrink-0 items-center gap-1.5">
      <span className="flex h-2 w-[17px] items-center justify-end rounded-full bg-foreground/25 px-px">
        <span className="size-1.5 rounded-full bg-card shadow-xs dark:bg-zinc-200" />
      </span>
      <X className="size-2 text-muted-foreground" />
    </span>
  )

  return (
    <span aria-hidden="true" className="flex h-24 items-center justify-center">
      <span className={cn('flex flex-col justify-center bg-zinc-100/95 px-2 shadow-sm ring-1 ring-black/5 dark:bg-zinc-700/95 dark:ring-white/10', style.size)}>
        <span className="flex items-center justify-between gap-1">
          <span className="flex min-w-0 flex-col gap-px">
            {standard && <span className="text-[9px] leading-tight font-semibold">Cage</span>}
            <span className="flex items-center gap-1 whitespace-nowrap text-[7px] text-muted-foreground">
              {status}
              {minimal ? <PreviewMetric metric={down} caption={false} /> : t('trafficPanel.preview.active')}
            </span>
          </span>
          {controls}
        </span>
        {!minimal && (
          <span className={cn('mt-1 grid gap-1 border-t border-foreground/15 pt-1', standard ? 'grid-cols-3' : 'grid-cols-2')}>
            <PreviewMetric metric={down} caption={standard} />
            <PreviewMetric metric={up} caption={standard} />
            {standard && <PreviewMetric metric={count} caption />}
          </span>
        )}
      </span>
    </span>
  )
}

export function TrafficPanelSettings() {
  const { t } = useTranslation('settings')
  const groupId = useId()
  const [selected, setSelected] = useState<number | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')

  useEffect(() => {
    let active = true
    void invoke<number>('traffic_panel_style').then((style) => {
      if (active) setSelected(style)
    }).catch(() => {
      if (active) setError(t('trafficPanel.errors.loadFailed'))
    })
    return () => { active = false }
  }, [t])

  async function select(style: Style) {
    setSaving(true)
    setError('')
    try {
      setSelected(await invoke<number>('traffic_panel_style', { style: style.id }))
    } catch {
      setError(t('trafficPanel.errors.updateFailed'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <Section title={t('trafficPanel.title')}>
      <div role="radiogroup" aria-label={t('trafficPanel.styleAria')} aria-busy={saving} className="grid grid-cols-[repeat(auto-fit,minmax(192px,1fr))] gap-3">
        {STYLES.map((style) => (
          <label key={style.id}>
            <input
              type="radio"
              name={groupId}
              value={style.id}
              checked={selected === style.id}
              disabled={saving || selected === null}
              onChange={() => void select(style)}
              className="peer sr-only"
            />
            <span className="relative flex cursor-pointer flex-col rounded-xl border border-border bg-muted/35 px-2 pb-2.5 text-center transition-colors hover:bg-muted/60 peer-checked:border-brand peer-checked:bg-brand/5 peer-focus-visible:ring-2 peer-focus-visible:ring-brand peer-disabled:cursor-default">
              <PanelPreview style={style} />
              <span className="text-xs font-medium">{t(`trafficPanel.styles.${style.key}`)}</span>
              {selected === style.id && <Check aria-hidden="true" className="absolute top-2 right-2 size-3.5 text-brand" />}
            </span>
          </label>
        ))}
      </div>
      {error && <p role="alert" className="text-xs text-destructive">{error}</p>}
    </Section>
  )
}
