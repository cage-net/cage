import { useId, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ChevronDown } from 'lucide-react'
import i18n from '@/lib/i18n'
import type { Connection, ConnectionTimingSnapshot } from '@/types'

type Stage = ConnectionTimingSnapshot['stages'][number]
type Category = 'dns' | 'connect' | 'wait' | 'local' | 'failed' | 'cancelled'

const KNOWN_STAGES = new Set([
  'inbound-handshake',
  'stream-inspect',
  'rule',
  'outbound',
  'resolve',
  'tcp-connect',
  'quic-connect',
  'establish',
  'connection-lock',
  'open-bi',
  'connect-command',
  'socks-handshake',
  'http-connect',
  'proxy-handshake',
  'tls-handshake',
  'websocket-handshake',
  'first-upload',
  'first-download',
  'downstream-wait',
] as const)

type KnownStage = typeof KNOWN_STAGES extends Set<infer T> ? T : never

function stageStatusLabel(status: Stage['status']): string {
  return status === 'completed' ? '' : i18n.t(`connections:timing.statuses.${status}`)
}

const categoryBg: Record<Category, string> = {
  dns: 'bg-chart-1',
  connect: 'bg-chart-2',
  wait: 'bg-chart-4',
  local: 'bg-chart-3',
  failed: 'bg-destructive',
  cancelled: 'bg-muted-foreground/45',
}

function categoryLabel(cat: Category): string {
  return i18n.t(`connections:timing.categories.${cat}`)
}

const connectStages = new Set([
  'tcp-connect', 'quic-connect', 'tls-handshake',
  'socks-handshake', 'http-connect', 'proxy-handshake',
  'websocket-handshake', 'establish', 'outbound',
])

const isMilestone = (stage: Stage) => stage.name === 'first-upload' || stage.name === 'first-download'

function formatTime(value: number) {
  if (value <= 0) return '0 ms'
  if (value < 0.001) return '<1 μs'
  if (value < 1) return `${Math.round(value * 1000)} μs`
  if (value >= 1000) return `${(value / 1000).toFixed(2)} s`
  if (value >= 100) return `${Math.round(value)} ms`
  return `${value.toFixed(1)} ms`
}

function formatPercent(part: number, total: number) {
  if (!total || part <= 0) return ''
  const pct = Math.round((part / total) * 100)
  return pct < 1 ? '<1%' : `${pct}%`
}

function stageCategory(stage: Stage): Category {
  if (stage.status === 'failed') return 'failed'
  if (stage.status === 'cancelled') return 'cancelled'
  if (stage.name === 'resolve') return 'dns'
  if (stage.name === 'downstream-wait') return 'wait'
  if (connectStages.has(stage.name)) return 'connect'
  return 'local'
}

function stageLabel(stage: Stage, remote: boolean) {
  if (remote) {
    if (stage.name === 'downstream-wait') return i18n.t('connections:timing.stages.remote-downstream-wait')
    if (stage.name === 'first-upload') return i18n.t('connections:timing.stages.remote-first-upload')
    if (stage.name === 'first-download') return i18n.t('connections:timing.stages.remote-first-download')
  }
  return KNOWN_STAGES.has(stage.name as KnownStage)
    ? i18n.t(`connections:timing.stages.${stage.name as KnownStage}`)
    : i18n.t('connections:timing.stages.other')
}

type Segment = {
  cat: Category
  start: number
  end: number
  duration: number
  running: boolean
  stages: Stage[]
}

type TreeRow = {
  stage: Stage
  depth: number
  isParent: boolean
}

type TimingAnalysis = {
  end: number
  segments: Segment[]
  catOrder: Category[]
  catTotals: Partial<Record<Category, number>>
  download?: Stage
  upload?: Stage
  waitStage?: Stage
  failedStage?: Stage
  hasCancelled: boolean
  hasRunning: boolean
  bottleneck: { stage: Stage; label: string; pct: number } | null
  visibleSteps: Stage[]
  hiddenMicro: Stage[]
  treeRows: TreeRow[]
}

function analyzeTiming(timing: ConnectionTimingSnapshot, remote: boolean): TimingAnalysis {
  const stages = timing.stages
  const end = Math.max(0.001, ...stages.map(stage => stage.startMs + stage.durationMs))
  const childrenByParent = new Map<number, Stage[]>()
  for (const stage of stages) {
    if (stage.parentId !== null) {
      const list = childrenByParent.get(stage.parentId) ?? []
      list.push(stage)
      childrenByParent.set(stage.parentId, list)
    }
  }
  const hasChildren = (id: number) => (childrenByParent.get(id)?.length ?? 0) > 0

  const download = stages.find(stage => stage.name === 'first-download')
  const upload = stages.find(stage => stage.name === 'first-upload')
  const waitStage = stages.find(stage => stage.name === 'downstream-wait')

  const leaves = stages
    .filter(stage => !isMilestone(stage) && !hasChildren(stage.id) && stage.durationMs > 0)
    .sort((a, b) => a.startMs - b.startMs || a.id - b.id)

  // When compact measurement mode (e.g., server-side Summary) omits downstream-wait, fill the implicit wait interval from prep end to first response.
  let implicitWait: Stage | null = null
  if (!waitStage && download) {
    const prepEnd = leaves
      .filter(stage => stage.startMs < download.startMs)
      .reduce((maxEnd, stage) => Math.max(maxEnd, Math.min(download.startMs, stage.startMs + stage.durationMs)), 0)
    const gap = download.startMs - prepEnd
    if (gap > 0.5) {
      implicitWait = {
        id: -1,
        parentId: null,
        name: 'downstream-wait',
        startMs: prepEnd,
        durationMs: gap,
        status: 'completed',
      }
    }
  }
  const effectiveLeaves = implicitWait ? [...leaves, implicitWait] : leaves

  // Build the summary bar from finest-grained non-overlapping intervals so parent/child or concurrent stages are not double-counted.
  const boundaries = [...new Set([0, end, ...effectiveLeaves.flatMap(stage => [stage.startMs, stage.startMs + stage.durationMs])])].sort((a, b) => a - b)
  const segments: Segment[] = []
  for (let i = 0; i < boundaries.length - 1; i++) {
    const start = boundaries[i]!
    const stop = boundaries[i + 1]!
    const duration = stop - start
    if (duration <= 0.0001) continue
    const top = effectiveLeaves.filter(stage => stage.startMs <= start + 0.0001 && stage.startMs + stage.durationMs >= stop - 0.0001).at(-1)
    if (!top) continue
    const cat = stageCategory(top)
    const prev = segments.at(-1)
    if (prev && prev.cat === cat && Math.abs(prev.end - start) < 0.05) {
      prev.end = stop
      prev.duration += duration
      prev.running = prev.running || top.status === 'running'
      if (!prev.stages.includes(top)) prev.stages.push(top)
    } else {
      segments.push({ cat, start, end: stop, duration, running: top.status === 'running', stages: [top] })
    }
  }

  const catOrder: Category[] = []
  const catTotals: Partial<Record<Category, number>> = {}
  for (const seg of segments) {
    if (catTotals[seg.cat] === undefined) {
      catTotals[seg.cat] = 0
      catOrder.push(seg.cat)
    }
    catTotals[seg.cat]! += seg.duration
  }

  const failedStage = stages.find(stage => stage.status === 'failed' && !hasChildren(stage.id))
    ?? stages.find(stage => stage.status === 'failed')
  const hasCancelled = stages.some(stage => stage.status === 'cancelled')
  const hasRunning = stages.some(stage => stage.status === 'running')

  let bottleneck: TimingAnalysis['bottleneck'] = null
  if (!failedStage && end >= 100 && effectiveLeaves.length > 0) {
    const biggest = effectiveLeaves.reduce((best, stage) => (stage.durationMs > best.durationMs ? stage : best))
    if (biggest.durationMs / end >= 0.45) {
      bottleneck = {
        stage: biggest,
        label: stageLabel(biggest, remote),
        pct: Math.round((biggest.durationMs / end) * 100),
      }
    }
  }

  const minVisibleMs = Math.max(0.5, Math.min(2, end * 0.015))
  const visibleSteps: Stage[] = []
  const hiddenMicro: Stage[] = []
  const leafDurationStages = [
    ...stages.filter(stage => !hasChildren(stage.id) && !isMilestone(stage)),
    ...(implicitWait ? [implicitWait] : []),
  ].sort((a, b) => a.startMs - b.startMs || a.id - b.id)

  for (const stage of leafDurationStages) {
    if (stage.status === 'failed' || stage.status === 'running' || stage.durationMs >= minVisibleMs || leafDurationStages.length <= 3) {
      visibleSteps.push(stage)
    } else {
      hiddenMicro.push(stage)
    }
  }

  const allStages = implicitWait ? [...stages, implicitWait] : stages
  const ids = new Set(allStages.map(stage => stage.id))
  const effectiveWait = waitStage ?? implicitWait
  // First request upload logically precedes waiting for the peer response; keep it ordered before the wait block even if the wait span started earlier.
  const sortKey = (stage: Stage) => {
    if (stage.name === 'first-upload' && effectiveWait && stage.startMs >= effectiveWait.startMs && stage.startMs < effectiveWait.startMs + effectiveWait.durationMs) {
      return effectiveWait.startMs
    }
    return stage.startMs
  }
  const rank = (stage: Stage) => (stage.name === 'first-upload' ? 0 : stage.name === 'downstream-wait' ? 1 : stage.name === 'first-download' ? 3 : 2)
  const sortedAll = [...allStages].sort((a, b) => sortKey(a) - sortKey(b) || rank(a) - rank(b) || a.id - b.id)
  const treeRows: TreeRow[] = []
  const visited = new Set<number>()
  const walk = (stage: Stage, depth: number) => {
    if (visited.has(stage.id)) return
    visited.add(stage.id)
    treeRows.push({ stage, depth, isParent: hasChildren(stage.id) })
    for (const child of sortedAll) {
      if (child.parentId === stage.id) walk(child, depth + 1)
    }
  }
  sortedAll.filter(stage => stage.parentId === null || !ids.has(stage.parentId)).forEach(stage => walk(stage, 0))
  sortedAll.filter(stage => !visited.has(stage.id)).forEach(stage => walk(stage, 0))

  return {
    end, segments, catOrder, catTotals, download, upload, waitStage: effectiveWait ?? undefined,
    failedStage, hasCancelled, hasRunning, bottleneck, visibleSteps, hiddenMicro, treeRows,
  }
}

type RemoteLayout = {
  id: string
  hopNumber: number
  label: string
  shortLabel: string
  timing: ConnectionTimingSnapshot
  info: TimingAnalysis
  offset: number
  rttMs: number | null
  alignMode: 'centered' | 'end-aligned' | 'independent'
  guideWindow: { start: number; end: number } | null
  nested: RemoteLayout[]
}

function buildRemoteLayouts(
  parentInfo: TimingAnalysis | null,
  records: ConnectionTimingSnapshot[],
  parentOffset: number,
  counter: { next: number },
  outboundLabel?: string,
  depth = 0,
): RemoteLayout[] {
  if (!records.length || depth >= 4) return []
  const singleTotal = depth === 0 && records.length === 1 && !records[0]?.remote?.length
  return records.map((record, index) => {
    const hopNumber = counter.next++
    const info = analyzeTiming(record, true)
    const wait = parentInfo?.waitStage
    let offset = parentOffset
    let rttMs: number | null = null
    let alignMode: RemoteLayout['alignMode'] = 'independent'
    let guideWindow: RemoteLayout['guideWindow'] = null

    if (wait && info.end <= wait.durationMs) {
      rttMs = wait.durationMs - info.end
      offset = parentOffset + wait.startMs + rttMs / 2
      alignMode = 'centered'
      guideWindow = { start: parentOffset + wait.startMs, end: parentOffset + wait.startMs + wait.durationMs }
    } else if (parentInfo) {
      const anchorEnd = parentInfo.download ? parentInfo.download.startMs : parentInfo.end
      if (info.end <= anchorEnd) {
        offset = parentOffset + Math.max(0, anchorEnd - info.end)
        alignMode = 'end-aligned'
      } else {
        offset = 0
      }
    }

    const label = singleTotal
      ? (outboundLabel ? i18n.t('connections:timing.remoteNode.singleWithName', { name: outboundLabel }) : i18n.t('connections:timing.remoteNode.single'))
      : (hopNumber === 1 && outboundLabel ? i18n.t('connections:timing.remoteNode.hopWithName', { hop: 1, name: outboundLabel }) : i18n.t('connections:timing.remoteNode.hop', { hop: hopNumber }))
    const shortLabel = singleTotal ? i18n.t('connections:timing.remoteNode.shortSingle') : i18n.t('connections:timing.remoteNode.shortHop', { hop: hopNumber })

    return {
      id: record.measurementId ? `${record.measurementId}-${hopNumber}` : `hop-${hopNumber}-${index}`,
      hopNumber,
      label,
      shortLabel,
      timing: record,
      info,
      offset,
      rttMs,
      alignMode,
      guideWindow,
      nested: buildRemoteLayouts(info, record.remote ?? [], offset, counter, undefined, depth + 1),
    }
  })
}

function flattenRemoteLayouts(layouts: RemoteLayout[]): RemoteLayout[] {
  const result: RemoteLayout[] = []
  for (const layout of layouts) {
    result.push(layout)
    result.push(...flattenRemoteLayouts(layout.nested))
  }
  return result
}

function maxAxisEnd(base: number, layouts: RemoteLayout[]): number {
  let end = base
  for (const layout of layouts) {
    if (layout.timing.stages.length > 0) {
      end = Math.max(end, layout.offset + layout.info.end)
    }
    end = Math.max(end, maxAxisEnd(end, layout.nested))
  }
  return end
}

const ticks = [0, 0.25, 0.5, 0.75, 1]

type RowProps = {
  stage: Stage
  axisEnd: number
  offset: number
  remote: boolean
  depth: number
  isParent: boolean
  isWaitContainer: boolean
  keyPrefix: string
  remoteSummary?: string | null
  guideWindow?: { start: number; end: number } | null
  hoverKey: string | null
  onHover: (key: string | null) => void
}

function WaterfallRow({
  stage, axisEnd, offset, remote, depth, isParent, isWaitContainer,
  keyPrefix, remoteSummary, guideWindow, hoverKey, onHover,
}: RowProps) {
  const { t } = useTranslation('connections')
  const milestone = isMilestone(stage)
  const cat = stageCategory(stage)
  const bg = categoryBg[cat]
  const name = stageLabel(stage, remote)
  const status = stageStatusLabel(stage.status)
  const absStart = offset + stage.startMs
  const leftPct = Math.min(100, Math.max(0, (absStart / axisEnd) * 100))
  const widthPct = milestone ? 0 : Math.max(0.8, (stage.durationMs / axisEnd) * 100)
  const pctText = !milestone && (!isParent || isWaitContainer) && stage.durationMs / axisEnd >= 0.01
    ? formatPercent(stage.durationMs, axisEnd)
    : ''
  const indentPx = Math.min(depth, 3) * 12
  const rowKey = `${keyPrefix}:${stage.id}`
  const hoverCat = remote ? 'wait' : cat
  const matched = !hoverKey
    || hoverKey === `stage:${rowKey}`
    || (!milestone && (!isParent || isWaitContainer) && hoverKey === `cat:${hoverCat}`)
    || (remote && hoverKey === `remote-cat:${cat}`)
  const active = Boolean(hoverKey && matched)

  if (milestone) {
    const isEnd = stage.name === 'first-download'
    return (
      <div
        onMouseEnter={() => onHover(`stage:${rowKey}`)}
        className={`rounded px-1.5 py-1 transition-[background-color,opacity] duration-150 ${active ? 'bg-muted/60' : 'hover:bg-muted/40'} ${!matched ? 'opacity-40' : ''}`}
      >
        <div className="flex items-center justify-between gap-2 text-xs">
          <div className="flex min-w-0 items-center gap-1.5" style={indentPx ? { paddingLeft: `${indentPx}px` } : undefined}>
            <span className={`inline-block size-2 shrink-0 rotate-45 ${isEnd ? 'bg-success' : 'bg-primary'}`} />
            <span className="truncate text-muted-foreground">{name}</span>
          </div>
          <span className="shrink-0 tabular-nums text-muted-foreground">{t('timing.milestoneAt', { time: formatTime(absStart) })}</span>
        </div>
        <div className="relative mt-1 h-1.5 w-full" aria-hidden="true">
          {ticks.map(tick => (
            <span key={tick} className="absolute inset-y-0 border-l border-border/50" style={{ left: `${tick * 100}%` }} />
          ))}
          <span
            className={`absolute top-1/2 size-2 -translate-x-1/2 -translate-y-1/2 rotate-45 ${isEnd ? 'bg-success' : 'bg-primary'}`}
            style={{ left: `${leftPct}%` }}
          />
        </div>
      </div>
    )
  }

  const rangeText = remote
    ? t('timing.remoteRange', { start: formatTime(stage.startMs), end: formatTime(stage.startMs + stage.durationMs) })
    : `${formatTime(stage.startMs)} → ${formatTime(stage.startMs + stage.durationMs)}`

  return (
    <div
      onMouseEnter={() => onHover(`stage:${rowKey}`)}
      title={t('timing.rowTitle', { name, range: rangeText, duration: formatTime(stage.durationMs) })}
      className={`rounded px-1.5 py-1 transition-[background-color,opacity] duration-150 ${active ? 'bg-muted/60' : 'hover:bg-muted/40'} ${!matched ? 'opacity-40' : ''}`}
    >
      <div className="flex items-center justify-between gap-2 text-xs">
        <div className="flex min-w-0 items-center gap-1.5" style={indentPx ? { paddingLeft: `${indentPx}px` } : undefined}>
          {depth > 0 && <span aria-hidden="true" className="text-muted-foreground/55">└</span>}
          {isWaitContainer ? (
            <span aria-hidden="true" className="inline-block h-1.5 w-2.5 shrink-0 rounded-t-[2px] border-x border-t border-chart-4/80 bg-chart-4/15" />
          ) : isParent ? (
            <span aria-hidden="true" className="inline-block h-1.5 w-2.5 shrink-0 rounded-t-[2px] border-x border-t border-muted-foreground/60 bg-muted-foreground/10" />
          ) : (
            <span aria-hidden="true" className={`inline-block size-2 shrink-0 rounded-full ${bg}`} />
          )}
          <span className={`truncate ${isParent && !isWaitContainer ? 'text-muted-foreground' : 'font-medium text-foreground'}`}>
            {name}
          </span>
          {status && (
            <span className={`shrink-0 rounded px-1 text-[11px] font-medium ${stage.status === 'failed' ? 'bg-destructive/15 text-destructive' : 'text-muted-foreground'}`}>
              {status}
            </span>
          )}
          {remoteSummary && <span className="truncate text-[11px] text-muted-foreground">· {remoteSummary}</span>}
        </div>
        <div className="flex shrink-0 items-center gap-2 tabular-nums">
          {active && <span className="text-[11px] text-muted-foreground">{rangeText}</span>}
          <span className={isParent && !isWaitContainer ? 'text-muted-foreground' : 'font-medium text-foreground'}>
            {formatTime(stage.durationMs)}
          </span>
          {pctText && <span className="w-8 text-right text-muted-foreground">{pctText}</span>}
        </div>
      </div>
      <div className={`relative mt-1 h-1.5 w-full rounded-full ${isParent ? '' : 'bg-muted/70'}`} aria-hidden="true">
        {ticks.map(tick => (
          <span key={tick} className="absolute inset-y-0 border-l border-border/50" style={{ left: `${tick * 100}%` }} />
        ))}
        {guideWindow && (
          <span
            className="pointer-events-none absolute inset-y-0 border-x border-dashed border-chart-4/45 bg-chart-4/10"
            style={{
              left: `${(guideWindow.start / axisEnd) * 100}%`,
              width: `${((guideWindow.end - guideWindow.start) / axisEnd) * 100}%`,
            }}
          />
        )}
        {isWaitContainer ? (
          <span
            className={`absolute inset-y-0 rounded-t-[2px] border-x border-t border-chart-4/85 bg-chart-4/15 ${stage.status === 'running' ? 'animate-pulse' : ''}`}
            style={{ left: `${leftPct}%`, width: `${widthPct}%` }}
          />
        ) : isParent ? (
          <span
            className={`absolute inset-y-0 rounded-t-[2px] border-x border-t border-muted-foreground/60 bg-muted-foreground/10 ${stage.status === 'running' ? 'animate-pulse' : ''}`}
            style={{ left: `${leftPct}%`, width: `${widthPct}%` }}
          />
        ) : (
          <span
            className={`absolute inset-y-0 rounded-full ${bg} ${stage.status === 'running' ? 'animate-pulse' : ''}`}
            style={{ left: `${leftPct}%`, width: `${widthPct}%` }}
          />
        )}
      </div>
    </div>
  )
}

function RemoteWaterfallSection({
  layout, axisEnd, showAllStages, hoverKey, onHover,
}: {
  layout: RemoteLayout
  axisEnd: number
  showAllStages: boolean
  hoverKey: string | null
  onHover: (key: string | null) => void
}) {
  const { t } = useTranslation('connections')
  if (!layout.timing.stages.length) {
    return (
      <div className="my-1 rounded-r-md border-l-2 border-chart-4/55 bg-muted/30 py-1.5 pl-2.5 pr-1 text-xs text-muted-foreground">
        {t('timing.remoteNode.noStages', { label: layout.label })}
      </div>
    )
  }

  const list = showAllStages
    ? layout.info.treeRows
    : layout.info.visibleSteps.map(stage => ({ stage, depth: 0, isParent: false }))
  const alignHint = t(`timing.remoteNode.align.${layout.alignMode}`)

  const nestedInserted = layout.nested.length > 0 && list.some(({ stage }) => stage.name === 'downstream-wait')
  return (
    <div className="my-1 space-y-0.5 rounded-r-md border-l-2 border-chart-4/55 bg-muted/30 py-1 pl-2 pr-0.5">
      <div className="flex items-center justify-between gap-2 px-1.5 pb-0.5 text-xs">
        <span className="font-medium text-foreground">{t('timing.remoteNode.serverHeader', { label: layout.label })}</span>
        <span className="shrink-0 tabular-nums text-[11px] text-muted-foreground">
          {t('timing.remoteNode.totalWithAlign', { duration: formatTime(layout.info.end), align: alignHint })}
        </span>
      </div>
      {list.map(({ stage, depth, isParent }) => {
        const isWaitHost = layout.nested.length > 0 && stage.name === 'downstream-wait'
        return (
          <div key={stage.id}>
            <WaterfallRow
              stage={stage}
              axisEnd={axisEnd}
              offset={layout.offset}
              remote
              depth={depth}
              isParent={isParent || isWaitHost}
              isWaitContainer={isWaitHost}
              keyPrefix={`remote-${layout.hopNumber}`}
              guideWindow={layout.guideWindow}
              hoverKey={hoverKey}
              onHover={onHover}
            />
            {isWaitHost && layout.nested.map(child => (
              <RemoteWaterfallSection
                key={child.id}
                layout={child}
                axisEnd={axisEnd}
                showAllStages={showAllStages}
                hoverKey={hoverKey}
                onHover={onHover}
              />
            ))}
          </div>
        )
      })}
      {layout.nested.length > 0 && !nestedInserted && layout.nested.map(child => (
        <RemoteWaterfallSection
          key={child.id}
          layout={child}
          axisEnd={axisEnd}
          showAllStages={showAllStages}
          hoverKey={hoverKey}
          onHover={onHover}
        />
      ))}
      {layout.timing.truncated && (
        <p className="px-1.5 pt-0.5 text-[11px] text-muted-foreground">{t('timing.remoteNode.truncated')}</p>
      )}
    </div>
  )
}

export function ConnectionTiming({
  timing,
  closed = false,
  defaultMode = 'compact',
  outboundLabel,
  reused = false,
}: {
  timing: Connection['timing']
  closed?: boolean
  defaultMode?: 'compact' | 'detailed'
  outboundLabel?: string
  reused?: boolean
}) {
  const { t, i18n: i18nInstance } = useTranslation(['connections', 'common'])
  const language = i18nInstance.language
  const [expanded, setExpanded] = useState(defaultMode === 'detailed')
  const [showAllStages, setShowAllStages] = useState(false)
  const [hoverKey, setHoverKey] = useState<string | null>(null)
  const detailsId = useId()

  const computed = useMemo(() => {
    void language
    if (!timing) return null
    const hasLocal = timing.stages.length > 0
    const localInfo = hasLocal ? analyzeTiming(timing, false) : null
    const remoteLayouts = buildRemoteLayouts(localInfo, timing.remote ?? [], 0, { next: 1 }, outboundLabel)
    const flatRemotes = flattenRemoteLayouts(remoteLayouts)
    const axisEnd = maxAxisEnd(localInfo?.end ?? 0.001, remoteLayouts)
    return { hasLocal, localInfo, remoteLayouts, flatRemotes, axisEnd }
  }, [timing, outboundLabel, language])

  if (!timing || !computed || (!computed.hasLocal && !computed.flatRemotes.length && !timing.remoteExpected)) {
    return null
  }

  const { hasLocal, localInfo, remoteLayouts, flatRemotes, axisEnd } = computed
  const primaryRemote = remoteLayouts.length === 1 ? remoteLayouts[0] : null
  const hasAnyStages = hasLocal || flatRemotes.some(layout => layout.timing.stages.length > 0)

  // Top headline metric and status badges
  let headlineValue = t('timing.headline.noRecords')
  const badges: { text: string; tone: 'subtle' | 'warn' | 'err' | 'ok' }[] = []
  if (localInfo) {
    if (localInfo.failedStage) {
      headlineValue = formatTime(localInfo.end)
      badges.push({ text: t('timing.headline.stageFailed', { stage: stageLabel(localInfo.failedStage, false) }), tone: 'err' })
    } else if (localInfo.download) {
      headlineValue = formatTime(localInfo.download.startMs)
      if (reused) {
        badges.push({ text: t('timing.headline.reused'), tone: 'ok' })
      }
      if (primaryRemote && primaryRemote.alignMode === 'centered' && primaryRemote.rttMs !== null) {
        badges.push({ text: t('timing.headline.remoteAndRtt', { remote: formatTime(primaryRemote.info.end), rtt: formatTime(primaryRemote.rttMs) }), tone: 'subtle' })
      } else if (localInfo.bottleneck && !reused) {
        badges.push({ text: t('timing.headline.bottleneck', { stage: localInfo.bottleneck.label, percent: localInfo.bottleneck.pct }), tone: 'warn' })
      }
    } else if (localInfo.hasRunning && !closed) {
      headlineValue = formatTime(localInfo.end)
      badges.push({ text: t('timing.headline.running'), tone: 'subtle' })
    } else {
      headlineValue = t(closed ? 'timing.headline.noResponse' : 'timing.headline.waiting')
    }
  } else if (flatRemotes.length > 0) {
    headlineValue = formatTime(axisEnd)
  }

  const badgeToneClass = (tone: 'subtle' | 'warn' | 'err' | 'ok') => (
    tone === 'err'
      ? 'bg-destructive/15 text-destructive'
      : tone === 'warn'
        ? 'bg-chart-4/15 text-chart-4'
        : tone === 'ok'
          ? 'bg-success/15 text-success'
          : 'bg-muted text-muted-foreground'
  )

  // Top summary legend: show local category breakdown for single-hop connections, or end-to-end breakdown when a single centered proxy measurement is available.
  type LegendItem = { key: string; cat: Category; label: string; duration: number; pct?: string }
  const legendItems: LegendItem[] = []
  if (localInfo) {
    if (primaryRemote && primaryRemote.timing.stages.length > 0 && primaryRemote.alignMode === 'centered') {
      const localDns = localInfo.catTotals.dns ?? 0
      const localConnect = localInfo.catTotals.connect ?? 0
      const localOther = localInfo.catTotals.local ?? 0
      const localPrep = localDns + localConnect + localOther
      if (localDns >= 1) {
        legendItems.push({ key: 'cat:dns', cat: 'dns', label: t('timing.legend.localDns'), duration: localDns })
        if (localConnect + localOther > 0) {
          legendItems.push({ key: 'cat:connect', cat: 'connect', label: t('timing.legend.localConnect'), duration: localConnect + localOther })
        }
      } else if (localPrep > 0) {
        legendItems.push({
          key: localConnect >= localOther ? 'cat:connect' : 'cat:local',
          cat: localConnect >= localOther ? 'connect' : 'local',
          label: t('timing.legend.localPrep'),
          duration: localPrep,
        })
      }
      if ((primaryRemote.info.catTotals.dns ?? 0) > 0) {
        legendItems.push({ key: 'remote-cat:dns', cat: 'dns', label: t('timing.legend.proxyDns'), duration: primaryRemote.info.catTotals.dns! })
      }
      if ((primaryRemote.info.catTotals.connect ?? 0) > 0) {
        legendItems.push({ key: 'remote-cat:connect', cat: 'connect', label: t('timing.legend.proxyConnect'), duration: primaryRemote.info.catTotals.connect! })
      }
      if ((primaryRemote.info.catTotals.wait ?? 0) > 0) {
        legendItems.push({ key: 'remote-cat:wait', cat: 'wait', label: t('timing.legend.targetResponse'), duration: primaryRemote.info.catTotals.wait! })
      }
      if ((primaryRemote.info.catTotals.failed ?? 0) > 0) {
        legendItems.push({ key: 'remote-cat:failed', cat: 'failed', label: t('timing.legend.proxyFailed'), duration: primaryRemote.info.catTotals.failed! })
      }
    } else {
      for (const cat of localInfo.catOrder) {
        const duration = localInfo.catTotals[cat] ?? 0
        if (duration <= 0) continue
        legendItems.push({
          key: `cat:${cat}`,
          cat,
          label: categoryLabel(cat),
          duration,
          pct: formatPercent(duration, axisEnd),
        })
      }
    }
  }

  const totalMicroCount = (localInfo?.hiddenMicro.length ?? 0)
    + flatRemotes.reduce((sum, layout) => sum + layout.info.hiddenMicro.length, 0)
  const hasTreeExtras = Boolean(
    localInfo && (localInfo.treeRows.length > localInfo.visibleSteps.length)
      || flatRemotes.some(layout => layout.info.treeRows.length > layout.info.visibleSteps.length),
  )

  const localTrackLabel = t('common:labels.local')
  const summaryAria = localInfo
    ? t('timing.summaryAria', { value: headlineValue, details: legendItems.map(item => `${item.label} ${formatTime(item.duration)}`).join(t('timing.summarySeparator')) })
    : t('timing.title')

  const localRows = localInfo
    ? (showAllStages
      ? localInfo.treeRows
      : localInfo.visibleSteps.map(stage => ({ stage, depth: 0, isParent: false })))
    : []

  const remotesInserted = remoteLayouts.length > 0 && localRows.some(({ stage }) => stage.name === 'downstream-wait')

  return (
    <section
      className="mt-5 border-t border-border pt-4"
      aria-label={t('timing.title')}
      onMouseLeave={() => setHoverKey(null)}
    >
      {/* Title and total duration */}
      <div className="mb-2 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-baseline gap-2">
          <h3 className="text-xs text-muted-foreground">{t('timing.title')}</h3>
          <span className="text-[15px] font-semibold tabular-nums tracking-tight text-foreground">{headlineValue}</span>
        </div>
        {badges.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            {badges.map(item => (
              <span key={item.text} className={`inline-flex items-center rounded-full px-2 py-0.5 text-[11px] font-medium tabular-nums ${badgeToneClass(item.tone)}`}>
                {item.text}
              </span>
            ))}
          </div>
        )}
      </div>

      {/* Summary timeline bar: single track without server measurements, or coaxially aligned dual tracks with server measurements */}
      {hasLocal && localInfo ? (
        flatRemotes.length === 0 ? (
          <div className="relative h-2 w-full overflow-hidden rounded-full bg-muted/70" role="img" aria-label={summaryAria}>
            {localInfo.segments.map((seg, index) => {
              const left = (seg.start / axisEnd) * 100
              const width = Math.max(1.2, (seg.duration / axisEnd) * 100)
              const matched = !hoverKey
                || hoverKey === `cat:${seg.cat}`
                || seg.stages.some(stage => hoverKey === `stage:local:${stage.id}`)
              return (
                <span
                  key={`${seg.cat}-${index}`}
                  onMouseEnter={() => setHoverKey(`cat:${seg.cat}`)}
                  title={t('timing.segmentTitle', { label: categoryLabel(seg.cat), duration: formatTime(seg.duration), percent: formatPercent(seg.duration, axisEnd) })}
                  className={`absolute inset-y-0 border-r border-background last:border-r-0 transition-opacity duration-150 ${categoryBg[seg.cat]} ${seg.running ? 'animate-pulse' : ''} ${matched ? 'opacity-100' : 'opacity-25'}`}
                  style={{ left: `${left}%`, width: `${width}%` }}
                />
              )
            })}
          </div>
        ) : (
          <div className="space-y-1.5" role="img" aria-label={summaryAria}>
            {/* Local track */}
            <div className="flex items-center gap-2">
              <span className="w-10 shrink-0 truncate text-[11px] text-muted-foreground">{localTrackLabel}</span>
              <div className="relative h-1.5 flex-1 overflow-hidden rounded-full bg-muted/70">
                {localInfo.segments.map((seg, index) => {
                  const left = (seg.start / axisEnd) * 100
                  const width = Math.max(1.2, (seg.duration / axisEnd) * 100)
                  const isRemoteHover = Boolean(hoverKey && (hoverKey.startsWith('stage:remote-') || hoverKey.startsWith('remote-cat:')))
                  const matched = !hoverKey
                    || hoverKey === `cat:${seg.cat}`
                    || seg.stages.some(stage => hoverKey === `stage:local:${stage.id}`)
                    || (isRemoteHover && seg.cat === 'wait')
                  return (
                    <span
                      key={`${seg.cat}-${index}`}
                      onMouseEnter={() => setHoverKey(`cat:${seg.cat}`)}
                      title={t('timing.trackSegmentTitle', { track: localTrackLabel, label: categoryLabel(seg.cat), duration: formatTime(seg.duration) })}
                      className={`absolute inset-y-0 border-r border-background last:border-r-0 transition-opacity duration-150 ${categoryBg[seg.cat]} ${seg.running ? 'animate-pulse' : ''} ${matched ? 'opacity-100' : 'opacity-25'}`}
                      style={{ left: `${left}%`, width: `${width}%` }}
                    />
                  )
                })}
              </div>
              <span className="w-12 shrink-0 text-right text-[11px] font-medium tabular-nums text-foreground">
                {formatTime(localInfo.end)}
              </span>
            </div>

            {/* Coaxial proxy track */}
            {flatRemotes.map(layout => {
              const rLeft = (layout.offset / axisEnd) * 100
              const rWidth = layout.timing.stages.length ? Math.max(1.5, (layout.info.end / axisEnd) * 100) : 0
              const wStart = layout.guideWindow ? (layout.guideWindow.start / axisEnd) * 100 : rLeft
              const wEnd = layout.guideWindow ? (layout.guideWindow.end / axisEnd) * 100 : rLeft + rWidth
              return (
                <div key={layout.id} className="flex items-center gap-2">
                  <span className="w-10 shrink-0 truncate text-[11px] text-muted-foreground">{layout.shortLabel}</span>
                  <div className="relative h-1.5 flex-1">
                    {wStart < rLeft && (
                      <span
                        aria-hidden="true"
                        className="absolute top-1/2 -translate-y-1/2 border-t border-dashed border-muted-foreground/55"
                        style={{ left: `${wStart}%`, width: `${rLeft - wStart}%` }}
                      />
                    )}
                    {rLeft + rWidth < wEnd && (
                      <span
                        aria-hidden="true"
                        className="absolute top-1/2 -translate-y-1/2 border-t border-dashed border-muted-foreground/55"
                        style={{ left: `${rLeft + rWidth}%`, width: `${wEnd - (rLeft + rWidth)}%` }}
                      />
                    )}
                    {rWidth > 0 && (
                      <div
                        className="absolute inset-y-0 overflow-hidden rounded-full bg-muted/70"
                        style={{ left: `${rLeft}%`, width: `${rWidth}%` }}
                      >
                        {layout.info.segments.map((seg, index) => {
                          const sLeft = (seg.start / layout.info.end) * 100
                          const sWidth = Math.max(1.5, (seg.duration / layout.info.end) * 100)
                          const matched = !hoverKey
                            || hoverKey === 'cat:wait'
                            || hoverKey === `remote-cat:${seg.cat}`
                            || seg.stages.some(stage => hoverKey === `stage:remote-${layout.hopNumber}:${stage.id}`)
                          return (
                            <span
                              key={`${seg.cat}-${index}`}
                              onMouseEnter={() => setHoverKey(`remote-cat:${seg.cat}`)}
                              title={t('timing.trackSegmentTitle', { track: layout.label, label: categoryLabel(seg.cat), duration: formatTime(seg.duration) })}
                              className={`absolute inset-y-0 border-r border-background last:border-r-0 transition-opacity duration-150 ${categoryBg[seg.cat]} ${seg.running ? 'animate-pulse' : ''} ${matched ? 'opacity-100' : 'opacity-25'}`}
                              style={{ left: `${sLeft}%`, width: `${sWidth}%` }}
                            />
                          )
                        })}
                      </div>
                    )}
                  </div>
                  <span className="w-12 shrink-0 text-right text-[11px] tabular-nums text-muted-foreground">
                    {layout.timing.stages.length ? formatTime(layout.info.end) : '—'}
                  </span>
                </div>
              )
            })}
          </div>
        )
      ) : (
        <p className="text-xs text-muted-foreground">{t('timing.noLocalStages')}</p>
      )}

      {/* Legend and expand button */}
      <div className="mt-2 flex flex-wrap items-center justify-between gap-x-3 gap-y-1.5">
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-muted-foreground">
          {legendItems.map(item => (
            <button
              key={item.key}
              type="button"
              onMouseEnter={() => setHoverKey(item.key)}
              onFocus={() => setHoverKey(item.key)}
              onBlur={() => setHoverKey(null)}
              className={`inline-flex cursor-pointer items-center gap-1.5 rounded px-1 py-0.5 -mx-1 transition-colors ${hoverKey === item.key ? 'bg-muted text-foreground' : 'hover:bg-muted/50'}`}
            >
              <span className={`inline-block size-2 shrink-0 rounded-[2px] ${categoryBg[item.cat]}`} />
              <span className="text-foreground">{item.label}</span>
              <span className="font-medium tabular-nums text-foreground">{formatTime(item.duration)}</span>
              {item.pct && <span className="tabular-nums text-muted-foreground">{item.pct}</span>}
            </button>
          ))}
          {localInfo?.hasCancelled && <span>{t('timing.hasCancelled')}</span>}
          {timing.truncated && <span>{t('timing.truncated')}</span>}
        </div>
        {hasAnyStages && (
          <button
            type="button"
            aria-expanded={expanded}
            aria-controls={detailsId}
            onClick={() => setExpanded(value => !value)}
            className="inline-flex shrink-0 cursor-pointer items-center gap-1 rounded px-1 py-0.5 text-xs font-medium text-muted-foreground outline-none hover:text-foreground focus-visible:ring-1 focus-visible:ring-brand"
          >
            <span>{t(expanded ? 'timing.hideDetails' : 'timing.viewStages')}</span>
            <ChevronDown
              aria-hidden="true"
              className={`size-3.5 transition-transform duration-200 ease-out motion-reduce:transition-none ${expanded ? 'rotate-180' : ''}`}
            />
          </button>
        )}
      </div>

      {/* Unified timeline details (smoothly collapsible) */}
      {hasAnyStages && (
        <div
          id={detailsId}
          aria-hidden={!expanded}
          inert={!expanded}
          className={`grid transition-[grid-template-rows,opacity] duration-200 ease-out motion-reduce:transition-none ${expanded ? 'grid-rows-[1fr] opacity-100' : 'grid-rows-[0fr] opacity-0'}`}
        >
          <div className="min-h-0 overflow-hidden">
            <div className="mt-2.5 border-t border-border pt-2.5">
              <div className="mb-1.5 flex items-center justify-between gap-2 text-xs text-muted-foreground">
                <span>{t(showAllStages ? 'timing.allStagesScale' : 'timing.unifiedTimeline')}</span>
                {hasTreeExtras && (
                  <button
                    type="button"
                    onClick={() => setShowAllStages(value => !value)}
                    className="cursor-pointer text-xs text-brand outline-none hover:underline focus-visible:ring-1 focus-visible:ring-brand"
                  >
                    {showAllStages
                      ? t('timing.compactView')
                      : totalMicroCount > 0
                        ? t('timing.showAllStagesWithCount', { count: totalMicroCount })
                        : t('timing.showFullHierarchy')}
                  </button>
                )}
              </div>

              {/* Unified time ruler */}
              <div className="relative mb-1 h-4 select-none text-[11px] tabular-nums text-muted-foreground" aria-hidden="true">
                {ticks.map((tick, index) => (
                  <span
                    key={tick}
                    className={`absolute top-0 whitespace-nowrap ${index === 0 ? '' : index === ticks.length - 1 ? '-translate-x-full' : '-translate-x-1/2'}`}
                    style={{ left: `${tick * 100}%` }}
                  >
                    {formatTime(axisEnd * tick)}
                  </span>
                ))}
              </div>

              {/* Stage rows + nested server details */}
              <div className="space-y-0.5">
                {localRows.map(({ stage, depth, isParent }) => {
                  const isWaitHost = remoteLayouts.length > 0 && stage.name === 'downstream-wait'
                  const rttHint = isWaitHost && primaryRemote?.alignMode === 'centered' && primaryRemote.rttMs !== null
                    ? t('timing.rttEstimate', { rtt: formatTime(primaryRemote.rttMs) })
                    : null
                  return (
                    <div key={stage.id}>
                      <WaterfallRow
                        stage={stage}
                        axisEnd={axisEnd}
                        offset={0}
                        remote={false}
                        depth={depth}
                        isParent={isParent || isWaitHost}
                        isWaitContainer={isWaitHost}
                        keyPrefix="local"
                        remoteSummary={rttHint}
                        hoverKey={hoverKey}
                        onHover={setHoverKey}
                      />
                      {isWaitHost && remoteLayouts.map(layout => (
                        <RemoteWaterfallSection
                          key={layout.id}
                          layout={layout}
                          axisEnd={axisEnd}
                          showAllStages={showAllStages}
                          hoverKey={hoverKey}
                          onHover={setHoverKey}
                        />
                      ))}
                    </div>
                  )
                })}
                {remoteLayouts.length > 0 && !remotesInserted && remoteLayouts.map(layout => (
                  <RemoteWaterfallSection
                    key={layout.id}
                    layout={layout}
                    axisEnd={axisEnd}
                    showAllStages={showAllStages}
                    hoverKey={hoverKey}
                    onHover={setHoverKey}
                  />
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {timing.remoteExpected && !flatRemotes.length && (
        <p className="mt-2.5 text-xs text-muted-foreground">
          {t(closed ? 'timing.noRemoteTiming' : 'timing.waitingRemoteTiming')}
        </p>
      )}
    </section>
  )
}
