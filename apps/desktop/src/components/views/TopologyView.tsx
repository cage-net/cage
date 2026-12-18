import { connectionRouteKind, normalizeAppName } from '@/lib/connection-route'
import { useCallback, useEffect, useId, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Minus, Plus, RotateCcw, Search } from 'lucide-react'
import { formatSpeed, type ConnectionSnapshot, type ProxyStatus, type Settings } from '@/types'
import { cn } from '@/lib/utils'
import { usePageVisible } from '@/hooks/use-page-visible'
import { groupMembers, selectedMember } from '@/lib/proxy-groups'
import {
  buildLiveTopology,
  getTopologyColumns,
  recentTopologyBlocks,
  sampleTopology,
  topologyFocus,
  type TopologyNode,
  type TopologySample,
  type TopologyRate,
} from '@/lib/topology'
import { AppIcon } from '@/components/common/AppIcon'
import { PageActions } from '@/components/layout/PageActions'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'

type Props = {
  snapshot: ConnectionSnapshot
  updatedAt: number | null
  settings: Settings
  status: ProxyStatus | null
  busy: boolean
  unavailable: boolean
  preview?: boolean
  onUpdate: (patch: Partial<Settings>) => Promise<string | null>
  onRules: () => void
}
type DrawnPath = { id: string; d: string; colors: string[]; x: [number, number]; active: boolean; flowing: boolean }
const NO_RATES = new Map<string, TopologyRate>()
const speed = (rate: TopologyRate | null) => (rate ? formatSpeed(rate.upload + rate.download) : '—')

/** Advance byte counters smoothly in ?mock preview so live throughput and flow dots animate. */
function previewSnapshot(base: ConnectionSnapshot, elapsed: number, now: number): ConnectionSnapshot {
  return {
    ...base,
    active: base.active.map((c, i) => ({
      ...c,
      uploadBytes: c.uploadBytes + Math.round(elapsed * (i + 1) * 2048),
      downloadBytes: c.downloadBytes + Math.round(elapsed * (i + 1) * 48_000),
    })),
    closed: base.closed.map((c) => (connectionRouteKind(c) === 'blocked' ? { ...c, endTime: now - 5000 } : c)),
  }
}

function prefersReducedMotion(): boolean {
  return typeof window !== 'undefined' && window.matchMedia('(prefers-reduced-motion: reduce)').matches
}

export function TopologyView({
  snapshot,
  updatedAt,
  settings,
  status,
  busy,
  unavailable,
  preview,
  onUpdate,
  onRules,
}: Props) {
  const { t, i18n } = useTranslation(['rules', 'common'])
  const visible = usePageVisible()
  const isPreview = !!preview
  const [now, setNow] = useState(Date.now)
  const [previewStartedAt] = useState(Date.now)
  const [showEndpoints, setShowEndpoints] = useState(true)
  const [viewportHeight, setViewportHeight] = useState(500)
  const [viewportWidth, setViewportWidth] = useState(1000)
  const [expanded, setExpanded] = useState(false)
  const [query, setQuery] = useState('')
  const [hover, setHover] = useState<string | null>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const [groupsOpen, setGroupsOpen] = useState(false)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [colorAssignments, setColorAssignments] = useState(() => new Map<string, string>())
  const gradientPrefix = useId().replace(/:/g, '')
  const previous = useRef<TopologySample | null>(null)
  const [sample, setSample] = useState({ snapshot, rates: NO_RATES })
  const animate = !prefersReducedMotion()
  const input = useMemo(
    () => (isPreview ? previewSnapshot(snapshot, (now - previewStartedAt) / 1000, now) : snapshot),
    [isPreview, previewStartedAt, now, snapshot],
  )
  const receivedAt = isPreview ? now : updatedAt
  const fresh =
    isPreview || (!unavailable && !!receivedAt && now - receivedAt < 5000 && status?.phase === 'connected' && status.enabled)
  const locked =
    isPreview ||
    busy ||
    saving ||
    unavailable ||
    !status ||
    status.phase === 'connecting' ||
    status.phase === 'disconnecting'

  useEffect(() => {
    if (!visible) return
    const timer = window.setInterval(() => setNow(Date.now()), 1000)
    return () => window.clearInterval(timer)
  }, [visible])
  useEffect(() => {
    if (!visible || !receivedAt || !fresh) {
      previous.current = null
      return
    }
    const next = sampleTopology(input.active, receivedAt, previous.current)
    previous.current = next
    // oxlint-disable-next-line react/set-state-in-effect -- Compute rates from consecutive snapshots so paths and counters share one observation.
    setSample({ snapshot: input, rates: next.rates })
  }, [input, receivedAt, visible, fresh])
  const graph = useMemo(
    () => {
      void i18n.language
      return buildLiveTopology(
        input,
        fresh && visible && sample.snapshot === input ? sample.rates : NO_RATES,
        {
          showEndpoints,
          dimension: '',
          query,
          colors: colorAssignments,
          limit: expanded ? 60 : Math.max(2, Math.min(10, Math.floor((viewportHeight - 84) / 108))),
        },
      )
    },
    [input, fresh, visible, sample, showEndpoints, query, expanded, viewportHeight, colorAssignments, i18n.language],
  )
  useEffect(() => {
    const next = new Map(graph.nodes.filter((n) => n.column === 'rule').map((n) => [n.id, n.colors[0]]))
    // oxlint-disable-next-line react/set-state-in-effect -- Preserve colors for still-visible rules to prevent color shifts when new connections arrive.
    setColorAssignments((current) =>
      current.size === next.size && [...next].every(([id, color]) => current.get(id) === color) ? current : next,
    )
  }, [graph])
  const focusId = hover || selected
  const focus = useMemo(() => (focusId ? topologyFocus(graph, focusId) : null), [graph, focusId])
  const selectedNode = graph.nodes.find((n) => n.id === selected)
  const selectedPaths = useMemo(() => (selected ? topologyFocus(graph, selected).paths : []), [graph, selected])
  const blocked = recentTopologyBlocks(input, now)
  const columns = getTopologyColumns().filter(
    (c) =>
      (showEndpoints || (c.id !== 'client' && c.id !== 'target')) &&
      (c.id !== 'policy' || graph.nodes.some((n) => n.column === 'policy')),
  )
  const stageWidth = columns.reduce((sum, c) => sum + c.width, 0) + (columns.length - 1) * 44 + 48
  const viewport = useRef<HTMLDivElement>(null)
  const stage = useRef<HTMLDivElement>(null)
  const [transform, setTransform] = useState({ zoom: 1, x: 0, y: 0 })
  const [height, setHeight] = useState(400)
  const [paths, setPaths] = useState<DrawnPath[]>([])
  const dragging = useRef<{ x: number; y: number; panX: number; panY: number } | null>(null)
  const fit = useCallback(() => {
    const view = viewport.current,
      content = stage.current
    if (!view || !content) return
    const zoom = Math.min(
      1,
      (view.clientWidth - 24) / stageWidth,
      (view.clientHeight - 24) / Math.max(1, content.offsetHeight),
    )
    setTransform({
      zoom: Math.max(0.1, zoom),
      x: Math.max(12, (view.clientWidth - stageWidth * zoom) / 2),
      y: Math.max(12, (view.clientHeight - content.offsetHeight * zoom) / 2),
    })
  }, [stageWidth])
  const zoomAt = useCallback((factor: number, x?: number, y?: number) => {
    const box = viewport.current?.getBoundingClientRect()
    if (!box) return
    const px = x === undefined ? box.width / 2 : x - box.left,
      py = y === undefined ? box.height / 2 : y - box.top
    setTransform((t) => {
      const zoom = Math.min(2, Math.max(0.1, t.zoom * factor))
      return { zoom, x: px - ((px - t.x) * zoom) / t.zoom, y: py - ((py - t.y) * zoom) / t.zoom }
    })
  }, [])
  useEffect(() => {
    const view = viewport.current
    if (!view) return
    const wheel = (event: WheelEvent) => {
      event.preventDefault()
      if (event.ctrlKey || event.metaKey) zoomAt(Math.exp(-event.deltaY * 0.01), event.clientX, event.clientY)
      else setTransform((t) => ({ ...t, x: t.x - event.deltaX, y: t.y - event.deltaY }))
    }
    const gesture = (event: Event) => event.preventDefault()
    view.addEventListener('wheel', wheel, { passive: false })
    view.addEventListener('gesturestart', gesture, { passive: false })
    view.addEventListener('gesturechange', gesture, { passive: false })
    return () => {
      view.removeEventListener('wheel', wheel)
      view.removeEventListener('gesturestart', gesture)
      view.removeEventListener('gesturechange', gesture)
    }
  }, [zoomAt])
  const layout = useCallback(() => {
    if (viewport.current) {
      setViewportHeight(viewport.current.clientHeight)
      setViewportWidth(viewport.current.clientWidth)
    }
    const content = stage.current
    if (!content) return
    const origin = content.getBoundingClientRect()
    const boxes = new Map(
      [...content.querySelectorAll<HTMLElement>('[data-node-id]')].map((el) => [
        el.dataset.nodeId!,
        el.getBoundingClientRect(),
      ]),
    )
    // The SVG is an absolutely positioned edge layer; scrollHeight would include its stale height and prevent shrinking after filtering.
    setHeight(content.offsetHeight)
    setPaths(
      graph.edges.flatMap((edge) => {
        const a = boxes.get(edge.from),
          b = boxes.get(edge.to)
        if (!a || !b) return []
        const x1 = (a.right - origin.left) / transform.zoom + 4,
          y1 = (a.top + a.height / 2 - origin.top) / transform.zoom
        const x2 = (b.left - origin.left) / transform.zoom - 4,
          y2 = (b.top + b.height / 2 - origin.top) / transform.zoom
        const dx = Math.max(24, (x2 - x1) * 0.48)
        let d = `M${x1},${y1} C${x1 + dx},${y1} ${x2 - dx},${y2} ${x2},${y2}`
        if (edge.kind === 'dialer' || edge.kind === 'tag') {
          const left = edge.kind === 'tag'
          const sx = ((left ? a.left : a.right) - origin.left) / transform.zoom
          const tx = ((left ? b.left : b.right) - origin.left) / transform.zoom
          const arc = left ? Math.min(sx, tx) - 26 : Math.max(sx, tx) + 26
          d = `M${sx},${y1} C${arc},${y1} ${arc},${y2} ${tx},${y2}`
        }
        const hit = !focus || focus.edges.has(edge.id)
        return [
          {
            id: edge.id,
            d,
            colors: edge.colors,
            x: [Math.min(x1, x2), Math.max(x1, x2)] as [number, number],
            active: hit,
            flowing:
              edge.kind !== 'dialer' &&
              hit &&
              animate &&
              visible &&
              fresh &&
              !!edge.rate &&
              edge.rate.upload + edge.rate.download > 0,
          },
        ]
      }),
    )
  }, [graph, transform.zoom, focus, animate, visible, fresh])
  useLayoutEffect(() => {
    layout()
  }, [layout])
  useEffect(() => {
    const content = stage.current,
      view = viewport.current
    if (!view) return
    const observer = new ResizeObserver(layout)
    if (content) observer.observe(content)
    observer.observe(view)
    return () => observer.disconnect()
  }, [layout])
  const hasPaths = graph.paths.length > 0
  // Keep the graph centered without shifting the viewport on every traffic sample.
  useEffect(() => {
    fit()
  }, [fit, hasPaths, viewportWidth, viewportHeight, expanded])
  const update = async (patch: Partial<Settings>) => {
    if (locked) return
    setSaving(true)
    setError('')
    try {
      setError((await onUpdate(patch)) ?? '')
    } catch {
      setError(t('topology.saveFailedRetry'))
    } finally {
      setSaving(false)
    }
  }
  const renderNode = (node: TopologyNode) => {
    const related = graph.paths.filter((p) => p.nodes.includes(node.id))
    const colors = node.colors
    const accent = colors[0] || 'var(--chart-neutral)'
    const stripe =
      colors.length < 2
        ? accent
        : `linear-gradient(to bottom, ${colors.map((color, i) => `${color} ${(i * 100) / colors.length}% ${((i + 1) * 100) / colors.length}%`).join(', ')})`
    const destinations = [
      ...new Set(
        related.map(
          (p) =>
            p.connection.outboundName ||
            (connectionRouteKind(p.connection) === 'direct' ? 'DIRECT' : connectionRouteKind(p.connection) === 'pass' ? 'PASS' : t('topology.unknownOutbound')),
        ),
      ),
    ]
    const dialers = graph.edges
      .filter((e) => e.kind === 'dialer' && e.from === node.id)
      .map((e) => graph.nodes.find((n) => n.id === e.to)?.title)
      .filter(Boolean)
    const badge = node.tagSetter
      ? t('topology.tagBadge')
      : node.column === 'rule'
        ? destinations.length === 1
          ? destinations[0]
          : t('topology.outboundCount', { count: destinations.length })
        : node.column === 'inbound'
          ? related[0]?.connection.inbound?.proto.toUpperCase()
          : node.column === 'outbound'
            ? dialers.length === 1
              ? t('topology.viaProxy', { name: dialers[0] })
              : dialers.length > 1
                ? t('topology.multipleUpstreams')
                : undefined
            : undefined
    const accented = node.column === 'rule' || node.column === 'outbound' || node.column === 'policy'
    return (
      <button
        key={node.id}
        type="button"
        data-node-id={node.id}
        onPointerEnter={() => setHover(node.id)}
        onPointerLeave={() => setHover(null)}
        onFocus={() => setHover(node.id)}
        onBlur={() => setHover(null)}
        onClick={() => setSelected(node.id)}
        className={cn(
          'dag-node relative w-full cursor-pointer rounded-xl border bg-card p-3 text-left transition-colors duration-150 hover:border-muted-foreground/60 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-brand',
          accented && 'pl-3.5',
          selected === node.id ? 'border-brand ring-2 ring-brand/25' : 'border-border',
        )}
      >
        <div
          className={cn(
            'transition-opacity duration-150',
            focus && !focus.nodes.has(node.id) ? 'opacity-30' : 'opacity-100',
          )}
        >
          {accented && <span className="absolute bottom-2 left-0 top-2 w-1 rounded-r" style={{ background: stripe }} />}
          <div className="flex items-center justify-between gap-2">
            <div className="flex min-w-0 items-center gap-2">
              {node.app && <AppIcon {...node.app} className="size-6 shrink-0 rounded" />}
              <span className="truncate text-xs font-semibold" title={node.title}>
                {node.title}
              </span>
            </div>
            {badge && (
              <span
                className="max-w-[45%] shrink-0 truncate rounded px-1.5 py-0.5 text-xs"
                title={badge}
                style={{ background: `color-mix(in oklab, ${accent} 14%, transparent)`, color: accent }}
              >
                {badge}
              </span>
            )}
          </div>
          <p className="mt-1 truncate text-xs text-muted-foreground" title={node.detail}>
            {node.detail}
          </p>
          <div className="mt-1.5 flex items-center justify-between border-t border-border pt-1.5 text-xs tabular-nums text-muted-foreground">
            <span className="flex items-center gap-1.5">
              <span className="size-1.5 rounded-full bg-[var(--success)]" />
              {t('topology.connectionCount', { count: node.connections })}
            </span>
            <span className="font-medium text-foreground">{speed(fresh && visible ? node.rate : null)}</span>
          </div>
        </div>
        {node.column !== columns[0].id && (
          <span className="pointer-events-none absolute -left-1 top-1/2 size-2 -translate-y-1/2 rounded-full border border-border bg-card" />
        )}
        {node.column !== columns.at(-1)?.id && (
          <span className="pointer-events-none absolute -right-1 top-1/2 size-2 -translate-y-1/2 rounded-full border border-border bg-card" />
        )}
      </button>
    )
  }
  return (
    <div className="-mx-6 -mb-6 flex min-h-0 flex-1 flex-col">
      <PageActions>
        <div className="flex flex-wrap items-center justify-end gap-2">
          <Button size="sm" variant="outline" onClick={() => setGroupsOpen(true)}>
            {t('topology.proxyGroups')}
          </Button>
          <Button
            size="sm"
            variant={showEndpoints ? 'secondary' : 'outline'}
            onClick={() => {
              setShowEndpoints((v) => !v)
              setSelected(null)
              setHover(null)
            }}
          >
            {t('topology.clientsAndTargets')}
          </Button>
          <Button size="sm" variant={expanded ? 'secondary' : 'outline'} onClick={() => setExpanded((v) => !v)}>
            {t(expanded ? 'topology.collapseNodes' : 'topology.expandNodes')}
          </Button>
        </div>
      </PageActions>
      <div className="flex flex-wrap items-center justify-between gap-2 px-6 pb-3">
        <div className="flex min-w-0 items-center gap-2">
          <Search className="size-4 shrink-0 text-muted-foreground" />
          <Input
            className="h-8 w-80 max-w-full text-xs"
            aria-label={t('topology.filterAria')}
            placeholder={t('topology.filterPlaceholder')}
            value={query}
            onChange={(e) => {
              setQuery(e.target.value)
              setSelected(null)
              setHover(null)
            }}
          />
        </div>
        <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
          <span className="whitespace-nowrap">
            {fresh ? t('topology.statusLive') : receivedAt ? t('topology.statusPaused') : t('topology.statusWaiting')}
          </span>
          <span className="whitespace-nowrap">
            {t(fresh ? 'topology.activeConnections' : 'topology.snapshotConnections', { count: graph.paths.length })} · {speed(fresh && visible ? graph.rate : null)}
          </span>
          <span className="whitespace-nowrap">{t('topology.recentBlocked', { count: blocked })}</span>
        </div>
      </div>
      {error && (
        <p role="alert" className="px-6 py-2 text-xs text-destructive">
          {error}
        </p>
      )}
      <div
        ref={viewport}
        className="relative min-h-0 flex-1 touch-none overflow-hidden border-t border-border bg-[radial-gradient(var(--border)_1px,transparent_1px)] bg-size-[20px_20px]"
        onPointerDown={(e) => {
          if (e.button !== 0 || (e.target as Element).closest('button')) return
          dragging.current = { x: e.clientX, y: e.clientY, panX: transform.x, panY: transform.y }
          e.currentTarget.setPointerCapture(e.pointerId)
        }}
        onPointerMove={(e) => {
          const drag = dragging.current
          if (drag)
            setTransform((t) => ({ ...t, x: drag.panX + e.clientX - drag.x, y: drag.panY + e.clientY - drag.y }))
        }}
        onPointerUp={() => {
          dragging.current = null
        }}
        onPointerCancel={() => {
          dragging.current = null
        }}
        onLostPointerCapture={() => {
          dragging.current = null
        }}
      >
        {graph.paths.length === 0 ? (
          <div className="flex h-full min-h-64 items-center justify-center text-sm text-muted-foreground">
            {query ? t('topology.emptyFiltered') : fresh ? t('topology.emptyLive') : t('topology.emptyNoData')}
          </div>
        ) : (
          <div
            ref={stage}
            className="relative origin-top-left px-6 py-4"
            style={{
              width: stageWidth,
              transform: `translate3d(${transform.x}px,${transform.y}px,0) scale(${transform.zoom})`,
            }}
          >
            <svg
              className="pointer-events-none absolute inset-0 overflow-visible"
              width={stageWidth}
              height={height}
              aria-hidden="true"
            >
              <defs>
                {paths.map((p, index) =>
                  p.colors.length > 1 ? (
                    <linearGradient
                      key={p.id}
                      id={`${gradientPrefix}-${index}`}
                      gradientUnits="userSpaceOnUse"
                      x1={p.x[0]}
                      y1="0"
                      x2={p.x[1]}
                      y2="0"
                    >
                      {p.colors.flatMap((color, i) => [
                        <stop key={`${i}-start`} offset={`${(i * 100) / p.colors.length}%`} stopColor={color} />,
                        <stop key={`${i}-end`} offset={`${((i + 1) * 100) / p.colors.length}%`} stopColor={color} />,
                      ])}
                    </linearGradient>
                  ) : null,
                )}
              </defs>
              {paths.map((p, index) => (
                <g key={p.id} opacity={p.active ? 0.7 : 0.08}>
                  <path
                    d={p.d}
                    fill="none"
                    stroke={p.colors.length > 1 ? `url(#${gradientPrefix}-${index})` : p.colors[0]}
                    strokeWidth={p.active ? 2 : 1.4}
                  />
                  {p.flowing && (
                    <circle r="3" fill={p.colors[0]}>
                      <animateMotion dur="2.8s" repeatCount="indefinite" path={p.d} />
                    </circle>
                  )}
                </g>
              ))}
            </svg>
            <div
              className="relative grid items-stretch gap-11"
              style={{ gridTemplateColumns: columns.map((c) => `${c.width}px`).join(' ') }}
            >
              {columns.map((column) => (
                <section key={column.id} className="flex flex-col">
                  <div className="mb-3 flex items-center justify-between px-1">
                    <span className="text-xs font-semibold tracking-wide text-muted-foreground">{column.title}</span>
                  </div>
                  <div className="flex flex-1 flex-col justify-center gap-3">
                    {graph.nodes.filter((n) => n.column === column.id).map(renderNode)}
                  </div>
                </section>
              ))}
            </div>
          </div>
        )}
        <div className="absolute right-3 bottom-3 z-10 flex items-center gap-0.5 rounded-lg bg-background/80 p-1 backdrop-blur-sm ring-1 ring-border">
          <button
            type="button"
            onClick={() => zoomAt(1 / 1.15)}
            aria-label={t('topology.zoomOut')}
            title={t('topology.zoomOut')}
            className="flex size-7 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <Minus className="size-3.5" />
          </button>
          <span className="min-w-10 text-center text-xs tabular-nums text-muted-foreground">
            {Math.round(transform.zoom * 100)}%
          </span>
          <button
            type="button"
            onClick={() => zoomAt(1.15)}
            aria-label={t('topology.zoomIn')}
            title={t('topology.zoomIn')}
            className="flex size-7 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <Plus className="size-3.5" />
          </button>
          <button
            type="button"
            onClick={fit}
            aria-label={t('topology.fit')}
            title={t('topology.fit')}
            className="flex size-7 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-muted hover:text-foreground"
          >
            <RotateCcw className="size-3.5" />
          </button>
        </div>
      </div>
      <Sheet
        open={selected !== null}
        onOpenChange={(open) => {
          if (!open) setSelected(null)
        }}
      >
        <SheetContent className="max-w-md">
          <div className="border-b border-border p-5 pr-12">
            <SheetTitle>{selectedNode?.title ?? t('topology.connectionClosed')}</SheetTitle>
            <SheetDescription className="mt-1 break-all text-xs">
              {selectedNode?.detail ?? t('topology.nodeGone')}
            </SheetDescription>
          </div>
          <div className="flex-1 space-y-4 overflow-y-auto p-5 text-xs">
            {selectedNode && (
              <p>
                {t('topology.linkedConnections', { count: selectedPaths.length })} · {speed(fresh && visible ? selectedNode.rate : null)}
              </p>
            )}
            {selectedNode?.column === 'rule' && (
              <Button
                size="sm"
                variant="outline"
                onClick={() => {
                  setSelected(null)
                  onRules()
                }}
              >
                {t('topology.manageRules')}
              </Button>
            )}
            {selectedPaths.slice(0, 80).map((path) => {
              const c = path.connection
              return (
                <div key={path.key} className="space-y-1.5 rounded-lg border border-border p-3">
                  <div className="break-all font-medium">
                    {c.domain || c.targetHost}:{c.targetPort}
                  </div>
                  <div className="text-muted-foreground">
                    {normalizeAppName(c.appName) || c.source?.host || t('topology.unknownClient')} · {c.transport} · {
                      (() => {
                        const kind = connectionRouteKind(c)
                        if (kind === 'direct') return t('common:route.direct')
                        if (kind === 'proxy') return c.outboundName || t('common:route.proxy')
                        if (kind === 'blocked') return t('common:route.reject')
                        if (kind === 'pass') return t('common:route.pass')
                        return c.route
                      })()
                    }
                  </div>
                  <div className="break-all text-muted-foreground">{t('topology.detailInbound', { value: c.inbound?.name || t('topology.unnamed') })}</div>
                  <div className="break-all text-muted-foreground">{t('topology.detailRule', { value: c.matchedRule || t('topology.notRecorded') })}</div>
                  <div className="break-all text-muted-foreground">
                    {t('topology.detailOutbound', { value: c.outboundName || (connectionRouteKind(c) === 'direct' ? 'DIRECT' : connectionRouteKind(c) === 'pass' ? 'PASS' : t('common:labels.unknown')) })}
                  </div>
                  <div className="text-muted-foreground">
                    {t('topology.detailRate', {
                      up: fresh && path.rate ? formatSpeed(path.rate.upload) : '—',
                      down: fresh && path.rate ? formatSpeed(path.rate.download) : '—',
                    })}
                  </div>
                  {c.routeTrace?.policy && (
                    <div className="break-all text-muted-foreground">
                      {t('topology.detailGroup', { name: c.routeTrace.policy.name, selected: c.routeTrace.policy.selected ?? t('topology.noneSelected') })}
                    </div>
                  )}
                  {(c.routeTrace?.outbounds.length ?? 0) > 1 && (
                    <div className="break-all text-muted-foreground">
                      {t('topology.detailUpstreamProxy', { chain: c.routeTrace!.outbounds.map((h) => h.name).join(' ← ') })}
                    </div>
                  )}
                  {c.routeTrace?.tagRules.map((tag, index) => (
                    <div key={index} className="break-all text-muted-foreground">
                      {t('topology.detailTagRule', { rule: tag.rule, key: tag.key, value: String(tag.value) })}
                    </div>
                  ))}
                  {c.routeTrace && !c.routeTrace.complete && (
                    <div className="text-muted-foreground">{t('topology.incompleteTrace')}</div>
                  )}
                  {Object.keys(c.tags ?? {}).length > 0 && (
                    <div className="break-all text-muted-foreground">
                      {t('topology.detailTags', {
                        tags: Object.entries(c.tags!)
                          .map(([k, v]) => `${k}=${v}`)
                          .join(t('topology.tagSeparator')),
                      })}
                    </div>
                  )}
                </div>
              )
            })}
            {selectedPaths.length > 80 && <p className="text-muted-foreground">{t('topology.first80Only')}</p>}
          </div>
        </SheetContent>
      </Sheet>
      <Sheet open={groupsOpen} onOpenChange={setGroupsOpen}>
        <SheetContent className="max-w-md">
          <div className="border-b border-border p-5 pr-12">
            <SheetTitle>{t('topology.proxyGroups')}</SheetTitle>
            <SheetDescription className="mt-1 text-xs">{t('topology.groupsDescription')}</SheetDescription>
          </div>
          <div className="flex-1 space-y-4 overflow-y-auto p-5 text-xs">
            {error && (
              <p role="alert" className="text-destructive">
                {error}
              </p>
            )}
            {(settings.proxyGroups ?? []).length === 0 && (
              <p className="text-muted-foreground">{t('topology.noProxyGroups')}</p>
            )}
            {(settings.proxyGroups ?? []).map((group, index) => {
              const type = group.type ?? 'select',
                state = status?.groups?.find((s) => s.name === group.name)
              const current = type === 'select' ? selectedMember(group, settings.proxies)?.name : state?.current
              return (
                <section key={group.name} className="space-y-2 rounded-lg border border-border p-3">
                  <div className="flex justify-between gap-3">
                    <span className="font-medium">{group.name}</span>
                    <span className="text-muted-foreground">{t(`topology.groupKinds.${type}`)}</span>
                  </div>
                  <p className="text-muted-foreground">
                    {type === 'load-balance' ? t('topology.loadBalanceHint') : t('topology.currentMember', { name: current ?? t('topology.noneSelected') })}
                  </p>
                  {groupMembers(group, settings.proxies).map((member) => {
                    const measurement = state?.members.find((m) => m.name === member.name)
                    return (
                      <button
                        key={member.name}
                        type="button"
                        disabled={locked || type !== 'select'}
                        className={cn(
                          'flex w-full items-center justify-between gap-3 rounded-md border p-2 text-left disabled:cursor-default',
                          member.name === current ? 'border-brand text-brand' : 'border-border',
                        )}
                        onClick={() => {
                          void update({
                            proxyGroups: settings.proxyGroups?.map((g, i) =>
                              i === index ? { ...g, selected: member.name } : g,
                            ),
                          })
                        }}
                      >
                        <span>{member.displayName || member.name}</span>
                        <span className="tabular-nums text-muted-foreground">
                          {member.name === current
                            ? t('topology.memberActive')
                            : measurement?.latencyMs != null
                              ? `${Math.round(measurement.latencyMs)} ms`
                              : '—'}
                        </span>
                      </button>
                    )
                  })}
                </section>
              )
            })}
          </div>
        </SheetContent>
      </Sheet>
    </div>
  )
}
