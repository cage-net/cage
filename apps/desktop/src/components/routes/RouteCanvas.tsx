import { useEffect, useLayoutEffect, useMemo, useRef } from 'react'
import { useTranslation } from 'react-i18next'
import { flatLandDots, landDots, type LngLat } from '@/lib/route-map'
import { createRouteLandRenderer, D2R, FLAT_NORTH, FLAT_SOUTH, LAT_LINES, LNG_LINES, type LandProjection } from './route-land'

export type RouteCanvasView = 'globe' | 'flat'

export type RoutePointKind = 'local' | 'node' | 'target'

export type RoutePointVariant = 'node' | 'candidate' | 'reached'

export type RoutePoint = { key: string; at: LngLat; label: string; size?: number; groups: string[]; variant?: RoutePointVariant }

export type RouteLine = {
  key: string
  from: LngLat
  to: LngLat
  width: number
  direct: boolean
  /** Whether to stroke as a dashed line; defaults to `direct` when omitted. */
  dashed?: boolean
  /** Whether to use the muted line color; defaults to `direct` when omitted. */
  muted?: boolean
  /** Whether to draw a directional arrow at the midpoint of the line. */
  arrow?: boolean
  /** Curve bend direction in flat mode (1 = up/right, -1 = down/left). */
  curveSign?: 1 | -1
  /** Groups this line belongs to, used for highlighting. */
  groups: string[]
  /** Number of pulses emitted per second. */
  rate: number
  /** Trunk line that pulses traverse first. */
  via?: string
}

export type RoutePulse = { flow: string; failed: boolean }

export type RouteCanvasHover = { key: string; kind: RoutePointKind; x: number; y: number; width: number; height: number }

export type RouteCanvasFocus = { at: LngLat; id: number }

interface RouteCanvasProps {
  view: RouteCanvasView
  local?: LngLat
  localLabel: string
  initialCenter?: LngLat
  autoCenter?: LngLat | null
  ariaLabel?: string
  nodes: RoutePoint[]
  targets: RoutePoint[]
  trunks: RouteLine[]
  flows: RouteLine[]
  highlight: string | null
  pulses: RoutePulse[]
  /** Pulse batch sequence number; emits the pulses in `pulses` whenever it changes. */
  serial: number
  zoom?: number
  autoSpin?: boolean
  focus?: RouteCanvasFocus | null
  onZoomChange?: (zoom: number) => void
  onInteract?: () => void
  onHover: (target: RouteCanvasHover | null) => void
  onSelect?: (target: { key: string; kind: RoutePointKind } | null) => void
}

const R2D = 180 / Math.PI
/** Globe auto-rotation speed in degrees per second. */
const SPIN = 3
/** Pulse travel speed along routes in radians per second. */
const PULSE_SPEED = 0.9
const MAX_PULSES = 80
const DIMMED = 0.12
/** Aspect ratio of the flat map. */
export const FLAT_ASPECT = 360 / (FLAT_NORTH - FLAT_SOUTH)
/** Number of sample steps per flat route curve. */
const FLAT_STEPS = 32
/** Maximum midpoint lift of a spherical arc, expressed in globe radii. */
const MAX_LIFT = 0.2

export const MIN_ZOOM = 0.85
export const MAX_ZOOM = 2.2

type Rgb = [number, number, number]
type Arc = { points: [number, number, number][]; length: number }
type Projected = { x: number; y: number; z: number; visible: boolean }
type Pulse = { line: string; distance: number; failed: boolean }
type HitPoint = { key: string; kind: RoutePointKind; x: number; y: number }

const rgba = ([r, g, b]: Rgb, alpha: number) => `rgba(${r}, ${g}, ${b}, ${alpha})`

let colorProbe: CanvasRenderingContext2D | null = null
function toRgb(cssColor: string): Rgb {
  if (!colorProbe) {
    const probe = document.createElement('canvas')
    probe.width = 1
    probe.height = 1
    colorProbe = probe.getContext('2d', { willReadFrequently: true })
  }
  if (!colorProbe) return [128, 128, 128]
  colorProbe.clearRect(0, 0, 1, 1)
  colorProbe.fillStyle = cssColor
  colorProbe.fillRect(0, 0, 1, 1)
  const data = colorProbe.getImageData(0, 0, 1, 1).data
  return [data[0], data[1], data[2]]
}

/** Map projection: orthographic globe or equirectangular flat map. */
type Projection = {
  styled: boolean
  land: () => LandProjection
  point: (at: LngLat) => Projected
  /** Screen-space route coordinates; includes wrapped horizontal copies when a flat-map line crosses the left/right edges. */
  line: (arc: Arc, from: LngLat, to: LngLat, curveSign?: 1 | -1) => Projected[][]
  drawBackdrop: (colors: ResolvedColors, drawLand: boolean) => void
  drawOverlay: (colors: ResolvedColors) => void
  drag: (dx: number, dy: number) => void
  spin: (seconds: number) => void
  flyStep: (target: LngLat, seconds: number) => boolean
}

type ResolvedColors = {
  dot: string
  line: string
  text: string
  muted: string
  border: string
  background: string
  danger: string
  font: string
  dotRgb: Rgb
  mutedRgb: Rgb
  isDark: boolean
}

const vector = ([lng, lat]: LngLat) => [Math.cos(lat * D2R) * Math.cos(lng * D2R), Math.cos(lat * D2R) * Math.sin(lng * D2R), Math.sin(lat * D2R)]

/** Wraps a longitude delta into [-180, 180). */
const wrap = (degrees: number) => ((((degrees + 180) % 360) + 360) % 360) - 180

/** Great-circle arc between two points, lifted at the midpoint proportionally to distance. */
function buildArc(from: LngLat, to: LngLat): Arc {
  const a = vector(from)
  const b = vector(to)
  const angle = Math.acos(Math.min(1, Math.max(-1, a[0] * b[0] + a[1] * b[1] + a[2] * b[2])))
  if (angle < 1e-4) return { points: [], length: 0 }
  const lift = 0.03 + ((MAX_LIFT - 0.03) * angle) / Math.PI
  const steps = Math.max(12, Math.round(angle * R2D))
  const points: Arc['points'] = []
  for (let step = 0; step <= steps; step++) {
    const t = step / steps
    const sa = Math.sin((1 - t) * angle) / Math.sin(angle)
    const sb = Math.sin(t * angle) / Math.sin(angle)
    const v = [a[0] * sa + b[0] * sb, a[1] * sa + b[1] * sb, a[2] * sa + b[2] * sb]
    points.push([Math.atan2(v[1], v[0]) * R2D, Math.asin(Math.min(1, Math.max(-1, v[2]))) * R2D, 1 + lift * Math.sin(Math.PI * t)])
  }
  return { points, length: angle }
}

function roundedRectPath(context: CanvasRenderingContext2D, x: number, y: number, w: number, h: number, r: number) {
  const radius = Math.min(r, w / 2, h / 2)
  context.beginPath()
  context.moveTo(x + radius, y)
  context.lineTo(x + w - radius, y)
  context.quadraticCurveTo(x + w, y, x + w, y + radius)
  context.lineTo(x + w, y + h - radius)
  context.quadraticCurveTo(x + w, y + h, x + w - radius, y + h)
  context.lineTo(x + radius, y + h)
  context.quadraticCurveTo(x, y + h, x, y + h - radius)
  context.lineTo(x, y + radius)
  context.quadraticCurveTo(x, y, x + radius, y)
  context.closePath()
}

/** Renders routes from the local host through outbound nodes to target regions on a dot-matrix globe or flat map, with dragging and focus support. */
export function RouteCanvas(props: RouteCanvasProps) {
  const { t } = useTranslation('shell')
  const containerRef = useRef<HTMLDivElement>(null)
  const landRef = useRef<HTMLCanvasElement>(null)
  const canvasRef = useRef<HTMLCanvasElement>(null)
  const invalidate = useRef<(() => void) | null>(null)
  const latest = useRef(props)
  useLayoutEffect(() => { latest.current = props })
  const pulses = useRef<Pulse[]>([])
  const initialAt = props.initialCenter ?? props.local
  const rotation = useRef<[number, number]>(initialAt ? [-initialAt[0], -Math.max(-35, Math.min(35, initialAt[1]))] : [0, -20])
  // Center the flat map on local or route-center longitude so most routes avoid wrapping across edges.
  const center = useRef(initialAt?.[0] ?? 0)
  const flatOffsetY = useRef(0)

  const arcs = useMemo(() => {
    const map = new Map<string, Arc>()
    for (const line of [...props.trunks, ...props.flows]) map.set(line.key, buildArc(line.from, line.to))
    return map
  }, [props.trunks, props.flows])
  const arcsRef = useRef(arcs)
  useLayoutEffect(() => {
    arcsRef.current = arcs
    invalidate.current?.()
  }, [arcs, props.local, props.localLabel, props.autoCenter, props.nodes, props.targets, props.highlight, props.zoom, props.autoSpin, props.focus])

  useEffect(() => {
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return
    for (const pulse of latest.current.pulses) {
      if (pulses.current.length >= MAX_PULSES) break
      pulses.current.push({ line: pulse.flow, distance: 0, failed: pulse.failed })
    }
    if (pulses.current.length > 0) invalidate.current?.()
  }, [props.serial])

  useEffect(() => {
    const canvas = canvasRef.current!
    const container = containerRef.current!
    const landCanvas = landRef.current!
    const context = canvas.getContext('2d')!
    const view = latest.current.view
    let land = createRouteLandRenderer(landCanvas, view)
    let landKey = ''
    const motion = window.matchMedia('(prefers-reduced-motion: reduce)')
    let width = 0
    let height = 0
    let ratio = 1
    let frame = 0
    let last = 0
    let palette: ResolvedColors | null = null
    let drag: { x: number; y: number; downX: number; downY: number; moved: boolean } | null = null
    let pointer: { x: number; y: number } | null = null
    let hovered: string | null = null
    let activeFocusId = latest.current.focus?.id ?? 0
    let lastAutoCenter: LngLat | null = latest.current.autoCenter ?? null
    let flyTarget: LngLat | null = null
    let lastHits: HitPoint[] = []

    const requestDraw = () => {
      if (frame) return
      last = performance.now()
      frame = requestAnimationFrame(draw)
    }

    const resize = () => {
      ratio = Math.min(window.devicePixelRatio || 1, 2)
      width = canvas.clientWidth
      height = canvas.clientHeight
      const pixelsWide = Math.round(width * ratio)
      const pixelsHigh = Math.round(height * ratio)
      if (landCanvas.width !== pixelsWide || landCanvas.height !== pixelsHigh) landKey = ''
      for (const layer of [canvas, landCanvas]) {
        if (layer.width !== pixelsWide) layer.width = pixelsWide
        if (layer.height !== pixelsHigh) layer.height = pixelsHigh
      }
      context.setTransform(pixelsWide / Math.max(1, width), 0, 0, pixelsHigh / Math.max(1, height), 0, 0)
      requestDraw()
    }

    const currentZoom = () => Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, latest.current.zoom ?? 1))

    const globe = (): Projection => {
      // Keep even the highest arc apex within the canvas bounds.
      const radius = () => Math.max(0, Math.min(width, height) / 2 - 4) / (1 + MAX_LIFT)
      const project = ([lng, lat]: LngLat, r = 1): Projected => {
        const [rl, rp] = rotation.current
        const l = (lng + rl) * D2R
        const f = lat * D2R
        const f0 = -rp * D2R
        const x = Math.cos(f) * Math.sin(l)
        const y = Math.cos(f0) * Math.sin(f) - Math.sin(f0) * Math.cos(f) * Math.cos(l)
        const z = Math.sin(f0) * Math.sin(f) + Math.cos(f0) * Math.cos(f) * Math.cos(l)
        const size = radius() * r
        // Elevated arcs extending past the globe silhouette remain visible even behind the limb.
        return { x: width / 2 + size * x, y: height / 2 - size * y, z, visible: z > 0 || r * r * (x * x + y * y) > 1 }
      }
      return {
        styled: false,
        land: () => ({ view: 'globe', rotation: rotation.current, radius: radius() }),
        point: (at) => project(at),
        line: (arc) => [arc.points.map(([lng, lat, r]) => project([lng, lat], r))],
        drawBackdrop: (c, drawLand) => {
          context.globalAlpha = 1
          context.lineWidth = 1
          context.strokeStyle = c.border
          context.beginPath()
          context.arc(width / 2, height / 2, radius(), 0, Math.PI * 2)
          context.stroke()

          if (!drawLand) return
          context.fillStyle = c.dot
          // Scale dot size with dot spacing so dots do not merge into a solid mass at small sizes.
          const dotSize = Math.max(0.6, Math.min(1.5, radius() * 1.5 * D2R * 0.5))
          for (const dot of landDots()) {
            const pt = project(dot)
            const alpha = pt.z > 0 ? 0.15 + 0.6 * pt.z : 0
            if (alpha <= 0) continue
            context.globalAlpha = alpha
            context.fillRect(pt.x - dotSize / 2, pt.y - dotSize / 2, dotSize, dotSize)
          }
        },
        drawOverlay: () => {},
        drag: (dx, dy) => {
          rotation.current = [wrap(rotation.current[0] + dx * 0.3), Math.max(-80, Math.min(80, rotation.current[1] - dy * 0.3))]
        },
        spin: (seconds) => { rotation.current[0] = wrap(rotation.current[0] + SPIN * seconds) },
        flyStep: (target, seconds) => {
          const targetLng = -target[0]
          const targetLat = -Math.max(-35, Math.min(35, target[1]))
          const dl = wrap(targetLng - rotation.current[0])
          const dp = targetLat - rotation.current[1]
          const factor = 1 - Math.exp(-8 * seconds)
          rotation.current[0] = wrap(rotation.current[0] + dl * factor)
          rotation.current[1] += dp * factor
          if (Math.abs(dl) < 0.2 && Math.abs(dp) < 0.2) {
            rotation.current = [targetLng, targetLat]
            return false
          }
          return true
        },
      }
    }

    const layer = document.createElement('canvas')
    let layerKey = ''
    let layerPalette: ResolvedColors | null = null

    const flat = (): Projection => {
      const layout = () => {
        const baseScale = Math.min(width / 360, height / (FLAT_NORTH - FLAT_SOUTH))
        const scale = baseScale * currentZoom()
        const mapWidth = 360 * scale
        const mapHeight = (FLAT_NORTH - FLAT_SOUTH) * scale
        const maxOffsetY = Math.max(0, (mapHeight - height) / 2)
        flatOffsetY.current = Math.max(-maxOffsetY, Math.min(maxOffsetY, flatOffsetY.current))
        const left = (width - mapWidth) / 2
        const top = (height - mapHeight) / 2 + flatOffsetY.current
        const boxX = Math.max(0.5, left)
        const boxY = Math.max(0.5, top)
        const boxW = Math.max(0, Math.min(width - 0.5, left + mapWidth) - boxX)
        const boxH = Math.max(0, Math.min(height - 0.5, top + mapHeight) - boxY)
        return { scale, mapWidth, mapHeight, left, top, boxX, boxY, boxW, boxH }
      }
      const point = ([lng, lat]: LngLat): Projected => {
        const { scale, left, top } = layout()
        return { x: left + (wrap(lng - center.current) + 180) * scale, y: top + (FLAT_NORTH - lat) * scale, z: 1, visible: true }
      }

      const drawFlatLayer = (target: CanvasRenderingContext2D, c: ResolvedColors) => {
        const { scale, mapWidth, mapHeight, left, top, boxX, boxY, boxW, boxH } = layout()
        if (boxW <= 0 || boxH <= 0) return

        target.fillStyle = rgba(c.mutedRgb, c.isDark ? 0.24 : 0.35)
        target.fillRect(boxX, boxY, boxW, boxH)

        for (const lat of LAT_LINES) {
          const y = top + (FLAT_NORTH - lat) * scale
          target.strokeStyle = rgba(c.dotRgb, lat === 0 ? (c.isDark ? 0.13 : 0.15) : (c.isDark ? 0.065 : 0.085))
          target.lineWidth = lat === 0 ? 0.9 : 0.65
          target.beginPath()
          target.moveTo(left, y)
          target.lineTo(left + mapWidth, y)
          target.stroke()
        }
        for (const lng of LNG_LINES) {
          const x = left + (wrap(lng - center.current) + 180) * scale
          target.strokeStyle = rgba(c.dotRgb, lng === 0 ? (c.isDark ? 0.13 : 0.15) : (c.isDark ? 0.065 : 0.085))
          target.lineWidth = lng === 0 ? 0.9 : 0.65
          target.beginPath()
          target.moveTo(x, top)
          target.lineTo(x, top + mapHeight)
          target.stroke()
        }

        const dotR = Math.max(0.55, Math.min(1.12, scale * 1.5 * 0.30))
        target.fillStyle = rgba(c.dotRgb, c.isDark ? 0.56 : 0.60)
        target.beginPath()
        for (const [lng, lat] of flatLandDots()) {
          if (lat < FLAT_SOUTH) continue
          const x = left + (wrap(lng - center.current) + 180) * scale
          const y = top + (FLAT_NORTH - lat) * scale
          target.moveTo(x + dotR, y)
          target.arc(x, y, dotR, 0, Math.PI * 2)
        }
        target.fill()
      }

      // Delegate rounded-corner clipping to container clip-path to avoid per-frame canvas clipping.
      let clipPath = ''
      const updateClip = () => {
        const { boxX, boxY, boxW, boxH } = layout()
        const next = boxW <= 0 || boxH <= 0
          ? 'inset(50%)'
          : `inset(${(boxY - 0.5).toFixed(1)}px ${(width - boxX - boxW - 0.5).toFixed(1)}px ${(height - boxY - boxH - 0.5).toFixed(1)}px ${(boxX - 0.5).toFixed(1)}px round 10.5px)`
        if (next !== clipPath) {
          clipPath = next
          container.style.clipPath = next
        }
      }

      return {
        styled: true,
        land: () => ({ view: 'flat', center: center.current, scale: layout().scale, offsetY: flatOffsetY.current }),
        point,
        line: (_arc, from, to, curveSign) => {
          const { scale, mapWidth, left } = layout()
          const start = point(from)
          // Choose the endpoint via the shortest longitude delta; the curve may extend beyond map bounds.
          const dx = wrap(to[0] - from[0]) * scale
          const dy = (from[1] - to[1]) * scale
          const endX = start.x + dx
          const endY = start.y + dy
          const dist = Math.hypot(dx, dy)
          const lift = dist * 0.28
          const midX = (start.x + endX) / 2
          const midY = (start.y + endY) / 2
          const sign = curveSign ?? 1
          const vertical = curveSign !== undefined && Math.abs(dx) < Math.abs(dy) * 0.35
          const controlX = vertical ? midX + lift * 0.65 * sign : midX
          const controlY = vertical ? midY - lift * 0.35 : midY - lift * sign
          const points: Projected[] = []
          for (let step = 0; step <= FLAT_STEPS; step++) {
            const t = step / FLAT_STEPS
            const u = 1 - t
            points.push({ x: u * u * start.x + 2 * u * t * controlX + t * t * endX, y: u * u * start.y + 2 * u * t * controlY + t * t * endY, z: 1, visible: true })
          }
          const right = left + mapWidth
          const copy = (shift: number) => points.map((item) => {
            const x = item.x + shift
            return { ...item, x, visible: x >= left && x <= right }
          })
          const copies = [copy(0)]
          if (points.some((item) => item.x < left)) copies.push(copy(mapWidth))
          if (points.some((item) => item.x > right)) copies.push(copy(-mapWidth))
          return copies
        },
        drawBackdrop: (c, drawLand) => {
          updateClip()
          if (!drawLand) return
          const zoom = currentZoom()
          const dotsKey = `${width}x${height}:${ratio}:${center.current.toFixed(2)}:${flatOffsetY.current.toFixed(1)}:${zoom.toFixed(3)}`
          if (dotsKey !== layerKey || layerPalette !== c) {
            layer.width = canvas.width
            layer.height = canvas.height
            const layerContext = layer.getContext('2d')!
            layerContext.setTransform(canvas.width / Math.max(1, width), 0, 0, canvas.height / Math.max(1, height), 0, 0)
            drawFlatLayer(layerContext, c)
            layerKey = dotsKey
            layerPalette = c
          }
          context.globalAlpha = 1
          context.drawImage(layer, 0, 0, width, height)
        },
        drawOverlay: (c) => {
          const { boxX, boxY, boxW, boxH } = layout()
          if (boxW <= 0 || boxH <= 0) return
          context.globalAlpha = 1
          context.lineWidth = 1
          context.strokeStyle = rgba(c.dotRgb, c.isDark ? 0.18 : 0.2)
          roundedRectPath(context, boxX, boxY, boxW, boxH, 10)
          context.stroke()
        },
        drag: (dx, dy) => {
          const { scale } = layout()
          center.current = wrap(center.current - dx / Math.max(0.1, scale))
          flatOffsetY.current += dy
        },
        spin: () => {},
        flyStep: (target, seconds) => {
          const { scale, mapHeight } = layout()
          const maxOffsetY = Math.max(0, (mapHeight - height) / 2)
          const targetOffsetY = Math.max(-maxOffsetY, Math.min(maxOffsetY, (target[1] - (FLAT_NORTH + FLAT_SOUTH) / 2) * scale))
          const dl = wrap(target[0] - center.current)
          const dy = targetOffsetY - flatOffsetY.current
          const factor = 1 - Math.exp(-8 * seconds)
          center.current = wrap(center.current + dl * factor)
          flatOffsetY.current += dy * factor
          if (Math.abs(dl) < 0.2 && Math.abs(dy) < 0.5) {
            center.current = target[0]
            flatOffsetY.current = targetOffsetY
            return false
          }
          return true
        },
      }
    }

    const projection = view === 'globe' ? globe() : flat()

    const trace = (path: Pick<Path2D, 'moveTo' | 'lineTo'>, points: Projected[], from: number, to: number) => {
      let drawing = false
      for (let index = Math.max(0, from); index <= to; index++) {
        const point = points[index]
        if (!point.visible) {
          drawing = false
          continue
        }
        if (drawing) path.lineTo(point.x, point.y)
        else path.moveTo(point.x, point.y)
        drawing = true
      }
    }

    const routes = new Map<string, { line: RouteLine; copies: { points: Projected[]; path: Path2D }[] }>()
    let projectedKey = ''
    let projectedArcs: Map<string, Arc> | null = null

    const readColors = (): ResolvedColors => {
      const style = getComputedStyle(canvas)
      const token = (name: string) => style.getPropertyValue(name).trim()
      const background = token('--background')
      const [r, g, b] = toRgb(background)
      const muted = token('--muted-foreground')
      return {
        dot: muted,
        line: token('--brand'),
        text: token('--foreground'),
        muted,
        border: token('--border'),
        background,
        danger: token('--destructive'),
        font: `11px ${style.fontFamily}`,
        dotRgb: toRgb(muted),
        mutedRgb: toRgb(token('--muted')),
        isDark: r * 0.299 + g * 0.587 + b * 0.114 < 128,
      }
    }

    const disc = (point: Projected, size: number, color: string, alpha: number, outline = false) => {
      context.globalAlpha = alpha
      context.beginPath()
      context.arc(point.x, point.y, size, 0, Math.PI * 2)
      if (outline) {
        context.strokeStyle = color
        context.stroke()
      } else {
        context.fillStyle = color
        context.fill()
      }
    }

    type Label = { point: Projected; text: string; color: string; alpha: number; dx: number; dy: number }
    // Place labels in order of local, node, then target; skip any that overlap placed labels or local/node markers.
    const placeLabels = (labels: Label[], markers: Projected[]) => {
      const placed = markers.map(({ x, y }) => ({ left: x - 6, top: y - 6, right: x + 6, bottom: y + 6 }))
      for (const { point, text, color, alpha, dx, dy } of labels) {
        const textWidth = context.measureText(text).width
        // Flip label to the left of the marker when it overflows the right edge.
        const left = point.x + dx + textWidth > width ? point.x - Math.abs(dx) - textWidth : point.x + dx
        const box = { left: left - 2, top: point.y + dy - 11, right: left + textWidth + 2, bottom: point.y + dy + 3 }
        if (placed.some((other) => box.left < other.right && box.right > other.left && box.top < other.bottom && box.bottom > other.top)) continue
        placed.push(box)
        context.globalAlpha = alpha
        context.fillStyle = color
        context.fillText(text, left, point.y + dy)
      }
    }

    const findNearestHit = (x: number, y: number, points: HitPoint[]): HitPoint | null => {
      let nearest: (HitPoint & { score: number }) | null = null
      for (const point of points) {
        const distance = Math.hypot(point.x - x, point.y - y)
        if (distance >= 14) continue
        const score = distance - (point.kind === 'target' ? 0 : 2)
        if (!nearest || score < nearest.score) nearest = { ...point, score }
      }
      return nearest ? { key: nearest.key, kind: nearest.kind, x: nearest.x, y: nearest.y } : null
    }

    const draw = (now: number) => {
      frame = 0
      if (width <= 0 || height <= 0) return
      const seconds = Math.max(0, Math.min(0.05, (now - last) / 1000))
      last = now
      const { local, localLabel, autoCenter, nodes, targets, trunks, flows, highlight, autoSpin = true, focus } = latest.current
      const arcMap = arcsRef.current

      if (focus && focus.id !== activeFocusId) {
        activeFocusId = focus.id
        flyTarget = focus.at
      } else if (!autoCenter) {
        lastAutoCenter = null
      } else if (!drag && (!lastAutoCenter || Math.abs(wrap(autoCenter[0] - lastAutoCenter[0])) >= 8)) {
        lastAutoCenter = autoCenter
        flyTarget = autoCenter
      }

      const colors = (palette ??= readColors())
      const still = motion.matches
      const spinning = !still && view === 'globe' && autoSpin && !drag && !pointer
      if (flyTarget) {
        if (still) {
          projection.flyStep(flyTarget, 10)
          flyTarget = null
        } else if (!projection.flyStep(flyTarget, seconds)) {
          flyTarget = null
        }
      } else if (spinning) {
        projection.spin(seconds)
      }

      const alphaOf = (groups: string[]) => (highlight && !groups.includes(highlight) ? DIMMED : 1)
      const isMatched = (groups: string[]) => highlight !== null && groups.includes(highlight)

      const camera = projection.land()
      const cameraKey = camera.view === 'flat'
        ? `${width}:${height}:${camera.center}:${camera.scale}:${camera.offsetY}`
        : `${width}:${height}:${camera.rotation[0]}:${camera.rotation[1]}`
      const nextLandKey = `${cameraKey}:${ratio}`
      if (land && landKey !== nextLandKey) {
        land.draw(width, height, ratio, camera, colors)
        landKey = nextLandKey
      }
      context.clearRect(0, 0, width, height)
      projection.drawBackdrop(colors, !land)

      if (projectedKey !== cameraKey || projectedArcs !== arcMap) {
        routes.clear()
        for (const line of [...trunks, ...flows]) {
          const arc = arcMap.get(line.key)
          if (!arc || arc.length === 0) continue
          const copies = projection.line(arc, line.from, line.to, line.curveSign).map((points) => {
            const path = new Path2D()
            trace(path, points, 0, points.length - 1)
            return { points, path }
          })
          routes.set(line.key, { line, copies })
        }
        projectedKey = cameraKey
        projectedArcs = arcMap
      }

      const drawRoutesAndMarkers = () => {
        for (const { line, copies } of routes.values()) {
          const alpha = alphaOf(line.groups)
          const matched = isMatched(line.groups)
          const dashed = line.dashed ?? line.direct
          const muted = line.muted ?? line.direct
          context.setLineDash(dashed ? [3, 3] : [])

          if (projection.styled && !muted && alpha > DIMMED) {
            context.strokeStyle = colors.line
            context.lineWidth = line.width + (matched ? 3.5 : 2.5)
            context.globalAlpha = (matched ? 0.16 : 0.08) * alpha
            for (const { path } of copies) context.stroke(path)
          }

          context.strokeStyle = muted ? colors.muted : colors.line
          context.lineWidth = projection.styled && matched ? line.width * 1.25 : line.width
          context.globalAlpha = projection.styled
            ? (matched ? 0.85 : muted ? 0.55 : 0.48) * alpha
            : (muted ? 0.4 : 0.35) * alpha
          for (const { path } of copies) context.stroke(path)

          if (line.arrow) {
            context.setLineDash([])
            context.lineWidth = projection.styled && matched ? Math.max(1.35, line.width) : 1.25
            context.globalAlpha = (matched ? 0.92 : muted ? 0.68 : 0.72) * alpha
            for (const { points } of copies) {
              const mid = Math.round(points.length * 0.56)
              const prev = points[mid - 1]
              const tip = points[mid]
              const next = points[mid + 1]
              if (!prev?.visible || !tip?.visible || !next?.visible) continue
              const theta = Math.atan2(next.y - prev.y, next.x - prev.x)
              const size = 5
              const spread = 0.5
              context.beginPath()
              context.moveTo(tip.x - size * Math.cos(theta - spread), tip.y - size * Math.sin(theta - spread))
              context.lineTo(tip.x, tip.y)
              context.lineTo(tip.x - size * Math.cos(theta + spread), tip.y - size * Math.sin(theta + spread))
              context.stroke()
            }
          }
        }
        context.setLineDash([])

        if (!still) {
          for (const line of flows) {
            if (pulses.current.length < MAX_PULSES && Math.random() < line.rate * seconds) {
              pulses.current.push({ line: line.key, distance: 0, failed: false })
            }
          }
          pulses.current = pulses.current.filter((pulse) => {
            const line = routes.get(pulse.line)?.line
            const arc = arcMap.get(pulse.line)
            if (!line || !arc) return false
            const trunk = line.via ? arcMap.get(line.via) : undefined
            const trunkLength = trunk?.length ?? 0
            const total = trunkLength + arc.length
            if (total === 0) return false
            pulse.distance += PULSE_SPEED * seconds
            if (pulse.distance > total) return false
            const onTrunk = pulse.distance < trunkLength
            const copies = routes.get(onTrunk ? line.via! : pulse.line)?.copies
            if (!copies) return true
            const progress = onTrunk ? pulse.distance / trunkLength : (pulse.distance - trunkLength) / arc.length
            const color = pulse.failed ? colors.danger : (line.muted ?? line.direct) ? colors.text : colors.line
            const alpha = alphaOf(line.groups)
            for (const { points } of copies) {
              const end = points.length - 1
              const head = Math.round(progress * end)
              context.strokeStyle = color
              context.lineWidth = 1.6
              context.globalAlpha = alpha
              context.beginPath()
              trace(context, points, head - Math.max(3, Math.round(end * 0.12)), head)
              context.stroke()
              if (projection.styled && points[head]?.visible) {
                disc(points[head], 1.8, color, alpha)
              }
              // Expand a ripple ring at the destination on arrival.
              if (!onTrunk && progress > 0.94 && points[end].visible) {
                context.lineWidth = 1
                disc(points[end], 3 + (progress - 0.94) * 260, color, (1 - progress) * 16 * alpha, true)
              }
            }
            return true
          })
        }

        context.font = colors.font
        const localLabels: Label[] = []
        const nodeLabels: Label[] = []
        const targetLabels: Label[] = []
        const hitPoints: HitPoint[] = []

        const sortedTargets = [...targets].sort((a, b) => Number(isMatched(b.groups)) - Number(isMatched(a.groups)))
        for (const target of sortedTargets) {
          const point = projection.point(target.at)
          if (point.z <= 0.05) continue
          const alpha = alphaOf(target.groups)
          const matched = isMatched(target.groups)
          const size = target.size ?? 2
          if (projection.styled) {
            disc(point, size + 4.5, colors.line, (matched ? 0.24 : 0.13) * alpha)
            disc(point, size, colors.text, 0.9 * alpha)
            if (matched) {
              context.lineWidth = 1.1
              disc(point, size + 3.2, colors.line, 0.75, true)
            }
            targetLabels.push({ point, text: target.label, color: matched ? colors.text : colors.muted, alpha, dx: 7, dy: 4 })
          } else {
            disc(point, size, colors.text, 0.85 * alpha)
            targetLabels.push({ point, text: target.label, color: colors.muted, alpha, dx: 7, dy: 4 })
          }
          hitPoints.push({ key: target.key, kind: 'target', x: point.x, y: point.y })
        }

        const sortedNodes = [...nodes].sort((a, b) => Number(isMatched(b.groups)) - Number(isMatched(a.groups)))
        for (const node of sortedNodes) {
          const point = projection.point(node.at)
          if (point.z <= 0) continue
          const alpha = alphaOf(node.groups)
          const matched = isMatched(node.groups)
          const variant = node.variant ?? 'node'
          let labelColor = colors.line
          if (projection.styled) {
            if (variant === 'candidate') {
              if (matched) disc(point, 8.5, colors.line, 0.18 * alpha)
              context.save()
              context.setLineDash([2.2, 2.2])
              context.lineWidth = 1.2
              disc(point, 5, colors.background, alpha)
              disc(point, 5, matched ? colors.line : colors.muted, (matched ? 0.9 : 0.78) * alpha, true)
              context.restore()
              disc(point, 2, matched ? colors.line : colors.muted, (matched ? 0.95 : 0.78) * alpha)
              labelColor = matched ? colors.text : colors.muted
            } else if (variant === 'reached') {
              disc(point, 11.5, colors.line, (matched ? 0.34 : 0.22) * alpha)
              context.lineWidth = 1.1
              disc(point, 8, colors.line, (matched ? 0.8 : 0.45) * alpha, true)
              disc(point, 5.4, colors.background, alpha)
              disc(point, 4.3, colors.line, alpha)
              disc(point, 1.8, colors.background, alpha)
              labelColor = colors.text
            } else {
              disc(point, 9.5, colors.line, (matched ? 0.28 : 0.16) * alpha)
              context.lineWidth = 1.25
              disc(point, 5.2, colors.background, alpha)
              disc(point, 5.2, colors.line, alpha, true)
              disc(point, 2.3, colors.line, alpha)
              if (matched) {
                context.lineWidth = 1
                disc(point, 8.2, colors.line, 0.65, true)
              }
            }
          } else {
            context.lineWidth = 1.2
            disc(point, 5, colors.background, alpha)
            disc(point, 5, colors.line, alpha, true)
            disc(point, 2, colors.line, alpha)
          }
          nodeLabels.push({ point, text: node.label, color: labelColor, alpha, dx: 8, dy: -6 })
          hitPoints.push({ key: node.key, kind: 'node', x: point.x, y: point.y })
        }

        if (local) {
          const point = projection.point(local)
          if (point.z > 0) {
            if (projection.styled) {
              disc(point, 11, colors.line, 0.16)
              context.lineWidth = 1
              disc(point, 7.5, colors.text, 0.25, true)
              disc(point, 5.2, colors.background, 1)
              disc(point, 4, colors.text, 1)
              disc(point, 1.5, colors.line, 1)
            } else {
              disc(point, 4.5, colors.text, 1)
            }
            localLabels.push({ point, text: localLabel, color: colors.text, alpha: 1, dx: -12, dy: 18 })
            hitPoints.push({ key: '__local__', kind: 'local', x: point.x, y: point.y })
          }
        }

        placeLabels([...localLabels, ...nodeLabels, ...targetLabels], [...localLabels, ...nodeLabels].map((item) => item.point))
        lastHits = hitPoints
      }

      drawRoutesAndMarkers()
      projection.drawOverlay(colors)

      const nearest = pointer && !drag ? findNearestHit(pointer.x, pointer.y, lastHits) : null
      const hitId = nearest ? `${nearest.kind}:${nearest.key}` : null
      if (hitId !== hovered) {
        hovered = hitId
        canvas.style.cursor = drag ? 'grabbing' : nearest ? 'pointer' : 'grab'
        latest.current.onHover(nearest && { key: nearest.key, kind: nearest.kind, x: nearest.x, y: nearest.y, width, height })
      }
      if (flyTarget || spinning || (!still && (pulses.current.length > 0 || flows.some((line) => line.rate > 0 && routes.has(line.key))))) {
        if (!frame) frame = requestAnimationFrame(draw)
      }
    }

    const down = (event: PointerEvent) => {
      flyTarget = null
      drag = { x: event.clientX, y: event.clientY, downX: event.clientX, downY: event.clientY, moved: false }
      canvas.style.cursor = 'grabbing'
      canvas.setPointerCapture(event.pointerId)
      requestDraw()
    }
    const move = (event: PointerEvent) => {
      const rect = canvas.getBoundingClientRect()
      pointer = { x: event.clientX - rect.left, y: event.clientY - rect.top }
      requestDraw()
      if (!drag) return
      if (!drag.moved && Math.hypot(event.clientX - drag.downX, event.clientY - drag.downY) > 4) {
        drag.moved = true
        latest.current.onInteract?.()
      }
      projection.drag(event.clientX - drag.x, event.clientY - drag.y)
      drag = { ...drag, x: event.clientX, y: event.clientY }
    }
    const up = (event: PointerEvent) => {
      const wasMoved = drag?.moved ?? true
      drag = null
      if (event.type === 'pointerup' && !wasMoved && latest.current.onSelect) {
        const rect = canvas.getBoundingClientRect()
        const hit = findNearestHit(event.clientX - rect.left, event.clientY - rect.top, lastHits)
        latest.current.onSelect(hit ? { key: hit.key, kind: hit.kind } : null)
      }
      canvas.style.cursor = hovered ? 'pointer' : 'grab'
      requestDraw()
    }
    const leave = () => {
      pointer = null
      if (!drag) canvas.style.cursor = 'grab'
      requestDraw()
    }
    const wheel = (event: WheelEvent) => {
      if (!(event.ctrlKey || event.metaKey) || !latest.current.onZoomChange) return
      event.preventDefault()
      latest.current.onInteract?.()
      const next = Math.max(MIN_ZOOM, Math.min(MAX_ZOOM, currentZoom() * Math.exp(-event.deltaY * 0.008)))
      latest.current.onZoomChange(Math.round(next * 100) / 100)
    }

    const theme = new MutationObserver(() => {
      palette = null
      landKey = ''
      requestDraw()
    })
    theme.observe(document.documentElement, { attributes: true, attributeFilter: ['class', 'style'] })
    const motionChange = () => {
      if (motion.matches) pulses.current = []
      requestDraw()
    }
    const contextLost = (event: Event) => {
      event.preventDefault()
      land?.dispose()
      land = null
      landCanvas.style.visibility = 'hidden'
      requestDraw()
    }
    const contextRestored = () => {
      land = createRouteLandRenderer(landCanvas, view)
      landKey = ''
      landCanvas.style.visibility = land ? '' : 'hidden'
      requestDraw()
    }

    const observer = new ResizeObserver(resize)
    observer.observe(canvas)
    window.addEventListener('resize', resize)
    motion.addEventListener('change', motionChange)
    landCanvas.style.visibility = land ? '' : 'hidden'
    landCanvas.addEventListener('webglcontextlost', contextLost)
    landCanvas.addEventListener('webglcontextrestored', contextRestored)
    canvas.addEventListener('pointerdown', down)
    canvas.addEventListener('pointermove', move)
    canvas.addEventListener('pointerup', up)
    canvas.addEventListener('pointercancel', up)
    canvas.addEventListener('pointerleave', leave)
    canvas.addEventListener('wheel', wheel, { passive: false })
    invalidate.current = requestDraw
    resize()
    return () => {
      invalidate.current = null
      cancelAnimationFrame(frame)
      observer.disconnect()
      theme.disconnect()
      window.removeEventListener('resize', resize)
      motion.removeEventListener('change', motionChange)
      landCanvas.removeEventListener('webglcontextlost', contextLost)
      landCanvas.removeEventListener('webglcontextrestored', contextRestored)
      land?.dispose()
      container.style.clipPath = ''
      canvas.removeEventListener('pointerdown', down)
      canvas.removeEventListener('pointermove', move)
      canvas.removeEventListener('pointerup', up)
      canvas.removeEventListener('pointercancel', up)
      canvas.removeEventListener('pointerleave', leave)
      canvas.removeEventListener('wheel', wheel)
    }
  }, [props.view])

  return (
    <div ref={containerRef} className="relative size-full">
      <canvas ref={landRef} aria-hidden="true" className="pointer-events-none absolute inset-0 size-full" />
      <canvas
        ref={canvasRef}
        role="img"
        aria-label={props.ariaLabel ?? (props.view === 'globe' ? t('routes.canvasGlobeAria') : t('routes.canvasFlatAria'))}
        className="relative block size-full cursor-grab touch-none active:cursor-grabbing"
      />
    </div>
  )
}
