import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { backend } from '@/lib/backend'
import { AppWindow } from 'lucide-react'

const iconCache = new Map<string, string | null>()
const pendingPromises = new Map<string, Promise<string | null>>()

function loadIcon(key: string): Promise<string | null> {
  const cached = iconCache.get(key)
  if (cached !== undefined || !backend) return Promise.resolve(cached ?? null)
  const pending = pendingPromises.get(key)
  if (pending) return pending
  const request = backend.appIcon(key)
    .then((res) => res ? `data:image/png;base64,${res}` : null, () => null)
    .then((icon) => {
      iconCache.set(key, icon)
      pendingPromises.delete(key)
      return icon
    })
  pendingPromises.set(key, request)
  return request
}

type IconListener = (icon: string | null) => void
type VisibleRequest = { started: boolean; listeners: Set<IconListener> }

const MAX_VISIBLE_ICON_LOADS = 2
const visibleRequests = new Map<string, VisibleRequest>()
let visibleLoads = 0

function loadVisibleIcons() {
  if (document.hidden) return
  for (const [key, request] of visibleRequests) {
    if (visibleLoads >= MAX_VISIBLE_ICON_LOADS) return
    if (request.started) continue
    request.started = true
    visibleLoads++
    void loadIcon(key).then((icon) => {
      visibleRequests.delete(key)
      visibleLoads--
      for (const listener of request.listeners) listener(icon)
      loadVisibleIcons()
    })
  }
}

function enqueueVisibleIcon(key: string, listener: IconListener) {
  let request = visibleRequests.get(key)
  if (!request) {
    request = { started: false, listeners: new Set() }
    visibleRequests.set(key, request)
  }
  request.listeners.add(listener)
  return () => {
    request.listeners.delete(listener)
    if (!request.started && request.listeners.size === 0) visibleRequests.delete(key)
  }
}

const visibilityListeners = new WeakMap<Element, (visible: boolean) => void>()
const MIN_ICON_INTERSECTION = 0.01
let observer: IntersectionObserver | undefined

function observeIcon(element: Element, key: string, onIcon: IconListener) {
  // Viewport intersection is also clipped by ancestor scroll containers. Update visibility for the whole batch before processing the queue.
  const visibility = observer ??= new IntersectionObserver((entries) => {
    for (const entry of entries) {
      visibilityListeners.get(entry.target)?.(entry.isIntersecting && entry.intersectionRatio >= MIN_ICON_INTERSECTION)
    }
    loadVisibleIcons()
  }, { threshold: MIN_ICON_INTERSECTION })
  let cancel: (() => void) | undefined
  const stop = () => {
    visibility.unobserve(element)
    visibilityListeners.delete(element)
    cancel?.()
  }
  visibilityListeners.set(element, (visible) => {
    if (visible) {
      cancel ??= enqueueVisibleIcon(key, (icon) => {
        stop()
        onIcon(icon)
      })
    } else {
      cancel?.()
      cancel = undefined
    }
  })
  visibility.observe(element)
  return stop
}

export function AppIcon({
  path,
  identifier,
  name,
  className = 'w-6 h-6 rounded shrink-0',
  load = 'eager',
}: {
  path?: string
  identifier?: string
  name?: string
  className?: string
  load?: 'eager' | 'visible' | 'never'
}) {
  const { t } = useTranslation('common')
  const queryKey = path?.trim() || identifier?.trim()
  const placeholder = useRef<HTMLSpanElement>(null)
  const [loaded, setLoaded] = useState<{ key: string; icon: string } | null>(null)

  useEffect(() => {
    const element = placeholder.current
    if (!queryKey || !backend || !element || load === 'never' || iconCache.get(queryKey) === null) return
    const onIcon = (icon: string | null) => { if (icon) setLoaded({ key: queryKey, icon }) }
    if (load === 'visible') {
      if (typeof IntersectionObserver === 'undefined') return
      return observeIcon(element, queryKey, onIcon)
    }
    let active = true
    void loadIcon(queryKey).then((icon) => { if (active) onIcon(icon) })
    return () => { active = false }
  }, [queryKey, load])

  const icon = queryKey && (iconCache.get(queryKey) ?? (loaded?.key === queryKey && loaded.icon))

  if (icon) {
    return (
      <img
        src={icon}
        alt={name || t('labels.appIcon')}
        className={`${className} object-contain`}
        loading="lazy"
      />
    )
  }

  return (
    <span
      ref={placeholder}
      className={`flex items-center justify-center bg-muted/60 text-muted-foreground border border-border/40 ${className}`}
      title={name || identifier || t('labels.app')}
    >
      <AppWindow className="w-3.5 h-3.5 opacity-70" />
    </span>
  )
}
