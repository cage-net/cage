import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { outboundRouteKind } from '@/lib/connection-route'
import { invoke } from '@tauri-apps/api/core'
import { emitTo, listen } from '@tauri-apps/api/event'
import { getVersion } from '@tauri-apps/api/app'
import { AppWindow, ArrowUpRight, Check, ChevronRight, LoaderCircle, Plus, Power, RefreshCw, Settings2 } from 'lucide-react'
import { formatBytes, type ConnectionSnapshot, type GroupStatus, type Settings } from '@/types'
import { usePageVisible } from '@/hooks/use-page-visible'
import {
  trayEvents,
  trayQuickRulePatch,
  type TrayDetectLatency,
  type TrayGroup,
  type TrayLatencyProgress,
  type TrayLatencyResult,
  type TrayProfile,
  type TrayQuickRule,
  type TrayQuickRuleResult,
  type TrayQuickRuleTarget,
  type TraySelect,
  type TraySelectResult,
  type TraySwitchProfile,
  type TraySwitchProfileResult,
} from '@/lib/tray-bridge'
import { RoutingControl } from '@/components/common/RoutingControl'
import { AppIcon } from '@/components/common/AppIcon'
import { ResourceIcon } from '@/components/common/ResourceIcon'
import { routingView, type RoutingView, type RoutingChange } from '@/lib/routing'
import { loadMeasurements, type LatencyRecord } from '@/lib/measurements'
import { normalizeNodeLabel } from '@/lib/countries'
import { isMacDesktop } from '@/lib/platform'
import { cn } from '@/lib/utils'
import { mockMeasurements, mockSettings, mockSnapshot, mockTrayGroups, mockTrayView } from '@/lib/mock/mock-connections'
import {
  aggregateConnections,
  groupTypeLabel,
  MAX_INLINE_GROUPS,
  measurementToRuntime,
  memberDotClass,
  memberLatency,
  outboundLabel,
  resolvedGroupMember,
  sameName,
  statusLabel,
  stepNav,
  type AggregatedConnection,
  type MemberRuntime,
  type NavState,
  type Page,
  type RuleScope,
  type TrayView,
} from './tray/tray-helpers'
import { PageHeader, RadioOptionList, Rate, RateChart, TrayNodeIcon } from './tray/TrayWidgets'

// Use mock data when ?mock is present in the URL during dev preview.
const mock = import.meta.env.DEV && new URLSearchParams(window.location.search).has('mock')

export default function TrayPanel() {
  const { t, i18n } = useTranslation(['tray', 'common'])
  const [view, setView] = useState<TrayView | null>(null)
  const [snapshot, setSnapshot] = useState<ConnectionSnapshot | null>(null)
  const [routing, setRouting] = useState<RoutingView | null>(() => (mock ? routingView(mockSettings()) : null))
  const [routingPending, setRoutingPending] = useState(false)
  const [modeSwapSeq, setModeSwapSeq] = useState(0)
  const [groups, setGroups] = useState<TrayGroup[]>([])
  const [profiles, setProfiles] = useState<TrayProfile[]>([])
  const [profilePending, setProfilePending] = useState(false)
  const [ruleSets, setRuleSets] = useState<string[]>(() => mock ? (mockSettings().ruleSets ?? []).map((set) => set.name) : [])
  const [latencyRecords, setLatencyRecords] = useState<Record<string, LatencyRecord>>(() => (
    mock ? mockMeasurements(mockSettings()).latency : loadMeasurements().latency
  ))
  const [freshLatencies, setFreshLatencies] = useState<Record<string, MemberRuntime>>({})
  const [testingLatency, setTestingLatency] = useState(false)
  const [ruleScope, setRuleScope] = useState<RuleScope>('suffix')
  const [rulePending, setRulePending] = useState(false)
  const [nav, setNav] = useState<NavState>({ page: { kind: 'main' }, direction: null, leaving: null, seq: 0 })
  const [selecting, setSelecting] = useState<string | null>(null)
  const [failed, setFailed] = useState(false)
  const [feedback, setFeedback] = useState<{ text: string; tone: 'error' | 'success' } | null>(null)
  const [pending, setPending] = useState(false)
  const [version, setVersion] = useState('')
  const mockConfig = useRef<Settings | null>(null)
  const mockTimers = useRef<number[]>([])
  // Stop polling when the panel collapses, and refresh immediately when it opens.
  const visible = usePageVisible()
  const activeConnections = snapshot?.active
  const showConnections = nav.page.kind === 'connections' || nav.leaving?.page.kind === 'connections'
  const trayConnections = useMemo(
    () => (showConnections ? aggregateConnections(activeConnections ?? []) : []),
    // Re-aggregate on language change so localized legacy route labels refresh immediately.
    [showConnections, activeConnections, i18n.language],
  )

  useEffect(() => { void getVersion().then(setVersion).catch(() => {}) }, [])

  useEffect(() => {
    if (!feedback || feedback.tone !== 'success') return
    const timer = window.setTimeout(() => setFeedback(null), 2600)
    return () => window.clearTimeout(timer)
  }, [feedback])

  useEffect(() => () => {
    for (const timer of mockTimers.current) window.clearTimeout(timer)
    mockTimers.current = []
  }, [])

  useEffect(() => {
    if (!visible) {
      // oxlint-disable-next-line react/set-state-in-effect -- Reset to the home page on collapse so the next popup starts at home
      setNav({ page: { kind: 'main' }, direction: null, leaving: null, seq: 0 })
      return
    }
    let active = true
    let timer: ReturnType<typeof setTimeout>
    let tick = 0
    const refresh = async () => {
      try {
        if (mock) {
          setView(mockTrayView())
          setSnapshot(mockSnapshot())
          setGroups((current) => current.length ? current : mockTrayGroups)
          return
        }
        const next = await invoke<TrayView>('tray_view')
        // Refreshing connection stats once per second is sufficient.
        const connections = tick++ % 2 === 0 ? await invoke<ConnectionSnapshot>('get_connections') : null
        if (!active) return
        setView(next)
        if (connections) setSnapshot(connections)
        setFailed(false)
      } catch {
        if (active) setFailed(true)
      } finally {
        if (active) timer = setTimeout(refresh, 500)
      }
    }
    void refresh()
    if (!mock) setLatencyRecords(loadMeasurements().latency)
    void emitTo('main', trayEvents.requestConfig).catch(() => {})
    const onStorage = () => { if (!mock) setLatencyRecords(loadMeasurements().latency) }
    window.addEventListener('storage', onStorage)
    return () => { active = false; clearTimeout(timer); window.removeEventListener('storage', onStorage) }
  }, [visible])

  useEffect(() => {
    if (mock) return
    let active = true
    const stops = [
      listen<RoutingView>(trayEvents.routing, ({ payload }) => setRouting(payload)),
      listen<{ error: string | null }>(trayEvents.routingResult, ({ payload }) => {
        setRoutingPending(false)
        if (payload.error) setFeedback({ text: payload.error, tone: 'error' })
      }),
      listen<TrayGroup[]>(trayEvents.groups, ({ payload }) => setGroups(payload)),
      listen<TrayProfile[]>(trayEvents.profiles, ({ payload }) => setProfiles(payload)),
      listen<TraySwitchProfileResult>(trayEvents.switchProfileResult, ({ payload }) => {
        setProfilePending(false)
        if (payload.error) setFeedback({ text: payload.error, tone: 'error' })
      }),
      listen<string[]>(trayEvents.ruleSets, ({ payload }) => setRuleSets(payload)),
      listen<TraySelectResult>(trayEvents.selectResult, ({ payload }) => {
        setSelecting(null)
        if (payload.error) setFeedback({ text: payload.error, tone: 'error' })
      }),
      listen<TrayLatencyProgress>(trayEvents.latencyProgress, ({ payload }) => {
        const next: MemberRuntime = payload.error || payload.latencyMs == null
          ? { name: payload.name, state: 'unhealthy' }
          : { name: payload.name, state: 'healthy', latencyMs: Math.round(payload.latencyMs) }
        setFreshLatencies((current) => ({ ...current, [payload.name.toLowerCase()]: next }))
      }),
      listen<TrayLatencyResult>(trayEvents.latencyResult, ({ payload }) => {
        setTestingLatency(false)
        setLatencyRecords(loadMeasurements().latency)
        if (payload.error) setFeedback({ text: payload.error, tone: 'error' })
      }),
      listen<TrayQuickRuleResult>(trayEvents.quickRuleResult, ({ payload }) => {
        setRulePending(false)
        if (payload.error) {
          setFeedback({ text: payload.error, tone: 'error' })
        } else {
          setFeedback({ text: payload.message ?? i18n.t('tray:quickRule.added'), tone: 'success' })
          setNav((current) => current.page.kind === 'connection' || current.page.kind === 'ruleSets'
            ? stepNav(current, { kind: 'connections' })
            : current)
        }
      }),
    ]
    // Send the initial request after registering listeners to avoid missing the config summary on window open.
    void Promise.all(stops).then(() => { if (active) void emitTo('main', trayEvents.requestConfig).catch(() => {}) }).catch(() => {})
    return () => { active = false; for (const stop of stops) void stop.then((unlisten) => unlisten()) }
  }, [])

  const toggle = async () => {
    setPending(true)
    setFeedback(null)
    try {
      await invoke('tray_toggle')
      setView(await invoke<TrayView>('tray_view'))
    } catch { setFeedback({ text: t('errors.toggleFailed'), tone: 'error' }) }
    finally { setPending(false) }
  }

  const selectProfile = (id: string) => {
    setFeedback(null)
    setProfilePending(true)
    setProfiles((current) => current.map((item) => ({ ...item, active: item.id === id })))
    if (mock) { setProfilePending(false); return }
    const payload: TraySwitchProfile = { id }
    void emitTo('main', trayEvents.switchProfile, payload).catch(() => {
      setProfilePending(false)
      setFeedback({ text: t('errors.switchProfileFailed'), tone: 'error' })
    })
  }

  const select = (group: string, member: string) => {
    setFeedback(null)
    setSelecting(group)
    // Optimistically reflect the selection; reverted by the summary pushed from the main window on failure.
    setGroups((current) => current.map((item) => item.name === group ? { ...item, selected: member } : item))
    if (mock) { setSelecting(null); return }
    const payload: TraySelect = { group, member }
    void emitTo('main', trayEvents.select, payload).catch(() => {
      setSelecting(null)
      setFeedback({ text: t('errors.switchNodeFailed'), tone: 'error' })
    })
  }

  const updateRouting = (change: RoutingChange) => {
    setFeedback(null)
    if (change.mode && change.mode !== routing?.mode) setModeSwapSeq((seq) => seq + 1)
    // Optimistically update the local view; reverted by the config summary pushed from the main window on failure.
    setRouting((current) => current && {
      ...current,
      mode: change.mode ?? current.mode,
      ...(change.outbound ? (change.mode ?? current.mode) === 'direct' ? { directOutbound: change.outbound } : { globalOutbound: change.outbound } : {}),
    })
    if (mock) return
    setRoutingPending(true)
    void emitTo('main', trayEvents.changeRouting, change).catch(() => {
      setRoutingPending(false)
      setFeedback({ text: t('errors.switchRoutingFailed'), tone: 'error' })
    })
  }

  const detectLatency = (names?: string[]) => {
    if (testingLatency) return
    setFeedback(null)
    setTestingLatency(true)
    if (mock) {
      for (const timer of mockTimers.current) window.clearTimeout(timer)
      mockTimers.current = []
      const targets = (names?.length ? names : Object.keys(latencyRecords))
        .filter((name) => name !== 'DIRECT' && !groups.some((group) => sameName(group.name, name)))
      targets.forEach((name, index) => {
        const timer = window.setTimeout(() => {
          const base = 24 + ((name.length * 19 + index * 31) % 140)
          const next: MemberRuntime = resolveNodeCountry(name) === 'TW'
            ? { name, state: 'unhealthy' }
            : { name, state: 'healthy', latencyMs: base + Math.round(Math.random() * 14) }
          setFreshLatencies((current) => ({ ...current, [name.toLowerCase()]: next }))
          if (index === targets.length - 1) setTestingLatency(false)
        }, 180 + index * 110)
        mockTimers.current.push(timer)
      })
      if (targets.length === 0) setTestingLatency(false)
      return
    }
    const payload: TrayDetectLatency = names?.length ? { names } : {}
    void emitTo('main', trayEvents.detectLatency, payload).catch(() => {
      setTestingLatency(false)
      setFeedback({ text: t('errors.latencyStartFailed'), tone: 'error' })
    })
  }

  const applyQuickRule = (item: AggregatedConnection, scope: RuleScope, target: TrayQuickRuleTarget) => {
    if (rulePending) return
    const condition = scope === 'app' && item.appCondition ? item.appCondition : { kind: item.kind, value: item.host }
    const payload: TrayQuickRule = { ...condition, ...target, suffix: scope === 'suffix' }
    const failure = t('ruleSet' in target ? 'errors.addRuleSetFailed' : 'errors.addRuleFailed')
    setFeedback(null)
    if (mock) {
      try {
        const current = mockConfig.current ?? mockSettings()
        mockConfig.current = { ...current, ...trayQuickRulePatch(current, payload, false) }
        setFeedback({
          text: 'ruleSet' in target
            ? t('quickRule.addedToRuleSet', { name: target.ruleSet })
            : t('quickRule.appliedNewConnections'),
          tone: 'success',
        })
        navigate({ kind: 'connections' })
      } catch (reason) {
        setFeedback({ text: reason instanceof Error ? reason.message : failure, tone: 'error' })
      }
      return
    }
    setRulePending(true)
    void emitTo('main', trayEvents.quickRule, payload).catch(() => {
      setRulePending(false)
      setFeedback({ text: failure, tone: 'error' })
    })
  }

  const openMain = (tab?: 'settings' | 'connections') => {
    if (tab) void emitTo('main', trayEvents.navigate, { tab }).catch(() => {})
    void invoke('tray_show_main').catch(() => setFeedback({ text: t('errors.openMainFailed'), tone: 'error' }))
  }

  const status = view?.status
  const enabled = !!status?.enabled
  const changing = pending || !!view?.busy || status?.phase === 'connecting' || status?.phase === 'disconnecting'
  const notice = feedback
    ?? (failed ? { text: t('errors.statusFailed'), tone: 'error' as const } : view?.error ? { text: view.error, tone: 'error' as const } : null)
  const stats = snapshot?.stats
  const outbounds = stats?.outbounds ?? []
  const outboundTotal = outbounds.reduce((sum, item) => sum + item.uploadBytes + item.downloadBytes, 0)
  const proxyTotal = outbounds.filter((item) => outboundRouteKind(item) === 'proxy').reduce((sum, item) => sum + item.uploadBytes + item.downloadBytes, 0)
  const navigate = (next: Page) => setNav((current) => stepNav(current, next))

  const isDirectOutbound = routing?.mode === 'direct'
  const rawOutboundOptions = isDirectOutbound ? (routing?.directOptions ?? []) : (routing?.globalOptions ?? [])
  const selectedOutbound = isDirectOutbound ? (routing?.directOutbound ?? '') : (routing?.globalOutbound ?? '')
  const outboundItems = [
    ...(selectedOutbound !== '' && !rawOutboundOptions.includes(selectedOutbound)
      ? [{ value: selectedOutbound, label: selectedOutbound }]
      : []),
    ...rawOutboundOptions.map((name) => ({
      value: name,
      label: isDirectOutbound && name === 'DIRECT' ? t('common:labels.systemDefault') : name,
    })),
  ]

  const groupStatuses = status?.groups
  const findGroupStatus = (name: string) => groupStatuses?.find((item) => sameName(item.name, name))
  const countryByName = new Map<string, string>()
  for (const [name, code] of Object.entries(routing?.countries ?? {})) {
    countryByName.set(name.toLowerCase(), code)
  }
  for (const group of groups) {
    for (const [name, code] of Object.entries(group.countries ?? {})) {
      countryByName.set(name.toLowerCase(), code)
    }
  }
  const resolveNodeCountry = (name: string): string | undefined => countryByName.get(name.toLowerCase())
  const resolveOutboundCountry = (name: string): string | undefined => {
    if (!name || name === 'DIRECT') return undefined
    const matchedGroup = groups.find((group) => sameName(group.name, name))
    if (matchedGroup) {
      const runtime = findGroupStatus(matchedGroup.name)
      const resolved = resolvedGroupMember(matchedGroup, runtime, enabled)
      return resolved ? resolveNodeCountry(resolved) : undefined
    }
    return resolveNodeCountry(name)
  }
  const latencyByName = new Map(Object.entries(latencyRecords).map(([name, record]) => [name.toLowerCase(), record]))
  const sharedRuntimeByName = new Map<string, MemberRuntime>()
  for (const item of groupStatuses ?? []) {
    for (const member of item.members) {
      const key = member.name.toLowerCase()
      const prev = sharedRuntimeByName.get(key)
      if (!prev || (prev.state === 'unchecked' && member.state !== 'unchecked')) {
        sharedRuntimeByName.set(key, member)
      }
    }
  }
  const resolveMemberRuntime = (name: string, groupStatus?: GroupStatus): MemberRuntime | undefined => {
    const key = name.toLowerCase()
    const fresh = freshLatencies[key]
    if (fresh) return fresh
    const direct = groupStatus?.members.find((member) => member.name.toLowerCase() === key)
    if (direct && direct.state !== 'unchecked') return direct
    const shared = sharedRuntimeByName.get(key)
    if (shared && shared.state !== 'unchecked') return shared
    return measurementToRuntime(name, latencyByName.get(key)) ?? direct ?? shared
  }
  const resolveOutboundRuntime = (name: string): MemberRuntime | undefined => {
    if (!name || name === 'DIRECT') return undefined
    const matchedGroup = groups.find((group) => sameName(group.name, name))
    if (matchedGroup) {
      const runtime = findGroupStatus(matchedGroup.name)
      const resolved = resolvedGroupMember(matchedGroup, runtime, enabled)
      return resolved ? resolveMemberRuntime(resolved, runtime) : undefined
    }
    return resolveMemberRuntime(name)
  }
  const hasMoreGroups = groups.length > MAX_INLINE_GROUPS
  const inlineGroups = groups.slice(0, MAX_INLINE_GROUPS)
  const hasMoreGlobalOutbounds = outboundItems.length > MAX_INLINE_GROUPS
  const inlineGlobalOutbounds = (() => {
    if (!hasMoreGlobalOutbounds) return outboundItems
    const head = outboundItems.slice(0, MAX_INLINE_GROUPS)
    if (head.some((item) => item.value === selectedOutbound)) return head
    const chosen = outboundItems.find((item) => item.value === selectedOutbound)
    return chosen ? [chosen, ...outboundItems.filter((item) => item.value !== selectedOutbound).slice(0, MAX_INLINE_GROUPS - 1)] : head
  })()

  const selectorRowClass = '-mx-1 mt-1.5 flex h-8 cursor-pointer items-center gap-2 rounded-[8px] px-2 text-left transition-colors hover:bg-foreground/[0.06] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand'
  const quickActionRowClass = 'flex h-8 w-full cursor-pointer items-center justify-between gap-2 rounded-[7px] px-2 text-left transition-colors hover:bg-foreground/[0.06] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand disabled:opacity-50'

  const renderGroupRow = (group: TrayGroup, from: 'main' | 'groups', compact = false) => {
    const runtime = findGroupStatus(group.name)
    const resolved = resolvedGroupMember(group, runtime, enabled)
    const memberRuntime = resolved ? resolveMemberRuntime(resolved, runtime) : undefined
    const latency = memberLatency(memberRuntime)
    const healthyCount = runtime?.members.filter((member) => member.state === 'healthy').length ?? 0
    const allUnhealthy = Boolean(runtime?.members.length && runtime.members.every((member) => member.state === 'unhealthy'))
    const dotClass = group.balancing
      ? (allUnhealthy ? 'bg-destructive' : healthyCount > 0 ? 'bg-success' : 'bg-muted-foreground/40')
      : memberDotClass(memberRuntime?.state, Boolean(resolved))

    return (
      <li key={group.name}>
        <button
          type="button"
          onClick={() => navigate({ kind: 'group', name: group.name, from })}
          className={cn(
            'flex w-full cursor-pointer items-center justify-between gap-2 rounded-[8px] text-left transition-colors hover:bg-foreground/[0.06] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand',
            compact ? 'h-[30px] px-2' : 'h-9 px-1.5',
          )}
        >
          <span className="flex min-w-0 max-w-[46%] shrink-0 items-center gap-1.5">
            <ResourceIcon kind="group" icon={group.icon} className="size-3.5 text-muted-foreground" />
            <span className={cn('truncate', compact ? 'text-xs font-medium' : 'text-[12.5px] font-medium')}>{group.name}</span>
            {group.automatic && (
              <span className="shrink-0 rounded bg-foreground/[0.08] px-1 py-[1px] text-[10px] leading-tight text-muted-foreground">
                {group.balancing ? t('groupType.badgeBalance') : t('groupType.badgeAuto')}
              </span>
            )}
          </span>
          <span className="flex min-w-0 flex-1 items-center justify-end gap-1.5">
            <span className={cn('size-1.5 shrink-0 rounded-full', dotClass)} aria-hidden="true" />
            {group.balancing ? (
              <span className={cn('truncate text-xs', allUnhealthy ? 'text-destructive' : 'text-muted-foreground')}>
                {runtime ? t('groups.healthyRatio', { healthy: healthyCount, total: group.members.length }) : t('groupType.loadBalance')}
              </span>
            ) : (
              <>
                {resolved && <TrayNodeIcon name={resolved} code={resolveNodeCountry(resolved)} />}
                <span className={cn('truncate text-xs', resolved ? 'text-foreground' : 'text-muted-foreground')}>
                  {resolved ? normalizeNodeLabel(resolved, resolveNodeCountry(resolved)).name : (group.automatic ? t('groupType.auto') : t('common:labels.unselected'))}
                </span>
                {latency && (
                  <span className={cn('shrink-0 text-[10.5px] tabular-nums', latency.className)}>
                    {latency.compact}
                  </span>
                )}
              </>
            )}
            <ChevronRight className="size-3.5 shrink-0 text-muted-foreground/65" aria-hidden="true" />
          </span>
        </button>
      </li>
    )
  }

  const renderPage = (target: Page, active = false) => {
    if (target.kind === 'main') {
      const statusDotClass = status?.phase === 'error' || failed
        ? 'bg-destructive'
        : enabled
          ? 'bg-brand shadow-[0_0_6px_var(--brand)]'
          : 'bg-muted-foreground/45'

      return (
        <>
          <button
            type="button"
            role="switch"
            aria-checked={enabled}
            aria-busy={changing}
            disabled={!view?.canToggle || changing || routingPending || selecting !== null || failed}
            onClick={() => void toggle()}
            className="-mx-1 flex cursor-pointer items-center justify-between gap-2 rounded-[10px] px-1 pt-0.5 pb-2.5 text-left focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-default disabled:opacity-70"
          >
            <span className="min-w-0 flex-1">
              <span className="block text-[14px] font-semibold leading-tight tracking-tight">{t('proxy')}</span>
              <span className="mt-0.5 flex items-center gap-1.5 text-[11px] text-muted-foreground" role="status">
                <span className={cn('inline-block size-1.5 shrink-0 rounded-full transition-all duration-200', statusDotClass)} aria-hidden="true" />
                <span className="truncate">{statusLabel(view, failed, changing)}</span>
              </span>
            </span>
            <span
              className={cn(
                'relative inline-flex h-[24px] w-[42px] shrink-0 items-center rounded-full p-[2px] shadow-[inset_0_1px_2px_rgba(0,0,0,0.18)] transition-colors duration-200',
                enabled ? 'bg-brand' : 'bg-foreground/15',
              )}
              aria-hidden="true"
            >
              <span
                className={cn(
                  'flex size-[20px] items-center justify-center rounded-full bg-white text-foreground/70 shadow-xs transition-transform duration-200',
                  enabled ? 'translate-x-[18px]' : 'translate-x-0',
                )}
              >
                {changing && <LoaderCircle className="size-3 animate-spin text-brand" />}
              </span>
            </span>
          </button>

          {profiles.length > 1 && (
            <button
              type="button"
              disabled={changing || profilePending || failed}
              onClick={() => navigate({ kind: 'profiles' })}
              className={cn(selectorRowClass, 'mb-1.5 mt-0 justify-between disabled:cursor-default disabled:opacity-60')}
            >
              <span className="flex min-w-0 flex-1 items-center justify-between gap-2">
                <span className="shrink-0 text-xs text-muted-foreground">{t('profile.current')}</span>
                <span className="truncate text-xs font-medium text-foreground">
                  {profiles.find((item) => item.active)?.name ?? t('profile.defaultName')}
                </span>
              </span>
              <ChevronRight className="size-3.5 shrink-0 text-muted-foreground/65" aria-hidden="true" />
            </button>
          )}

          <RoutingControl view={routing} hideOutbound disabled={changing || routingPending || selecting !== null || failed} onChange={updateRouting} />

          {routing && routing.mode === 'direct' ? (
            <button
              type="button"
              disabled={changing || routingPending || selecting !== null || failed}
              onClick={() => navigate({ kind: 'outbound' })}
              className={cn(selectorRowClass, 'justify-between disabled:cursor-default disabled:opacity-60')}
            >
              <span key={modeSwapSeq} className={cn('flex min-w-0 flex-1 items-center justify-between gap-2', modeSwapSeq > 0 && 'tray-row-swap')}>
                <span className="shrink-0 text-xs text-muted-foreground">{t('common:routingMode.directOutbound')}</span>
                <span className="truncate text-xs text-foreground">{outboundLabel(routing)}</span>
              </span>
              <ChevronRight className="size-3.5 shrink-0 text-muted-foreground/65" aria-hidden="true" />
            </button>
          ) : routing && routing.mode === 'global' ? (
            <ul key={modeSwapSeq} role="radiogroup" aria-label={t('common:routingMode.globalOutbound')} className={cn('-mx-1 mt-1.5 space-y-0.5', modeSwapSeq > 0 && 'tray-row-swap')}>
              {inlineGlobalOutbounds.length > 0 ? inlineGlobalOutbounds.map((item) => {
                const chosen = item.value === selectedOutbound
                const runtime = resolveOutboundRuntime(item.value)
                const latency = memberLatency(runtime)
                const unhealthy = runtime?.state === 'unhealthy'
                const matchedGroup = groups.find((group) => sameName(group.name, item.value))
                const itemCountry = resolveOutboundCountry(item.value)
                const displayLabel = matchedGroup ? item.label : normalizeNodeLabel(item.label, itemCountry).name
                return (
                  <li key={item.value}>
                    <button
                      type="button"
                      role="radio"
                      aria-checked={chosen}
                      disabled={changing || routingPending || selecting !== null || failed}
                      onClick={() => { if (!chosen) updateRouting({ outbound: item.value }) }}
                      className={cn(
                        'flex h-[30px] w-full cursor-pointer items-center gap-2 rounded-[8px] px-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand disabled:cursor-default disabled:opacity-60',
                        chosen ? 'bg-brand/15' : 'hover:bg-foreground/[0.06]',
                      )}
                    >
                      <span className="flex w-3.5 shrink-0 justify-center text-brand">
                        {chosen ? (
                          routingPending ? <LoaderCircle className="size-3.5 animate-spin" /> : <Check className="size-3.5" strokeWidth={2.4} />
                        ) : (
                          <span className={cn('size-1.5 rounded-full', runtime?.state ? memberDotClass(runtime.state) : 'bg-muted-foreground/30')} aria-hidden="true" />
                        )}
                      </span>
                      <TrayNodeIcon name={item.label} code={itemCountry} />
                      <span className="flex min-w-0 flex-1 items-center gap-1.5">
                        <span className={cn('truncate text-xs', chosen && 'font-medium', unhealthy && 'text-muted-foreground')}>
                          {displayLabel}
                        </span>
                        {matchedGroup && (
                          <span className="shrink-0 rounded bg-foreground/[0.08] px-1 py-[1px] text-[10px] leading-tight text-muted-foreground">
                            {t('groupType.badgeGroup')}
                          </span>
                        )}
                      </span>
                      {latency && (
                        <span className={cn('shrink-0 text-[10.5px] tabular-nums', latency.className)}>
                          {latency.compact}
                        </span>
                      )}
                    </button>
                  </li>
                )
              }) : (
                <li>
                  <button
                    type="button"
                    disabled={changing || routingPending || selecting !== null || failed}
                    onClick={() => navigate({ kind: 'outbound' })}
                    className={cn(selectorRowClass, 'mx-0 mt-0 w-full justify-between disabled:cursor-default disabled:opacity-60')}
                  >
                    <span className="text-xs text-muted-foreground">{t('common:routingMode.globalOutbound')}</span>
                    <span className="text-xs text-muted-foreground">{t('common:labels.unselected')}</span>
                  </button>
                </li>
              )}
              {hasMoreGlobalOutbounds && (
                <li>
                  <button
                    type="button"
                    disabled={changing || routingPending || selecting !== null || failed}
                    onClick={() => navigate({ kind: 'outbound' })}
                    className="flex h-7 w-full cursor-pointer items-center justify-between gap-2 rounded-[8px] px-2 text-left text-muted-foreground transition-colors hover:bg-foreground/[0.06] hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand disabled:cursor-default disabled:opacity-60"
                  >
                    <span className="text-xs">{t('outbound.more')}</span>
                    <span className="flex shrink-0 items-center gap-1 text-[11px]">
                      <span>{t('outbound.itemCount', { count: outboundItems.length })}</span>
                      <ChevronRight className="size-3.5 opacity-65" aria-hidden="true" />
                    </span>
                  </button>
                </li>
              )}
            </ul>
          ) : groups.length > 0 && (
            <ul key={modeSwapSeq} className={cn('-mx-1 mt-1.5 space-y-0.5', modeSwapSeq > 0 && 'tray-row-swap')}>
              {inlineGroups.map((group) => renderGroupRow(group, 'main', true))}
              {hasMoreGroups && (
                <li>
                  <button
                    type="button"
                    onClick={() => navigate({ kind: 'groups' })}
                    className="flex h-7 w-full cursor-pointer items-center justify-between gap-2 rounded-[8px] px-2 text-left text-muted-foreground transition-colors hover:bg-foreground/[0.06] hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand"
                  >
                    <span className="text-xs">{t('outbound.more')}</span>
                    <span className="flex shrink-0 items-center gap-1 text-[11px]">
                      <span>{t('groups.count', { count: groups.length })}</span>
                      <ChevronRight className="size-3.5 opacity-65" aria-hidden="true" />
                    </span>
                  </button>
                </li>
              )}
            </ul>
          )}

          <div className="mt-1.5 h-px w-full bg-border" aria-hidden="true" />

          {/* Keep layout intact when off and only dim live rates and stats to prevent the panel from jumping on toggle. */}
          <div className={cn('flex min-h-0 flex-1 flex-col transition-opacity duration-200', !enabled && 'opacity-40')}>
            <section className="mt-2 flex justify-between gap-4" aria-label={t('stats.speedAria')}>
              <Rate label={t('common:direction.download')} value={enabled ? view?.download : 0} color="bg-brand" />
              <Rate label={t('common:direction.upload')} value={enabled ? view?.upload : 0} color="bg-upload" align="end" />
            </section>
            <RateChart history={enabled ? view?.history ?? [] : []} />

            <section className="mt-1.5 grid grid-cols-3 text-center" aria-label={t('stats.summaryAria')}>
              <div className="px-1 py-1">
                <div className="truncate text-[11px] text-muted-foreground">{t('stats.totalTraffic')}</div>
                <div className="mt-0.5 text-[13px] font-semibold tabular-nums">
                  {stats ? formatBytes(stats.totalUploadBytes + stats.totalDownloadBytes) : '—'}
                </div>
              </div>
              <div className="border-l border-border px-0.5">
                <button
                  type="button"
                  title={t('stats.activeConnectionsTitle')}
                  onClick={() => navigate({ kind: 'connections' })}
                  className="w-full cursor-pointer rounded-[7px] px-1 py-1 transition-colors hover:bg-foreground/[0.06] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand"
                >
                  <div className="truncate text-[11px] text-muted-foreground">{t('stats.activeConnections')}</div>
                  <div className="mt-0.5 text-[13px] font-semibold tabular-nums">
                    {snapshot ? String(snapshot.active.length) : '—'}
                  </div>
                </button>
              </div>
              <div className="border-l border-border px-1 py-1">
                <div className="truncate text-[11px] text-muted-foreground">{t('stats.proxyShare')}</div>
                <div className="mt-0.5 text-[13px] font-semibold tabular-nums">
                  {enabled && outboundTotal > 0 ? `${Math.round((proxyTotal / outboundTotal) * 100)}%` : '—'}
                </div>
              </div>
            </section>
          </div>
        </>
      )
    }

    if (target.kind === 'profiles') {
      return (
        <>
          <div className="flex items-center justify-between border-b border-border pb-2">
            <PageHeader title={t('profile.switchTitle')} disabled={profilePending} onBack={() => navigate({ kind: 'main' })} />
            <span className="shrink-0 text-[11px] text-muted-foreground">{t('profile.count', { count: profiles.length })}</span>
          </div>
          <div className="mt-1.5 min-h-0 flex-1 overflow-y-auto overscroll-contain pb-1">
            <ul role="radiogroup" aria-label={t('profile.switchTitle')} className="space-y-0.5">
              {profiles.map((item) => (
                <li key={item.id}>
                  <button
                    type="button"
                    role="radio"
                    aria-checked={item.active}
                    disabled={changing || profilePending || failed}
                    onClick={() => {
                      if (!item.active) selectProfile(item.id)
                      navigate({ kind: 'main' })
                    }}
                    className={cn(
                      'flex h-[30px] w-full cursor-pointer items-center gap-2 rounded-[8px] px-2 text-left transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand disabled:cursor-default disabled:opacity-60',
                      item.active ? 'bg-brand/15' : 'hover:bg-foreground/[0.06]',
                    )}
                  >
                    <span className="flex w-3.5 shrink-0 justify-center text-brand">
                      {item.active ? (
                        profilePending ? <LoaderCircle className="size-3.5 animate-spin" /> : <Check className="size-3.5" strokeWidth={2.4} />
                      ) : null}
                    </span>
                    <span className={cn('min-w-0 flex-1 truncate text-xs', item.active && 'font-medium')}>
                      {item.name}
                    </span>
                    {item.readOnly && (
                      <span className="shrink-0 rounded bg-foreground/[0.08] px-1 py-[1px] text-[10px] leading-tight text-muted-foreground">
                        {t('common:labels.readOnly')}
                      </span>
                    )}
                  </button>
                </li>
              ))}
            </ul>
          </div>
        </>
      )
    }

    if (target.kind === 'groups') {
      return (
        <>
          <div className="flex items-center justify-between border-b border-border pb-2">
            <PageHeader title={t('groups.title')} onBack={() => navigate({ kind: 'main' })} />
            <span className="shrink-0 text-[11px] text-muted-foreground">{t('groups.count', { count: groups.length })}</span>
          </div>
          <div className="mt-1.5 min-h-0 flex-1 overflow-y-auto overscroll-contain pb-1">
            <ul className="space-y-0.5">
              {groups.map((group) => renderGroupRow(group, 'groups'))}
            </ul>
          </div>
        </>
      )
    }

    if (target.kind === 'connections') {
      const routeDotClass = (route: AggregatedConnection['routeKind']) => {
        if (route === 'blocked') return 'bg-destructive'
        if (route === 'direct') return 'bg-muted-foreground/45'
        return 'bg-brand'
      }
      return (
        <>
          <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
            <PageHeader title={t('connections.title')} onBack={() => navigate({ kind: 'main' })} />
            <div className="flex shrink-0 items-center gap-1">
              <span className="text-[11px] tabular-nums text-muted-foreground">{t('connections.count', { count: activeConnections?.length ?? 0 })}</span>
              <button
                type="button"
                title={t('connections.openAll')}
                aria-label={t('connections.openAll')}
                onClick={() => openMain('connections')}
                className="flex size-6 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-foreground/[0.06] hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand"
              >
                <ArrowUpRight className="size-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
          <div className="mt-1.5 min-h-0 flex-1 overflow-y-auto overscroll-contain pb-1">
            {trayConnections.length > 0 ? (
              <ul className="space-y-0.5">
                {trayConnections.map((item) => (
                  <li key={item.key}>
                    <button
                      type="button"
                      onClick={() => {
                        setRuleScope(item.kind === 'domain' ? 'suffix' : 'exact')
                        navigate({ kind: 'connection', item })
                      }}
                      className="flex w-full cursor-pointer items-center gap-1.5 rounded-[8px] px-2 py-1.5 text-left transition-colors hover:bg-foreground/[0.06] focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand"
                    >
                      <span aria-hidden="true" className="shrink-0">
                        <AppIcon
                          path={item.appPath}
                          identifier={item.appIdentifier === 'unknown' ? undefined : item.appIdentifier}
                          name={item.appName}
                          className="size-5 shrink-0 rounded-[4px]"
                          load={active && isMacDesktop ? 'visible' : 'never'}
                        />
                      </span>
                      <span className="min-w-0 flex-1">
                        <span className="flex items-center justify-between gap-2">
                          <span className="min-w-0 flex-1 truncate text-xs font-medium">{item.host}</span>
                          <span className="flex max-w-[42%] shrink-0 items-center gap-1 text-[11px] text-muted-foreground">
                            <span className={cn('size-1.5 shrink-0 rounded-full', routeDotClass(item.routeKind))} aria-hidden="true" />
                            <span className="truncate">{item.route}</span>
                          </span>
                        </span>
                        <span className="mt-0.5 flex items-center justify-between gap-2 text-[10.5px] text-muted-foreground">
                          <span className="min-w-0 flex-1 truncate">
                            {item.appName || t('common:labels.unknownApp')}
                            {item.count > 1 && <span className="ml-1 tabular-nums opacity-80">×{item.count}</span>}
                          </span>
                          <span className="shrink-0 tabular-nums">{formatBytes(item.bytes)}</span>
                        </span>
                      </span>
                      <ChevronRight className="size-3.5 shrink-0 text-muted-foreground/60" aria-hidden="true" />
                    </button>
                  </li>
                ))}
              </ul>
            ) : (
              <p className="px-2 py-8 text-center text-xs text-muted-foreground">
                {enabled ? t('connections.empty') : t('connections.proxyOff')}
              </p>
            )}
          </div>
        </>
      )
    }

    if (target.kind === 'connection') {
      const { item } = target
      const scopes: { id: RuleScope; label: string }[] = [
        ...(item.kind === 'domain'
          ? [{ id: 'suffix' as const, label: t('quickRule.scope.suffix') }, { id: 'exact' as const, label: t('quickRule.scope.exactDomain') }]
          : [{ id: 'exact' as const, label: t('quickRule.scope.exactIp') }]),
        ...(item.appCondition ? [{ id: 'app' as const, label: t('quickRule.scope.app') }] : []),
      ]
      const activeScope = scopes.some((scope) => scope.id === ruleScope) ? ruleScope : scopes[0].id
      const matchPreview = activeScope === 'app'
        ? (item.appName || item.appCondition?.value || '')
        : activeScope === 'suffix'
          ? `*.${item.host}`
          : item.host
      const standaloneProxies = (routing?.globalOptions ?? [])
        .filter((name) => name !== 'DIRECT' && !groups.some((group) => sameName(group.name, name)))

      return (
        <>
          <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
            <PageHeader title={t('quickRule.title')} disabled={rulePending} onBack={() => navigate({ kind: 'connections' })} />
            <span className="min-w-0 truncate text-[11px] text-muted-foreground">{t('quickRule.currentRoute', { route: item.route })}</span>
          </div>

          <div className="mt-2 rounded-[8px] bg-foreground/[0.05] px-2.5 py-2 ring-1 ring-inset ring-foreground/[0.06]">
            <div className="select-text truncate text-xs font-medium" title={item.host}>{item.host}</div>
            <div className="mt-0.5 flex items-center justify-between gap-2 text-[10.5px] text-muted-foreground">
              <span className="truncate">
                {item.appName || t('common:labels.unknownApp')}
                {item.count > 1 && <span className="ml-1 tabular-nums">×{item.count}</span>}
              </span>
              <span className="shrink-0 tabular-nums">{formatBytes(item.bytes)}</span>
            </div>
          </div>

          {scopes.length > 1 && (
            <div className="mt-2">
              <div className="mb-1 flex items-center justify-between gap-2 px-0.5 text-[11px] text-muted-foreground">
                <span className="shrink-0">{t('quickRule.matchScope')}</span>
                <span className="min-w-0 truncate text-[10.5px]">{matchPreview}</span>
              </div>
              <div
                role="radiogroup"
                aria-label={t('quickRule.matchScope')}
                className={cn(
                  'grid gap-0.5 rounded-[8px] bg-foreground/[0.06] p-0.5 ring-1 ring-inset ring-foreground/[0.07]',
                  scopes.length === 3 ? 'grid-cols-3' : 'grid-cols-2',
                )}
              >
                {scopes.map((scope) => {
                  const active = activeScope === scope.id
                  return (
                    <button
                      key={scope.id}
                      type="button"
                      role="radio"
                      aria-checked={active}
                      disabled={rulePending}
                      onClick={() => setRuleScope(scope.id)}
                      className={cn(
                        'h-6 cursor-pointer truncate rounded-[6px] px-1.5 text-[11px] transition-colors focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand',
                        active ? 'bg-card/85 font-medium text-foreground shadow-xs dark:bg-foreground/[0.15]' : 'text-muted-foreground hover:text-foreground',
                      )}
                    >
                      {scope.label}
                    </button>
                  )
                })}
              </div>
            </div>
          )}

          <button
            type="button"
            disabled={rulePending || ruleSets.length === 0}
            onClick={() => {
              setFeedback(null)
              navigate({ kind: 'ruleSets', item, scope: activeScope })
            }}
            className={cn(selectorRowClass, 'justify-between disabled:cursor-default disabled:opacity-60')}
          >
            <span className="flex items-center gap-1.5 text-xs font-medium">
              <Plus className="size-3.5 shrink-0 text-muted-foreground" aria-hidden="true" />
              {t('quickRule.addToRuleSet')}
            </span>
            {ruleSets.length > 0
              ? <ChevronRight className="size-3.5 shrink-0 text-muted-foreground/65" aria-hidden="true" />
              : <span className="text-[11px] text-muted-foreground">{t('quickRule.noRuleSets')}</span>}
          </button>

          <div className="mt-2.5 px-0.5 text-[11px] text-muted-foreground">{t('quickRule.selectOutbound')}</div>
          <div className="mt-1 min-h-0 flex-1 overflow-y-auto overscroll-contain pb-1">
            <ul className="space-y-0.5">
              <li>
                <button
                  type="button"
                  disabled={rulePending}
                  onClick={() => applyQuickRule(item, activeScope, { policy: 'DIRECT' })}
                  className={quickActionRowClass}
                >
                  <span className="flex items-center gap-2">
                    <span className="size-1.5 rounded-full bg-muted-foreground/50" aria-hidden="true" />
                    <span className="text-xs font-medium">{t('common:route.direct')}</span>
                  </span>
                  <span className="text-[11px] text-muted-foreground">{t('quickRule.directHint')}</span>
                </button>
              </li>
              <li>
                <button
                  type="button"
                  disabled={rulePending}
                  onClick={() => applyQuickRule(item, activeScope, { policy: 'REJECT' })}
                  className="flex h-8 w-full cursor-pointer items-center justify-between gap-2 rounded-[7px] px-2 text-left transition-colors hover:bg-destructive/10 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand disabled:opacity-50"
                >
                  <span className="flex items-center gap-2">
                    <span className="size-1.5 rounded-full bg-destructive" aria-hidden="true" />
                    <span className="text-xs font-medium text-destructive">{t('common:route.reject')}</span>
                  </span>
                  <span className="text-[11px] text-muted-foreground">{t('quickRule.rejectHint')}</span>
                </button>
              </li>

              {groups.length > 0 && <li aria-hidden="true" className="my-1 h-px bg-border" />}

              {groups.map((group) => {
                const runtime = findGroupStatus(group.name)
                const resolved = resolvedGroupMember(group, runtime, enabled)
                const memberRuntime = resolved ? resolveMemberRuntime(resolved, runtime) : undefined
                const latency = memberLatency(memberRuntime)
                const healthyCount = runtime?.members.filter((member) => member.state === 'healthy').length ?? 0
                const dotClass = group.balancing
                  ? (healthyCount > 0 ? 'bg-success' : 'bg-muted-foreground/40')
                  : memberDotClass(memberRuntime?.state, Boolean(resolved))
                return (
                  <li key={group.name}>
                    <button
                      type="button"
                      disabled={rulePending}
                      onClick={() => applyQuickRule(item, activeScope, { policy: group.name })}
                      className={quickActionRowClass}
                    >
                      <span className="flex min-w-0 max-w-[48%] shrink-0 items-center gap-1.5">
                        <ResourceIcon kind="group" icon={group.icon} className="size-3.5 text-muted-foreground" />
                        <span className="truncate text-xs font-medium">{group.name}</span>
                        {group.automatic && (
                          <span className="shrink-0 rounded bg-foreground/[0.08] px-1 py-[1px] text-[10px] leading-tight text-muted-foreground">
                            {group.balancing ? t('groupType.badgeBalance') : t('groupType.badgeAuto')}
                          </span>
                        )}
                      </span>
                      <span className="flex min-w-0 flex-1 items-center justify-end gap-1.5">
                        <span className={cn('size-1.5 shrink-0 rounded-full', dotClass)} aria-hidden="true" />
                        {group.balancing ? (
                          <span className="truncate text-[11px] text-muted-foreground">
                            {runtime ? t('groups.healthyRatio', { healthy: healthyCount, total: group.members.length }) : t('groupType.loadBalance')}
                          </span>
                        ) : (
                          <>
                            {resolved && <TrayNodeIcon name={resolved} code={resolveNodeCountry(resolved)} />}
                            <span className="truncate text-[11px] text-muted-foreground">
                              {resolved ? normalizeNodeLabel(resolved, resolveNodeCountry(resolved)).name : t('groupType.auto')}
                            </span>
                            {latency && (
                              <span className={cn('shrink-0 text-[10px] tabular-nums', latency.className)}>
                                {latency.compact}
                              </span>
                            )}
                          </>
                        )}
                      </span>
                    </button>
                  </li>
                )
              })}

              {groups.length === 0 && standaloneProxies.length > 0 && (
                <>
                  <li aria-hidden="true" className="my-1 h-px bg-border" />
                  {standaloneProxies.map((name) => {
                    const runtime = resolveMemberRuntime(name)
                    const latency = memberLatency(runtime)
                    const country = resolveNodeCountry(name)
                    return (
                      <li key={name}>
                        <button
                          type="button"
                          disabled={rulePending}
                          onClick={() => applyQuickRule(item, activeScope, { policy: name })}
                          className={quickActionRowClass}
                        >
                          <span className="flex min-w-0 flex-1 items-center gap-1.5">
                            <span className={cn('size-1.5 shrink-0 rounded-full', memberDotClass(runtime?.state, true))} aria-hidden="true" />
                            <TrayNodeIcon name={name} code={country} />
                            <span className="truncate text-xs font-medium">{normalizeNodeLabel(name, country).name}</span>
                          </span>
                          {latency && (
                            <span className={cn('shrink-0 text-[10.5px] tabular-nums', latency.className)}>
                              {latency.compact}
                            </span>
                          )}
                        </button>
                      </li>
                    )
                  })}
                </>
              )}
            </ul>
          </div>
        </>
      )
    }

    if (target.kind === 'ruleSets') {
      const { item, scope } = target
      const match = scope === 'app' ? item.appName || item.appCondition?.value : item.host
      const scopeLabel = scope === 'app'
        ? t('quickRule.scope.app')
        : scope === 'suffix'
          ? t('quickRule.scope.suffix')
          : item.kind === 'domain'
            ? t('quickRule.scope.exactDomain')
            : t('quickRule.scope.exactIp')
      return (
        <>
          <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
            <PageHeader title={t('quickRule.addToRuleSet')} disabled={rulePending} onBack={() => {
              setFeedback(null)
              navigate({ kind: 'connection', item })
            }} />
          </div>
          <div className="mt-2 flex items-center justify-between gap-2 rounded-[8px] bg-foreground/[0.05] px-2.5 py-2 ring-1 ring-inset ring-foreground/[0.06]">
            <span className="select-text truncate text-xs font-medium" title={match}>{match}</span>
            <span className="shrink-0 text-[10.5px] text-muted-foreground">{scopeLabel}</span>
          </div>
          <ul aria-label={t('quickRule.ruleSetsAria')} aria-busy={rulePending} className="mt-1.5 min-h-0 flex-1 space-y-0.5 overflow-y-auto overscroll-contain pb-1">
            {ruleSets.length > 0 ? ruleSets.map((name) => (
              <li key={name}>
                <button
                  type="button"
                  disabled={rulePending}
                  onClick={() => applyQuickRule(item, scope, { ruleSet: name })}
                  className={quickActionRowClass}
                >
                  <span className="truncate text-xs font-medium" title={name}>{name}</span>
                </button>
              </li>
            )) : <li className="px-2 py-6 text-center text-xs text-muted-foreground">{t('quickRule.noRuleSets')}</li>}
          </ul>
        </>
      )
    }

    if (target.kind === 'outbound') {
      const outboundTitle = isDirectOutbound ? t('common:routingMode.directOutbound') : t('common:routingMode.globalOutbound')
      const testableNames = isDirectOutbound
        ? []
        : rawOutboundOptions.filter((name) => name !== 'DIRECT' && !groups.some((group) => sameName(group.name, name)))
      return (
        <>
          <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
            <PageHeader title={outboundTitle} onBack={() => navigate({ kind: 'main' })} />
            {!isDirectOutbound && (
              <button
                type="button"
                disabled={testingLatency || testableNames.length === 0}
                title={t('outbound.testLatency')}
                aria-label={t('outbound.testLatency')}
                onClick={() => detectLatency(testableNames)}
                className="flex size-6 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-foreground/[0.06] hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-default disabled:opacity-50"
              >
                <RefreshCw className={cn('size-3.5', testingLatency && 'animate-spin text-brand')} aria-hidden="true" />
              </button>
            )}
          </div>
          <RadioOptionList
            label={outboundTitle}
            items={outboundItems.map((item) => {
              const runtime = isDirectOutbound ? undefined : resolveOutboundRuntime(item.value)
              return {
                ...item,
                country: isDirectOutbound ? undefined : resolveOutboundCountry(item.value),
                showIcon: !isDirectOutbound,
                state: runtime?.state,
                latency: memberLatency(runtime),
              }
            })}
            selected={selectedOutbound}
            disabled={selecting !== null || routingPending}
            pending={routingPending}
            emptyText={t('outbound.empty')}
            onSelect={(outbound) => updateRouting({ outbound })}
          />
        </>
      )
    }

    const current = groups.find((group) => group.name === target.name)
    const currentRuntime = current ? findGroupStatus(current.name) : undefined
    const currentResolved = current ? resolvedGroupMember(current, currentRuntime, enabled) : null
    const healthyCount = currentRuntime?.members.filter((member) => member.state === 'healthy').length ?? 0

    return (
      <>
        <div className="flex items-center justify-between gap-2 border-b border-border pb-2">
          <PageHeader title={current?.name ?? t('groups.title')} onBack={() => navigate(target.from === 'groups' ? { kind: 'groups' } : { kind: 'main' })} />
          {current && (
            <span className="flex shrink-0 items-center gap-1.5">
              {current.balancing && currentRuntime && (
                <span className="text-[11px] tabular-nums text-muted-foreground">
                  {t('groups.healthyRatio', { healthy: healthyCount, total: current.members.length })}
                </span>
              )}
              <span className={cn(
                'rounded px-1.5 py-[1px] text-[10px] font-medium',
                current.automatic ? 'bg-foreground/[0.08] text-muted-foreground' : 'bg-brand/15 text-brand',
              )}>
                {groupTypeLabel(current)}
              </span>
              <button
                type="button"
                disabled={testingLatency || current.members.length === 0}
                title={t('outbound.testLatency')}
                aria-label={t('outbound.testLatency')}
                onClick={() => detectLatency(current.members)}
                className="flex size-6 cursor-pointer items-center justify-center rounded-md text-muted-foreground transition-colors hover:bg-foreground/[0.06] hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-default disabled:opacity-50"
              >
                <RefreshCw className={cn('size-3.5', testingLatency && 'animate-spin text-brand')} aria-hidden="true" />
              </button>
            </span>
          )}
        </div>
        <RadioOptionList
          label={current?.name}
          items={(current?.members ?? []).map((member) => {
            const memberStatus = resolveMemberRuntime(member, currentRuntime)
            return {
              value: member,
              label: member,
              country: resolveNodeCountry(member),
              showIcon: true,
              state: memberStatus?.state,
              latency: memberLatency(memberStatus),
            }
          })}
          selected={current?.balancing ? null : currentResolved}
          disabled={selecting !== null || routingPending}
          readOnly={!!current?.automatic}
          pending={selecting === current?.name}
          emptyText={t('groups.empty')}
          onSelect={(member) => { if (current) select(current.name, member) }}
        />
      </>
    )
  }

  return (
    <main className="flex h-screen w-screen select-none flex-col overflow-hidden bg-muted/75 p-1.5 text-[13px] text-foreground ring-1 ring-inset ring-border in-data-vibrancy:bg-transparent in-data-vibrancy:p-1 in-data-vibrancy:ring-0 in-data-windows-tray:rounded-[18px] in-data-windows-tray:bg-[color-mix(in_oklab,var(--muted)_75%,var(--background))]">
      <div className="flex min-h-0 flex-1 flex-col overflow-hidden rounded-[12px] bg-card/90 pt-1.5 pb-2 shadow-[0_2px_10px_-3px_rgba(0,0,0,0.16),inset_0_0.5px_0_rgba(255,255,255,0.22)] ring-1 ring-inset ring-foreground/[0.09] dark:bg-card/65 dark:shadow-[0_4px_14px_-4px_rgba(0,0,0,0.32),inset_0_0.5px_0_rgba(255,255,255,0.12)] dark:ring-foreground/[0.11] in-data-vibrancy:rounded-[14px] in-data-vibrancy:bg-background/30 in-data-vibrancy:dark:bg-background/35">
        <div className="relative min-h-0 flex-1 overflow-hidden">
          {nav.leaving && (
            <div
              key={`leaving-${nav.leaving.id}`}
              aria-hidden="true"
              onAnimationEnd={() => setNav((current) => current.leaving?.id === nav.leaving?.id ? { ...current, leaving: null } : current)}
              className={cn(
                'pointer-events-none absolute inset-0 flex min-h-0 flex-col px-3 pt-1',
                nav.leaving.direction === 'forward' ? 'tray-page-exit-forward' : 'tray-page-exit-back',
              )}
            >
              {renderPage(nav.leaving.page)}
            </div>
          )}
          <div
            key={`active-${nav.seq}`}
            className={cn(
              'relative flex h-full min-h-0 flex-col px-3 pt-1',
              nav.direction === 'forward' && 'tray-page-enter-forward',
              nav.direction === 'back' && 'tray-page-enter-back',
            )}
          >
            {renderPage(nav.page, visible)}
          </div>
        </div>

        {notice && (
          <p
            role={notice.tone === 'error' ? 'alert' : 'status'}
            className={cn(
              'mx-3 mt-1.5 line-clamp-2 text-[11px]',
              notice.tone === 'error' ? 'text-destructive' : 'text-success',
            )}
          >
            {notice.text}
          </p>
        )}

        <footer className="mx-3 mt-1.5 flex items-center justify-between border-t border-border pt-2">
          <span className="text-[11px] text-muted-foreground">Cage {version}</span>
          <div className="flex gap-0.5">
            {[
              { id: 'main', label: t('footer.openMain'), icon: AppWindow, action: () => openMain() },
              { id: 'settings', label: t('footer.settings'), icon: Settings2, action: () => openMain('settings') },
              { id: 'quit', label: t('footer.quit'), icon: Power, action: () => void invoke('tray_quit') },
            ].map(({ id, label, icon: Icon, action }) => (
              <button
                key={id}
                type="button"
                aria-label={label}
                title={label}
                onClick={action}
                className="flex size-[26px] items-center justify-center rounded-md text-muted-foreground hover:bg-foreground/[0.06] hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand"
              >
                <Icon className="size-[15px]" strokeWidth={1.75} />
              </button>
            ))}
          </div>
        </footer>
      </div>
    </main>
  )
}
