import { useCallback, useEffect, useEffectEvent, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Outlet, useMatch, useNavigate, useRouterState } from '@tanstack/react-router'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import type {
  ProxyStatus,
  Settings,
  TabKey,
  ConnectionSnapshot,
} from '@/types'
import type { ConfigDocument } from '@/lib/config-v1.generated'
import { RoutingControl } from '@/components/common/RoutingControl'
import { routingView, changeRouting } from '@/lib/routing'
import { Sidebar } from '@/components/layout/Sidebar'
import { MacUpdateNotice } from '@/components/views/settings/UpdateCard'
import { WindowControls } from '@/components/layout/WindowControls'
import { PageActionsSlot, PageSurfaceSlot, PageTitleSlot } from '@/components/layout/page-actions-slot'
import { isMacDesktop, isWindowsDesktop } from '@/lib/platform'
import { backend } from '@/lib/backend'
import type { CaptureSettings } from '@/lib/capture-settings'
import { remoteAddress } from '@/lib/remote-backends'
import { initialSettings, parseSettings, toEngineConfig } from '@/lib/settings'
import { ruleSnapshot } from '@/lib/rules'
import { preserveRuleDraft, readBackendConfig } from '@/lib/config-sync'
import { normalizeGroups } from '@/lib/proxy-groups'
import {
  activeProfile, editProfile, isReadOnlyProfile, nextCopyProfileName, profileCredentials, readProfiles, recordRuntimeConfig, transferProfile,
  type LocalProfile, type LocalProfiles, type ProfileCommand, type ProfileEdit, type SyncIntent, type SyncSetup,
} from '@/lib/profiles'
import { Button } from '@/components/ui/button'
import { advanceTraffic, emptyTrafficHistory } from '@/lib/traffic'
import { groupConnectionApps } from '@/lib/connection-apps'
import { DesktopContext, type DesktopContextValue } from '@/lib/desktop-context'
import { tabToPath } from '@/lib/tab-routes'
import { usePageVisible } from '@/hooks/use-page-visible'
import { useNodeHealth } from '@/hooks/use-node-health'
import { useProxyLogs } from '@/hooks/use-proxy-logs'
import { useTraySync } from '@/hooks/use-tray-sync'
import { editMockProfile, mockInitialProfiles } from '@/lib/mock/mock-profiles'
import { mockEvents, mockGroupStatuses, mockSettings, mockSnapshot, mockTrafficHistory } from '@/lib/mock/mock-connections'
import {
  handleSidebarTabTransition,
  toggleSidebarManually,
  type SidebarCollapseState,
} from '@/lib/sidebar'

// Use mock connections and events in dev preview when the URL includes ?mock.
const mockConnections = import.meta.env.DEV && new URLSearchParams(window.location.search).has('mock')
const managesProfiles = isTauri() && !remoteAddress && !mockConnections

const defaultSnapshot: ConnectionSnapshot = {
  active: [],
  closed: [],
  stats: {
    totalProxiedRequests: 0,
    activeProxiedConnections: 0,
    totalDirectRequests: 0,
    totalBlockedRequests: 0,
    totalUploadBytes: 0,
    totalDownloadBytes: 0,
    uploadSpeed: 0,
    downloadSpeed: 0,
  },
}

export function DesktopShell() {
  const { t } = useTranslation(['shell', 'common'])
  const navigate = useNavigate()
  useEffect(() => {
    if (!isMacDesktop || remoteAddress) return
    let active = true
    const openProfiles = () => { if (active) void navigate({ to: '/profiles' }) }
    const stop = listen('profile-share-received', openProfiles)
    void stop.then(() => invoke('pending_profile_share')).then((pending) => {
      if (pending) openProfiles()
    }).catch(() => {})
    return () => {
      active = false
      void stop.then((unlisten) => unlisten()).catch(() => {})
    }
  }, [navigate])
  const activeMeta = useRouterState({
    select: (state) => [...state.matches].reverse().find((match) => match.staticData?.tab)?.staticData,
  })
  const currentTab: TabKey = activeMeta?.tab ?? 'overview'
  const currentTitle = t(`pageTitle.${currentTab}`, { defaultValue: t('pageTitle.overview') })
  const tabbedPage = !!activeMeta?.tabbed
  const viewportView = !!activeMeta?.viewport
  const bleedView = !!activeMeta?.bleed
  const headerlessView = !!activeMeta?.headerless
  const inWelcome = !!useMatch({ from: '/_workspace/welcome', shouldThrow: false })

  const selectedApp = useMatch({
    from: '/_workspace/connections',
    shouldThrow: false,
    select: (match) => match.search.app ?? null,
  }) ?? null

  const [prevTab, setPrevTab] = useState<TabKey>(currentTab)
  const [sidebarState, setSidebarState] = useState<SidebarCollapseState>(() => {
    try {
      return {
        collapsed: localStorage.getItem('sidebar-collapsed') === 'true',
        autoCollapsedByHttp: false,
      }
    } catch {
      return { collapsed: false, autoCollapsedByHttp: false }
    }
  })

  // Automatically collapse the sidebar when entering HTTP Records (if expanded), and restore it on leave.
  if (prevTab !== currentTab) {
    setPrevTab(currentTab)
    const nextState = handleSidebarTabTransition(sidebarState, prevTab, currentTab)
    if (nextState !== sidebarState) {
      setSidebarState(nextState)
    }
  }

  const handleToggleSidebar = useCallback(() => {
    setSidebarState((current) => {
      const next = toggleSidebarManually(current)
      try {
        localStorage.setItem('sidebar-collapsed', String(next.collapsed))
      } catch {
        /* ignored */
      }
      return next
    })
  }, [])

  useEffect(() => {
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'b' && !e.shiftKey && !e.altKey) {
        const active = document.activeElement
        if (
          active instanceof HTMLInputElement ||
          active instanceof HTMLTextAreaElement ||
          (active as HTMLElement)?.isContentEditable
        ) {
          return
        }
        e.preventDefault()
        handleToggleSidebar()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [handleToggleSidebar])

  const [actionSlot, setActionSlot] = useState<HTMLDivElement | null>(null)
  const [titleSlot, setTitleSlot] = useState<HTMLDivElement | null>(null)
  const [surfaceSlot, setSurfaceSlot] = useState<HTMLElement | null>(null)
  const [status, setStatus] = useState<ProxyStatus | null>(() => (mockConnections ? {
    enabled: true,
    canToggle: true,
    phase: 'connected',
    revision: 1,
    instanceId: 'mock',
    capabilities: ['networkDiagnostics', 'pathMtuDiagnostics', 'egressDiagnostics', 'transparent', 'systemProxy', 'qualityStatistics', 'dnsQualityStatistics', 'linkChecks'],
    groups: mockGroupStatuses(),
    message: '',
    networkIdentity: 'mock-network-1',
    directEgress: {
      mode: 'local',
      local: { configuredInterface: null, interface: 'en0', service: 'Wi-Fi', ipv4: '192.168.1.105', ipv6: '2001:db8:42::1a' },
      ipv4: {
        family: 'ipv4',
        status: 'ok',
        publicIp: '198.51.100.42',
        localIp: '192.168.1.105',
        interface: 'en0',
        service: 'Wi-Fi',
        country: 'GB',
        region: 'England',
        city: 'London',
        asn: 64512,
        organization: 'Example Fiber',
        network: '198.51.100.0/24',
        serverLocation: 'London · LHR',
        provider: 'speed.cloudflare.com',
        latencyMs: 11.4,
        error: null,
      },
      ipv6: {
        family: 'ipv6',
        status: 'ok',
        publicIp: '2001:db8:42::1a',
        localIp: '2001:db8:42::1a',
        interface: 'en0',
        service: 'Wi-Fi',
        country: 'GB',
        region: 'England',
        city: 'London',
        asn: 64512,
        organization: 'Example Fiber',
        network: '2001:db8:42::/48',
        serverLocation: 'London · LHR',
        provider: 'speed.cloudflare.com',
        latencyMs: 12.1,
        error: null,
      },
      lookup: null,
      networkIdentity: 'mock-network-1',
    },
  } : null))
  const [working, setWorking] = useState(false)
  const [configReady, setConfigReady] = useState(!backend)
  const busy = working || !configReady
  const [error, setError] = useState('')
  const [settings, setSettings] = useState<Settings>(() => (mockConnections ? mockSettings() : initialSettings(!remoteAddress)))
  const [profiles, setProfiles] = useState<LocalProfiles | undefined>(() => (mockConnections ? mockInitialProfiles() : undefined))
  const savedProfiles = useRef<LocalProfiles | undefined>(profiles)
  const acceptProfiles = useCallback((next: LocalProfiles) => {
    savedProfiles.current = next
    setProfiles(next)
  }, [])
  const [appliedSettings, setAppliedSettings] = useState<Settings | undefined>(() => (mockConnections ? mockSettings() : undefined))
  const appliedRules = useMemo(() => appliedSettings && ruleSnapshot(appliedSettings), [appliedSettings])
  const { events, logError, clearEvents } = useProxyLogs(mockConnections ? mockEvents() : [])
  const [dnsEnabled, setDnsEnabled] = useState(false)
  const [dnsBusy, setDnsBusy] = useState(false)
  const [dnsError, setDnsError] = useState('')
  const [snapshot, setSnapshot] = useState<ConnectionSnapshot>(() => (mockConnections ? mockSnapshot() : defaultSnapshot))
  const [connectionsUpdatedAt, setConnectionsUpdatedAt] = useState<number | null>(null)
  const [traffic, setTraffic] = useState(() => (mockConnections ? mockTrafficHistory() : emptyTrafficHistory))
  const [connBusy, setConnBusy] = useState(false)
  // Pause polling while the window is hidden.
  const visible = usePageVisible()
  const nodeHealth = useNodeHealth({
    status,
    proxies: settings.proxies,
    snapshot,
    visible,
  })
  const connectionApps = useMemo(() => groupConnectionApps(snapshot), [snapshot])
  useEffect(() => {
    if (mockConnections) return
    try {
      localStorage.removeItem('overview-history-v1')
    } catch {
      // The current overview does not depend on local storage.
    }
  }, [])
  // Restore showing all connections once all records for the selected app are gone.
  const appFilter = selectedApp !== null && connectionApps.some((app) => app.key === selectedApp) ? selectedApp : null

  const selectTab = useCallback((tab: TabKey) => {
    void navigate({ to: tabToPath(tab) })
  }, [navigate])

  const selectApp = useCallback((key: string | null) => {
    if (key === null && currentTab !== 'connections') return
    void navigate({
      to: '/connections',
      search: (prev) => ({
        app: key ?? undefined,
        ...(prev.tab === 'dns' ? { tab: 'dns' as const } : {}),
      }),
    })
  }, [currentTab, navigate])

  useEffect(() => {
    if (!configReady || mockConnections || remoteAddress) return
    localStorage.setItem('proxy-settings', JSON.stringify(toEngineConfig(settings), null, 2))
    void backend?.setMenuConfig?.(toEngineConfig(settings)).catch(() => {})
  }, [settings, configReady])

  const observedStatus = useRef<ProxyStatus>(undefined)
  const configUpdating = useRef(false)
  const readingConfig = useRef(false)
  const configWriteGeneration = useRef(0)
  const acceptStatus = useCallback((next: ProxyStatus) => {
    observedStatus.current = next
    setStatus(next)
  }, [])

  const beginConfigUpdate = useCallback(() => {
    if (configUpdating.current) throw t('errors.configUpdating')
    configUpdating.current = true
    configWriteGeneration.current += 1
    setWorking(true)
    return () => {
      configUpdating.current = false
      setWorking(false)
    }
  }, [t])

  const needsProfileReload = useRef(false)
  const refresh = useCallback(async () => {
    if (!backend || configUpdating.current || readingConfig.current) return
    const previous = observedStatus.current
    const generation = configWriteGeneration.current
    readingConfig.current = true
    try {
      const { status: current, config } = await readBackendConfig(backend, previous)
      if (generation !== configWriteGeneration.current) return
      let document = config
      let switchedProfile = false
      const cached = savedProfiles.current
      if (managesProfiles && (!cached || needsProfileReload.current || config !== null)) {
        const previousProfile = activeProfile(cached)
        let next: LocalProfiles
        if (!cached) {
          next = await readProfiles(config == null ? toEngineConfig(initialSettings(true)) : config as ConfigDocument)
        } else if (needsProfileReload.current || !previousProfile || config == null) {
          next = await readProfiles()
        } else {
          next = await recordRuntimeConfig(previousProfile, config as ConfigDocument, current)
        }
        if (generation !== configWriteGeneration.current) return
        const profile = activeProfile(next)
        switchedProfile = !!cached && cached.activeProfileId !== next.activeProfileId
        if (!current.enabled || config === null) {
          const reloadedConfigChanged = needsProfileReload.current && JSON.stringify(previousProfile?.config) !== JSON.stringify(profile?.config)
          if (!cached || switchedProfile || reloadedConfigChanged) {
            document = profile?.config ?? config
          }
        }
        acceptProfiles(next)
        needsProfileReload.current = false
      }
      if (document !== null) {
        const loaded = parseSettings(document)
        setSettings((draft) => appliedSettings && !switchedProfile ? preserveRuleDraft(draft, appliedSettings, loaded) : loaded)
        setAppliedSettings(loaded)
      }
      acceptStatus(current)
      setConfigReady(true)
      setError('')
    } catch {
      if (generation === configWriteGeneration.current) setError(t('errors.readConfigRetrying'))
    } finally {
      readingConfig.current = false
    }
  }, [acceptProfiles, acceptStatus, appliedSettings, t])

  useEffect(() => {
    const updated = () => {
      needsProfileReload.current = true
      void refresh()
    }
    window.addEventListener('cage-providers-updated', updated)
    return () => window.removeEventListener('cage-providers-updated', updated)
  }, [refresh])

  const refreshConnections = useCallback(async () => {
    if (!backend || mockConnections) return
    try {
      const res = await backend.connections()
      if (res) {
        setSnapshot(res)
        setConnectionsUpdatedAt(Date.now())
        const time = performance.now()
        setTraffic((current) => advanceTraffic(current, res, time))
      }
    } catch {
      /* ignored */
    }
  }, [])

  useEffect(() => {
    if (!visible) return
    // oxlint-disable-next-line react/set-state-in-effect -- asynchronously reads external state; state updates happen after await
    void refreshConnections()
    const timer = window.setInterval(() => {
      void refreshConnections()
    }, 1000)
    return () => window.clearInterval(timer)
  }, [refreshConnections, visible])

  const handleCloseConnection = useCallback(async (id: string) => {
    if (!backend) return
    try {
      setConnBusy(true)
      await backend.closeConnection(id)
      await refreshConnections()
    } finally {
      setConnBusy(false)
    }
  }, [refreshConnections])

  const handleCloseAllConnections = useCallback(async () => {
    if (!backend) return
    try {
      setConnBusy(true)
      await backend.closeAllConnections()
      await refreshConnections()
    } finally {
      setConnBusy(false)
    }
  }, [refreshConnections])

  // DNS log status is displayed on the Settings (System) page.
  const showsDns = visible && currentTab === 'settings'
  useEffect(() => {
    const api = backend
    if (!api || dnsBusy || !showsDns) return
    const refreshDns = async () => {
      try {
        setDnsEnabled(await api.dnsStatus())
        setDnsError('')
      } catch {
        setDnsError(t('errors.readDnsStatus'))
      }
    }
    void refreshDns()
    const timer = window.setInterval(() => {
      void refreshDns()
    }, 3000)
    return () => window.clearInterval(timer)
  }, [dnsBusy, showsDns, t])

  useEffect(() => {
    if (!backend || working || !visible || status?.phase === 'approval_required') return
    const timer = window.setInterval(() => {
      void refresh()
    }, 3000)
    return () => window.clearInterval(timer)
  }, [refresh, status?.phase, visible, working])

  // Fetch immediately on initial open, when becoming visible again, or when the window regains focus.
  useEffect(() => {
    if (!visible) return
    // oxlint-disable-next-line react/set-state-in-effect -- asynchronously reads external state; state updates happen after await
    void refresh()
    const focused = () => { void refresh() }
    window.addEventListener('focus', focused)
    return () => window.removeEventListener('focus', focused)
  }, [refresh, visible])

  const toggleDns = useCallback(async (enabled: boolean) => {
    if (!backend || dnsBusy) return false
    setDnsBusy(true)
    setDnsError('')
    try {
      const actual = await backend.setDnsEnabled(enabled)
      setDnsEnabled(actual)
      return actual === enabled
    } catch (err) {
      setDnsError(String(err))
      return false
    } finally {
      setDnsBusy(false)
    }
  }, [dnsBusy])

  const toggle = useCallback(async (enabled: boolean, config = settings) => {
    const current = observedStatus.current ?? status
    if (current?.enabled === enabled && current.phase !== 'error') return true
    if (!backend || !current?.canToggle || busy || configUpdating.current) return false
    const finish = beginConfigUpdate()
    setError('')
    if (enabled) {
      clearEvents()
    }
    try {
      const nextStatus = await backend.setProxyEnabled(enabled, enabled ? toEngineConfig(config) : null, {
        expectedRevision: current.revision,
        expectedInstance: current.instanceId,
      })
      acceptStatus(nextStatus)
      if (enabled && nextStatus.enabled) {
        setAppliedSettings(config)
      }
      if (nextStatus.enabled !== enabled) setError(nextStatus.message)
      return nextStatus.enabled === enabled
    } catch (reason) {
      setError(
        enabled
          ? (typeof reason === 'string' ? reason : t('errors.enableProxyFailed'))
          : t('errors.disableProxyFailed'),
      )
      return false
    } finally {
      finish()
    }
  }, [acceptStatus, beginConfigUpdate, busy, clearEvents, settings, status, t])

  const changeCaptureSettings = useCallback(async (capture: CaptureSettings, config = settings) => {
    if (!backend?.setCaptureSettings || busy || dnsBusy || configUpdating.current) return false
    const finish = beginConfigUpdate()
    setError('')
    try {
      acceptStatus(await backend.setCaptureSettings(capture, toEngineConfig(config)))
      setDnsEnabled(await backend.dnsStatus())
      await refreshConnections()
      return true
    } catch (reason) {
      setError(String(reason))
      return false
    } finally {
      finish()
    }
  }, [acceptStatus, beginConfigUpdate, busy, dnsBusy, refreshConnections, settings])

  const unavailable = !backend
  const updateSettings = useCallback((patch: Partial<Settings>) =>
    setSettings((current) => ({ ...current, ...patch })), [])

  // WebUI persists config on the backend even when the proxy is off; desktop only pushes it while the proxy is running.
  const submitProfile = useCallback(async (command: ProfileEdit) => {
    if (!configReady || readingConfig.current) throw t('errors.configUpdating')
    const finish = beginConfigUpdate()
    const previous = activeProfile(savedProfiles.current)
    try {
      const result = await editProfile(command, previous?.id, observedStatus.current)
      acceptProfiles(result.profiles)
      if (result.status) {
        acceptStatus(result.status)
        const active = activeProfile(result.profiles)
        if (active && command.operation !== 'save') {
          const next = parseSettings(active.config)
          setSettings((draft) => command.operation === 'acceptRemote' && previous
            ? preserveRuleDraft(draft, parseSettings(previous.config), next) : next)
          setAppliedSettings(next)
        }
      }
      return result.profiles
    } catch (reason) {
      needsProfileReload.current = true
      throw reason
    } finally {
      finish()
      if (needsProfileReload.current) await refresh()
    }
  }, [acceptProfiles, acceptStatus, beginConfigUpdate, configReady, refresh, t])

  const commit = useCallback(async (config: ReturnType<typeof toEngineConfig>) => {
    if (!configReady) throw t('errors.configNotReady')
    if (readingConfig.current) throw t('errors.readingConfig')
    if (!backend || mockConnections) return
    const active = activeProfile(savedProfiles.current)
    if (active) {
      await submitProfile({ operation: 'save', id: active.id, expected: active.revision, config })
      return
    }
    const finish = beginConfigUpdate()
    try {
      if (status?.enabled || backend.ownsConfig || settings.providers?.length) {
        acceptStatus(await backend.applyConfig(config, { expectedRevision: status?.revision, expectedInstance: status?.instanceId }))
      } else {
        await backend.validateConfig(config)
      }
    } finally {
      finish()
    }
  }, [acceptStatus, beginConfigUpdate, configReady, settings.providers?.length, status?.enabled, status?.instanceId, status?.revision, submitProfile, t])

  const manageProfile = useCallback(async (command: ProfileCommand): Promise<LocalProfiles | undefined> => {
    if (mockConnections) {
      const current = savedProfiles.current ?? mockInitialProfiles()
      const nextSet = editMockProfile(current, command)
      acceptProfiles(nextSet)
      const active = activeProfile(nextSet)
      if (active && active.id !== current.activeProfileId) {
        const next = parseSettings(active.config)
        setSettings(next)
        setAppliedSettings(next)
      }
      return nextSet
    }
    if (!managesProfiles) throw t('errors.cannotManageLocalProfiles')
    return submitProfile(command)
  }, [acceptProfiles, submitProfile, t])

  const duplicateAndActivateProfile = useCallback(async (profile: LocalProfile, name?: string) => {
    const existing = savedProfiles.current?.profiles ?? []
    const copyName = name?.trim() || nextCopyProfileName(profile.name, existing, t('profile.localCopySuffix'))
    await manageProfile({ operation: 'duplicate', id: profile.id, name: copyName, activate: true })
  }, [manageProfile, t])

  const syncingProfiles = useRef(new Set<string>())
  const syncProfile = useCallback(async (id: string, intent: SyncIntent, setup?: SyncSetup, confirmedRemoteRevision?: string) => {
    const profile = savedProfiles.current?.profiles.find((entry) => entry.id === id)
    if (!profile) throw t('errors.profileNotFound')
    if (syncingProfiles.current.has(id)) {
      if (intent === 'automatic') return
      throw t('errors.profileSyncing')
    }
    syncingProfiles.current.add(id)
    try {
      const credentials = setup ?? await profileCredentials(id)
      if (!credentials) {
        if (intent === 'automatic') return
        throw t('errors.missingSyncCredentials')
      }
      if (intent === 'automatic' && !profile.sync) return
      const result = await transferProfile(profile, { address: '', ...credentials }, intent, confirmedRemoteRevision)
      if (result.operation === 'unchanged') return
      if (result.operation === 'conflict') return result
      const versions = { id, target: result.target, remoteRevision: result.remoteRevision, writable: result.writable }
      if (setup) await profileCredentials(id, { token: setup.token, password: setup.password, username: setup.username, sessionToken: setup.sessionToken })
      if (result.operation === 'downloaded') {
        await manageProfile({
          operation: 'acceptRemote', ...versions, expected: profile.revision,
          baseline: profile.sync?.baseline, config: result.config,
        })
      } else if (profile.sync) {
        await manageProfile({
          operation: 'acknowledgeUpload', ...versions, uploaded: profile.revision, baseline: profile.sync.baseline,
        })
      } else {
        await manageProfile({ operation: 'bindRemote', ...versions, expected: profile.revision })
      }
    } finally {
      syncingProfiles.current.delete(id)
    }
  }, [manageProfile, t])

  const hasProfileBindings = profiles?.profiles.some((profile) => !!profile.sync) ?? false
  const synchronizeBoundProfiles = useEffectEvent(() => {
    if (configUpdating.current || readingConfig.current) return
    for (const profile of savedProfiles.current?.profiles ?? []) {
      if (profile.sync) void syncProfile(profile.id, 'automatic').catch(() => {})
    }
  })
  useEffect(() => {
    if (!hasProfileBindings || !visible) return
    synchronizeBoundProfiles()
    const timer = window.setInterval(() => synchronizeBoundProfiles(), 60_000)
    return () => window.clearInterval(timer)
  }, [hasProfileBindings, visible])

  const handleUpdateProxies = useCallback(async (patch: Partial<Settings>): Promise<string | null> => {
    if (configUpdating.current || busy) return t('errors.configUpdating')
    try {
      const nextSettings = normalizeGroups({ ...settings, ...patch })
      await commit(toEngineConfig(nextSettings))
      setSettings(nextSettings)
      setAppliedSettings(nextSettings)
      return null
    } catch (reason) {
      return typeof reason === 'string' ? reason : t('errors.invalidProxyConfig')
    }
  }, [busy, commit, settings, t])

  const switchProfile = useCallback(async (profile: LocalProfile): Promise<string | null> => {
    try {
      await manageProfile({ operation: 'activate', id: profile.id, expected: profile.revision })
      return null
    } catch (reason) {
      return typeof reason === 'string' ? reason : t('errors.switchProfileFailed')
    }
  }, [manageProfile, t])

  const switchProfileById = useCallback(async (id: string): Promise<string | null> => {
    const target = savedProfiles.current?.profiles.find((entry) => entry.id === id)
    if (!target) return t('errors.profileNotFound')
    return switchProfile(target)
  }, [switchProfile, t])

  useTraySync({
    settings,
    profiles,
    status,
    handleUpdateProxies,
    onSwitchProfile: managesProfiles ? switchProfileById : undefined,
    selectTab,
    refresh,
  })

  const applyRules = useCallback(async (): Promise<string | null> => {
    const config = toEngineConfig(settings)
    if (backend) {
      try {
        await commit(config)
      } catch (reason) {
        return typeof reason === 'string' ? reason : t('errors.invalidRuleConfig')
      }
    }
    setAppliedSettings(settings)
    return null
  }, [commit, settings, t])

  const handleApplyConfig = useCallback(async (nextConfig: ConfigDocument): Promise<string | null> => {
    const config = nextConfig
    const nextSettings = parseSettings(config)
    if (backend) {
      try {
        await commit(config)
      } catch (reason) {
        return typeof reason === 'string' ? reason : t('errors.invalidConfig')
      }
    }
    setSettings(nextSettings)
    setAppliedSettings(nextSettings)
    return null
  }, [commit, t])

  // Quick rule configuration shared by the connections viewer and event logs.
  const quickConfig = useMemo(
    () => ({
      settings,
      status,
      busy: busy || connBusy || unavailable,
      pendingChanges: appliedRules !== undefined && ruleSnapshot(settings) !== appliedRules,
      onUpdate: handleUpdateProxies,
    }),
    [appliedRules, busy, connBusy, handleUpdateProxies, settings, status, unavailable],
  )

  const contextValue = useMemo<DesktopContextValue>(
    () => ({
      status,
      busy,
      unavailable,
      settings,
      appliedRules,
      events,
      logError,
      dnsEnabled,
      dnsBusy,
      dnsError,
      snapshot,
      linkCheck: nodeHealth.linkCheck,
      quality: nodeHealth.quality,
      downNodes: nodeHealth.downNodes,
      connectionsUpdatedAt,
      connectionApps,
      traffic,
      connBusy,
      error,
      quickConfig,
      refresh,
      refreshConnections,
      handleCloseConnection,
      handleCloseAllConnections,
      toggleDns,
      toggleProxy: toggle,
      changeCaptureSettings: backend?.setCaptureSettings ? changeCaptureSettings : undefined,
      updateSettings,
      handleUpdateProxies,
      applyRules,
      handleApplyConfig,
      profiles,
      manageProfile,
      duplicateAndActivateProfile,
      syncProfile,
      clearEvents,
    }),
    [
      appliedRules,
      applyRules,
      busy,
      changeCaptureSettings,
      clearEvents,
      connBusy,
      connectionApps,
      connectionsUpdatedAt,
      dnsBusy,
      dnsEnabled,
      dnsError,
      duplicateAndActivateProfile,
      error,
      events,
      handleApplyConfig,
      manageProfile,
      profiles,
      syncProfile,
      handleCloseAllConnections,
      handleCloseConnection,
      handleUpdateProxies,
      logError,
      quickConfig,
      refresh,
      refreshConnections,
      settings,
      snapshot,
      nodeHealth.linkCheck,
      nodeHealth.quality,
      nodeHealth.downNodes,
      status,
      toggle,
      toggleDns,
      traffic,
      unavailable,
      updateSettings,
    ],
  )

  const currentProfile = activeProfile(profiles)
  const readOnlyProfile = isReadOnlyProfile(currentProfile)
  const [cloningReadOnly, setCloningReadOnly] = useState(false)

  if (inWelcome) {
    return <DesktopContext.Provider value={contextValue}><Outlet /></DesktopContext.Provider>
  }

  return (
    <div className="flex h-screen w-screen overflow-hidden bg-sidebar text-foreground font-sans antialiased in-data-vibrancy:bg-transparent">
      {/* Sidebar Navigation */}
      <Sidebar
        profiles={profiles}
        onSwitchProfile={switchProfile}
        routingControl={<RoutingControl view={configReady ? routingView(settings) : null} disabled={busy || unavailable} collapsed={sidebarState.collapsed} layout="vertical"
          onChange={(change) => { void handleUpdateProxies({ routing: changeRouting(settings, change) }).then((error) => setError(error ?? '')) }} />}
        currentTab={currentTab}
        onSelectTab={selectTab}
        status={status}
        busy={busy}
        unavailable={unavailable}
        onToggle={(enabled) => void toggle(enabled)}
        rates={traffic.rates}
        connectionApps={connectionApps}
        selectedApp={appFilter}
        onSelectApp={selectApp}
        unhealthyNodes={nodeHealth.downNodes}
        collapsed={sidebarState.collapsed}
        onToggleCollapsed={handleToggleSidebar}
      />

      {/* Main Workspace Area */}
      <div className="flex min-w-0 flex-1 flex-col">
        {isWindowsDesktop && !remoteAddress && (
          <div data-tauri-drag-region="deep" className="flex h-9 shrink-0 justify-end">
            <WindowControls />
          </div>
        )}
      {/* Content area is an inset floating surface with no divider between it and the sidebar. */}
      <main className={`relative mr-2 mb-2 flex min-h-0 flex-1 flex-col overflow-hidden rounded-xl bg-background ring-1 ring-border dark:in-data-vibrancy:bg-background/85 ${isWindowsDesktop && !remoteAddress ? '' : 'mt-2'}`}>
        {headerlessView ? (
          <div data-tauri-drag-region="deep" className="h-3 shrink-0 select-none" />
        ) : (
          <header data-tauri-drag-region="deep" className="flex min-h-14 shrink-0 select-none flex-wrap items-center justify-between gap-4 px-6 pt-5 pb-1">
            {tabbedPage
              ? <div ref={setTitleSlot} data-tauri-drag-region="false" />
              : <h1 className="pointer-events-none text-xl font-semibold text-foreground">
                {currentTitle}
              </h1>}
            <div ref={setActionSlot} data-tauri-drag-region="false" className="ml-auto flex max-w-full flex-wrap items-center justify-end gap-2" />
          </header>
        )}
        {isMacDesktop && !remoteAddress && !mockConnections && (
          <MacUpdateNotice inSettings={currentTab === 'settings'} onOpen={() => selectTab('settings')} />
        )}
        {readOnlyProfile && currentProfile && (
          <div role="status" className="mx-6 mt-2 flex shrink-0 flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-500/25 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
            <span>{t('profile.readOnlyBanner', { name: currentProfile.name })}</span>
            <Button
              size="sm"
              variant="outline"
              disabled={busy || cloningReadOnly}
              onClick={() => {
                setCloningReadOnly(true)
                void duplicateAndActivateProfile(currentProfile)
                  .catch((reason) => setError(typeof reason === 'string' ? reason : t('errors.duplicateProfileFailed')))
                  .finally(() => setCloningReadOnly(false))
              }}
            >
              {cloningReadOnly ? t('profile.duplicating') : t('profile.duplicateAsLocal')}
            </Button>
          </div>
        )}
        <PageActionsSlot.Provider value={actionSlot}>
        <PageTitleSlot.Provider value={titleSlot}>
        <PageSurfaceSlot.Provider value={surfaceSlot}>
        <DesktopContext.Provider value={contextValue}>

        {/* View Content (Scrollable, Flat) */}
        <div className={`min-h-0 flex-1 ${bleedView ? '' : 'px-6 pt-3'} ${viewportView ? 'overflow-hidden' : 'overflow-y-auto'}`}>
          {/* Implement bottom spacing via a pseudo-element because a scroll container's bottom padding is excluded from scroll overflow. */}
          <div className={`w-full flex flex-col ${bleedView ? '' : "after:block after:h-6 after:shrink-0 after:content-['']"} ${viewportView ? 'h-full min-h-0' : 'min-h-full'}`}>
            {!configReady && <p role={error ? 'alert' : 'status'} className={`${bleedView ? 'px-6 pt-3 ' : ''}text-sm text-muted-foreground`}>{error || t('loadingConfig')}</p>}
            {configReady && <Outlet />}
          </div>
        </div>
        </DesktopContext.Provider>
        </PageSurfaceSlot.Provider>
        </PageTitleSlot.Provider>
        </PageActionsSlot.Provider>
        <div ref={setSurfaceSlot} className="pointer-events-none absolute inset-0 z-40 overflow-hidden" />
      </main>
      </div>
    </div>
  )
}

export default DesktopShell
