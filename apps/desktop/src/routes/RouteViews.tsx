import { useNavigate, useSearch } from '@tanstack/react-router'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { OverviewView } from '@/components/views/OverviewView'
import { ConnectionsView } from '@/components/views/connections/ConnectionsView'
import { HttpRecordsView } from '@/components/views/HttpRecordsView'
import { QualityView } from '@/components/views/quality/QualityView'
import { UsageView } from '@/components/views/usage/UsageView'
import { LogsView } from '@/components/views/logs/LogsView'
import { ProfilesView } from '@/components/views/profiles/ProfilesView'
import { ProxiesView } from '@/components/views/ProxiesView'
import { InboundsView } from '@/components/views/inbounds/InboundsView'
import { DnsView } from '@/components/views/dns/DnsView'
import { RulesView } from '@/components/views/RulesView'
import { TopologyView } from '@/components/views/TopologyView'
import { SettingsView } from '@/components/views/settings/SettingsView'
import { AboutView } from '@/components/views/about/AboutView'
import { TlsCaptureView } from '@/components/views/TlsCaptureView'
import { NetworkDiagnosticsView } from '@/components/views/diagnostics/NetworkDiagnosticsView'
import { PageTabs } from '@/components/layout/PageTabs'
import { useRouteTab } from '@/hooks/use-route-tab'
import { useDesktopApp } from '@/lib/desktop-context'
import { tabToPath } from '@/lib/tab-routes'
import { ruleSnapshot } from '@/lib/rules'
import { mockRouteLookup } from '@/lib/mock/mock-connections'
import { outboundNames } from '@/lib/endpoints'
import { backend } from '@/lib/backend'
import type { CaptureStatus } from '@/lib/capture-settings'
import { toEngineConfig } from '@/lib/settings'

const mockConnections =
  import.meta.env.DEV &&
  typeof window !== 'undefined' &&
  new URLSearchParams(window.location.search).has('mock')

export function OverviewRoute() {
  const { status, busy, snapshot, traffic, settings, refresh, error } = useDesktopApp()
  return (
    <OverviewView
      status={status}
      busy={busy}
      snapshot={snapshot}
      traffic={traffic}
      settings={settings}
      outboundNames={outboundNames(settings)}
      localEgress={status?.directEgress}
      lookup={mockConnections ? mockRouteLookup : undefined}
      onRefresh={() => void refresh()}
      error={error}
    />
  )
}

export function ConnectionsRoute() {
  const {
    status,
    snapshot,
    linkCheck,
    quality,
    handleCloseConnection,
    handleCloseAllConnections,
    refreshConnections,
    connBusy,
    quickConfig,
    connectionApps,
  } = useDesktopApp()
  const { app } = useSearch({ from: '/_workspace/connections' })
  const navigate = useNavigate({ from: '/connections' })
  const selectedApp = app ?? null
  const appFilter = selectedApp !== null && connectionApps.some((item) => item.key === selectedApp) ? selectedApp : null

  return (
    <ConnectionsView
      snapshot={snapshot}
      linkCheck={linkCheck}
      quality={quality}
      supportsHistoryRouteKind={status?.capabilities?.includes('connectionHistoryRouteKind') ?? false}
      onCloseConnection={handleCloseConnection}
      onCloseAllConnections={handleCloseAllConnections}
      onRefresh={() => void refreshConnections()}
      busy={connBusy}
      quickConfig={quickConfig}
      onHttpRecords={(id) => {
        void navigate({ to: '/http-records', search: { conn: id } })
      }}
      onNavigateProxies={() => {
        void navigate({ to: '/proxies' })
      }}
      appFilter={appFilter}
      onSelectApp={(key) => {
        void navigate({
          search: (prev) => ({ ...prev, app: key ?? undefined }),
        })
      }}
    />
  )
}

export function HttpRecordsRoute() {
  const { t } = useTranslation('shell')
  const { status, snapshot } = useDesktopApp()
  const { conn } = useSearch({ from: '/_workspace/http-records' })
  const navigate = useNavigate({ from: '/http-records' })
  const [tab, setTab] = useRouteTab<'records' | 'settings' | 'certificate'>('records')

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <PageTabs
        label={t('httpRecords.tabsAria')}
        value={tab}
        onChange={setTab}
        options={[
          { value: 'records', label: t('httpRecords.tabs.records') },
          { value: 'settings', label: t('httpRecords.tabs.settings') },
          { value: 'certificate', label: t('httpRecords.tabs.certificate') },
        ]}
      />
      {tab === 'records' ? (
        <HttpRecordsView
          key={status?.instanceId}
          status={status}
          connections={snapshot}
          connectionFilter={conn ?? null}
          onClearFilter={() => {
            void navigate({ search: (prev) => ({ ...prev, conn: undefined }), replace: true })
          }}
          onManage={() => {
            setTab('settings')
          }}
        />
      ) : (
        <div className="min-h-0 flex-1 overflow-y-auto pt-1 pb-6">
          <TlsCaptureView
            status={status}
            activeTab={tab}
            onChangeTab={setTab}
            embedded
          />
        </div>
      )}
    </div>
  )
}

export function TopologyRoute() {
  const { snapshot, connectionsUpdatedAt, settings, status, busy, unavailable, handleUpdateProxies } = useDesktopApp()
  const navigate = useNavigate()
  return (
    <TopologyView
      snapshot={snapshot}
      updatedAt={connectionsUpdatedAt}
      settings={settings}
      status={status}
      busy={busy}
      unavailable={unavailable}
      preview={!!mockConnections}
      onUpdate={handleUpdateProxies}
      onRules={() => { void navigate({ to: '/rules' }) }}
    />
  )
}

export function QualityRoute() {
  const { status, settings } = useDesktopApp()
  const { focus } = useSearch({ from: '/_workspace/quality' })
  const navigate = useNavigate({ from: '/quality' })

  return (
    <QualityView
      status={status}
      proxies={settings.proxies}
      focus={focus ?? null}
      onFocused={() => {
        void navigate({
          search: (prev) => ({ ...prev, focus: undefined }),
          replace: true,
        })
      }}
    />
  )
}

export function UsageRoute() {
  const { status, settings } = useDesktopApp()
  const navigate = useNavigate({ from: '/usage' })

  return (
    <UsageView
      status={status}
      proxies={settings.proxies}
      onOpenQuality={(proxy) => {
        void navigate({ to: '/quality', search: { focus: proxy } })
      }}
    />
  )
}

export function LogsRoute() {
  const { status, events, clearEvents, logError, quickConfig } = useDesktopApp()
  return (
    <LogsView
      status={status}
      events={events}
      onClear={clearEvents}
      logError={logError}
      quickConfig={quickConfig}
    />
  )
}

export function ProfilesRoute() {
  const {
    settings,
    status,
    appliedRules,
    profiles,
    busy,
    handleApplyConfig,
    manageProfile,
    duplicateAndActivateProfile,
    syncProfile,
  } = useDesktopApp()
  return (
    <ProfilesView
      config={settings}
      isProxyRunning={!!status?.enabled}
      hasPendingRuleDraft={appliedRules !== undefined && ruleSnapshot(settings) !== appliedRules}
      profiles={profiles}
      busy={busy}
      onApplyConfig={handleApplyConfig}
      onProfileCommand={manageProfile}
      onDuplicateAndActivate={duplicateAndActivateProfile}
      onProfileSync={syncProfile}
    />
  )
}

export function ProxiesRoute() {
  const { status, settings, busy, handleUpdateProxies } = useDesktopApp()
  const navigate = useNavigate({ from: '/proxies' })

  return (
    <ProxiesView
      status={status}
      settings={settings}
      busy={busy}
      onUpdate={handleUpdateProxies}
      onNavigateTab={(tab) => {
        void navigate({ to: tabToPath(tab) })
      }}
    />
  )
}

export function InboundsRoute() {
  const { settings, busy, status, handleUpdateProxies } = useDesktopApp()
  return <InboundsView settings={settings} busy={busy} isProxyRunning={!!status?.enabled} onUpdate={handleUpdateProxies} />
}

export function DnsRoute() {
  const { settings, busy, status, handleUpdateProxies } = useDesktopApp()
  return <DnsView settings={settings} busy={busy} status={status} onUpdate={handleUpdateProxies} />
}

export function RulesRoute() {
  const { status, settings, busy, appliedRules, updateSettings, applyRules } = useDesktopApp()
  const navigate = useNavigate({ from: '/rules' })
  const { set, script } = useSearch({ from: '/_workspace/rules' })

  return (
    <RulesView
      status={status}
      settings={settings}
      busy={busy}
      appliedRules={appliedRules}
      isProxyRunning={!!status?.enabled}
      onUpdateSettings={updateSettings}
      onApplyRules={applyRules}
      focusedSet={set}
      onCloseFocusedSet={() => { void navigate({ search: (current) => ({ ...current, set: undefined }), replace: true }) }}
      selectedScript={script}
      onSelectScript={(nextScript) => {
        void navigate({ search: (current) => ({ ...current, script: nextScript }), replace: true })
      }}
      onNavigateTab={(tab) => {
        void navigate({ to: tabToPath(tab) })
      }}
    />
  )
}

export function SettingsRoute() {
  const {
    settings,
    busy,
    status,
    dnsEnabled,
    dnsBusy,
    dnsError,
    unavailable,
    toggleDns,
    changeCaptureSettings,
    handleUpdateProxies,
  } = useDesktopApp()
  const [capture, setCapture] = useState<CaptureStatus | null>(null)
  const [captureError, setCaptureError] = useState('')
  useEffect(() => {
    let current = true
    void backend?.captureSettings?.(toEngineConfig(settings)).then((value) => {
      if (current) {
        setCapture(value)
        setCaptureError('')
      }
    }).catch((error) => {
      if (current) setCaptureError(String(error))
    })
    return () => { current = false }
  }, [settings])
  return (
    <SettingsView
      settings={settings}
      busy={busy}
      isProxyRunning={!!status?.enabled}
      supportsConnectionRates={!!status?.capabilities?.includes('connectionRateHistory')}
      onUpdate={handleUpdateProxies}
      system={{
        status,
        dnsEnabled,
        dnsBusy,
        dnsError,
        unavailable,
        onToggleDns: (enabled) => void toggleDns(enabled),
        capture,
        captureError,
        onCaptureSettings: changeCaptureSettings ? async (next) => {
          if (await changeCaptureSettings(next)) {
            setCapture((current) => current ? { ...current, settings: next } : null)
          }
        } : undefined,
      }}
    />
  )
}

export function AboutRoute() {
  const { status, busy, unavailable, refresh } = useDesktopApp()
  return (
    <AboutView
      status={status}
      busy={busy}
      unavailable={unavailable}
      onRefresh={() => void refresh()}
    />
  )
}

export function DiagnosticsRoute() {
  const { status, settings } = useDesktopApp()
  return <NetworkDiagnosticsView status={status} proxies={settings.proxies} />
}
