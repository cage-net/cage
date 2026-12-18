import { createContext, useContext } from 'react'
import type { ConfigDocument } from '@/lib/config-v1.generated'
import type { ConnectionSnapshot, ProxyLogEvent, ProxyStatus, Settings } from '@/types'
import type { ConnectionApp } from '@/lib/connection-apps'
import type { LinkCheckSnapshot } from '@/lib/link-check'
import type { NodeHealth } from '@/lib/node-health'
import type { QualitySnapshot } from '@/lib/quality'
import type { TrafficHistory } from '@/lib/traffic'
import type { QuickConfigProps } from '@/components/views/connections/ConnectionQuickConfig'
import type { SyncConflict, SyncIntent, SyncSetup, LocalProfile, LocalProfiles, ProfileCommand } from '@/lib/profiles'
import type { CaptureSettings } from '@/lib/capture-settings'

export interface DesktopContextValue {
  status: ProxyStatus | null
  busy: boolean
  unavailable: boolean
  settings: Settings
  appliedRules: string | undefined
  events: ProxyLogEvent[]
  logError: string
  dnsEnabled: boolean
  dnsBusy: boolean
  dnsError: string
  snapshot: ConnectionSnapshot
  linkCheck: LinkCheckSnapshot | null
  quality: QualitySnapshot | null
  downNodes: NodeHealth[]
  connectionsUpdatedAt: number | null
  connectionApps: ConnectionApp[]
  traffic: TrafficHistory
  connBusy: boolean
  error: string
  quickConfig: QuickConfigProps
  refresh: () => Promise<void>
  refreshConnections: () => Promise<void>
  handleCloseConnection: (id: string) => Promise<void>
  handleCloseAllConnections: () => Promise<void>
  toggleDns: (enabled: boolean) => Promise<boolean>
  toggleProxy: (enabled: boolean, config?: Settings) => Promise<boolean>
  changeCaptureSettings?: (capture: CaptureSettings, config?: Settings) => Promise<boolean>
  updateSettings: (patch: Partial<Settings>) => void
  handleUpdateProxies: (patch: Partial<Settings>) => Promise<string | null>
  applyRules: () => Promise<string | null>
  handleApplyConfig: (nextConfig: ConfigDocument) => Promise<string | null>
  profiles?: LocalProfiles
  manageProfile: (command: ProfileCommand) => Promise<LocalProfiles | undefined>
  duplicateAndActivateProfile: (profile: LocalProfile, name?: string) => Promise<void>
  syncProfile: (id: string, intent: SyncIntent, setup?: SyncSetup, confirmedRemoteRevision?: string) => Promise<SyncConflict | void>
  clearEvents: () => void
}

export const DesktopContext = createContext<DesktopContextValue | null>(null)

export function useDesktopApp(): DesktopContextValue {
  const ctx = useContext(DesktopContext)
  if (!ctx) throw new Error('useDesktopApp must be used inside DesktopShell')
  return ctx
}
