import { invoke, isTauri } from '@tauri-apps/api/core'

export type NetFilterComponentStatus = {
  installed: boolean
  serviceRegistered: boolean
  serviceRunning: boolean
  driverName: string
  version: string | null
  signerCn: string | null
  apiPath: string | null
  driverPath: string | null
  needsRestart: boolean
  message: string | null
}

export type ScannedNetFilterComponent = {
  sourceKind: 'directory' | 'zipArchive'
  apiPath: string
  driverPath: string
  apiDisplay: string
  driverDisplay: string
  version: string
  apiSha256: string
  driverSha256: string
  signerCn: string | null
}

export type NetFilterActionReply = {
  ok: boolean
  status: NetFilterComponentStatus
  needsRestart: boolean
  error: string | null
}

export function getNetFilterComponentStatus(): Promise<NetFilterComponentStatus | null> {
  if (!isTauri()) return Promise.resolve(null)
  return invoke<NetFilterComponentStatus>('netfilter_component_status')
}

export function pickNetFilterSource(pickFolder: boolean): Promise<string | null> {
  return invoke<string | null>('pick_netfilter_source', { pickFolder })
}

export function scanNetFilterComponent(path: string): Promise<ScannedNetFilterComponent> {
  return invoke<ScannedNetFilterComponent>('scan_netfilter_component', { path })
}

export function clearNetFilterStage(): Promise<void> {
  if (!isTauri()) return Promise.resolve()
  return invoke<void>('clear_netfilter_stage')
}

export function installNetFilterComponent(candidate: ScannedNetFilterComponent): Promise<NetFilterActionReply> {
  return invoke<NetFilterActionReply>('install_netfilter_component', {
    apiPath: candidate.apiPath,
    driverPath: candidate.driverPath,
    apiSha256: candidate.apiSha256,
    driverSha256: candidate.driverSha256,
  })
}

export function removeNetFilterComponent(): Promise<NetFilterActionReply> {
  return invoke<NetFilterActionReply>('remove_netfilter_component')
}
