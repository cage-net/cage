import { invoke } from '@tauri-apps/api/core'
import type { ProxyStatus } from '@/types'
import type { ConfigDocument } from '@/lib/config-v1.generated'
import { i18n } from './i18n'

export type SyncTarget =
  | { provider: 'gist'; gistId: string }
  | { provider: 'webDav'; fileUrl: string }
  | { provider: 'objectStorage'; endpoint: string; bucket: string; key: string; region: string }

export interface LocalProfile {
  id: string
  name: string
  revision: number
  config: ConfigDocument
  sync?: {
    target: SyncTarget
    access: { mode: 'readWrite' | 'readOnly'; pendingUploadRevision?: number }
    baseline?: { localRevision: number; remoteRevision: string }
  }
}

export interface LocalProfiles {
  activeProfileId?: string
  profiles: LocalProfile[]
}

type ProfileId = { id: string }
type ProfileVersion = ProfileId & { expected: number }
type RemoteVersion = { target: SyncTarget; remoteRevision: string; writable: boolean }
export type ProfileCommand =
  | { operation: 'create'; name: string; config: ConfigDocument; activate?: boolean }
  | ({ operation: 'duplicate'; name: string; activate?: boolean } & ProfileId)
  | ({ operation: 'rename'; name: string } & ProfileId)
  | ({ operation: 'delete' | 'unbind' } & ProfileId)
  | ({ operation: 'activate' } & ProfileVersion)
  | ({ operation: 'bindRemote' } & ProfileVersion & RemoteVersion)
  | ({ operation: 'acceptRemote'; config: ConfigDocument; baseline?: NonNullable<LocalProfile['sync']>['baseline'] } & ProfileVersion & RemoteVersion)
  | ({ operation: 'acknowledgeUpload'; uploaded: number; baseline?: NonNullable<LocalProfile['sync']>['baseline'] } & ProfileId & RemoteVersion)

type SaveProfile = { operation: 'save'; config: ConfigDocument } & ProfileVersion
export type ProfileEdit = ProfileCommand | SaveProfile
type ProfileUpdate = { profiles: LocalProfiles; status: ProxyStatus | null }

export async function readProfiles(legacy?: ConfigDocument): Promise<LocalProfiles> {
  const result = await invoke<ProfileUpdate>('profile_command', { request: { operation: 'list', legacy } })
  return result.profiles
}

export async function recordRuntimeConfig(profile: LocalProfile, config: ConfigDocument, status: ProxyStatus): Promise<LocalProfiles> {
  const result = await invoke<ProfileUpdate>('profile_command', { request: {
    operation: 'recordRuntime', id: profile.id, expected: profile.revision, config,
    revision: status.revision, instanceId: status.instanceId,
  } })
  return result.profiles
}

export function editProfile(command: ProfileEdit, activeId?: string, status?: ProxyStatus): Promise<ProfileUpdate> {
  const observation = { activeId, revision: status?.revision, instanceId: status?.instanceId }
  return invoke('profile_command', { request: { operation: 'edit', command, observation } })
}

export function activeProfile(profiles: LocalProfiles | undefined): LocalProfile | undefined {
  return profiles?.profiles.find((profile) => profile.id === profiles.activeProfileId)
}

export function isReadOnlyProfile(profile: LocalProfile | undefined): boolean {
  return profile?.sync?.access.mode === 'readOnly'
}

export function nextCopyProfileName(baseName: string, existing: LocalProfile[], suffix?: string): string {
  const resolvedSuffix = suffix === undefined ? i18n.t('profiles:copySuffix') : suffix
  const names = new Set(existing.map((profile) => profile.name.trim()))
  const first = `${baseName} ${resolvedSuffix}`.trim()
  if (!names.has(first)) return first
  for (let i = 2; i < 100; i++) {
    const candidate = `${first} ${i}`
    if (!names.has(candidate)) return candidate
  }
  return `${first} ${Date.now()}`
}

export async function readProfileFile(file: File, current: ConfigDocument, supportsShare: boolean) {
  const name = file.name.replace(/\.(json|cageprofile)$/i, '').trim() || i18n.t('profiles:importedDefaultName')
  if (supportsShare && file.name.toLowerCase().endsWith('.cageprofile')) {
    if (file.size > 2 * 1024 * 1024 + 1024) throw new Error(i18n.t('profiles:errors.packageTooLarge'))
    const config = await invoke<ConfigDocument>('decode_profile_share', { file: await file.text(), current })
    return { name, config }
  }
  const config: unknown = JSON.parse(await file.text())
  if (typeof config !== 'object' || config === null || Array.isArray(config)) {
    throw new Error(i18n.t('profiles:errors.configMustBeJsonObject'))
  }
  return { name, config: config as ConfigDocument }
}

export type SyncCredentials = { token: string; password: string; username?: string; sessionToken?: string }
export type SyncSetup = SyncCredentials & { address: string; target?: SyncTarget }
export type SyncIntent = 'automatic' | 'upload' | 'download'
export type SyncConflict = { operation: 'conflict'; config: ConfigDocument } & RemoteVersion
type SyncResult =
  | { operation: 'unchanged' }
  | ({ operation: 'uploaded' } & RemoteVersion)
  | SyncConflict
  | ({ operation: 'downloaded'; config: ConfigDocument } & RemoteVersion)

export function profileCredentials(id: string, save?: SyncCredentials): Promise<SyncCredentials | null> {
  return invoke('profile_credentials', { id, save })
}

export function transferProfile(profile: LocalProfile, setup: SyncSetup, intent: SyncIntent, confirmedRemoteRevision?: string): Promise<SyncResult> {
  return invoke('profile_sync', {
    credentials: setup,
    timestamp: new Date().toISOString(),
    request: {
      intent,
      address: setup.address.trim(),
      target: profile.sync?.target ?? setup.target,
      username: setup.username,
      sessionToken: setup.sessionToken,
      baseline: profile.sync?.baseline?.remoteRevision,
      confirmedRemoteRevision,
      pending: profile.sync?.access.pendingUploadRevision !== undefined,
      local: profile.config,
    },
  })
}
