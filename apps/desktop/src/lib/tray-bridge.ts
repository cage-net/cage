import type { GroupType, Settings, TabKey } from '@/types'
import type { LocalProfiles } from './profiles'
import { isReadOnlyProfile } from './profiles'
import { hostCidr, quickCondition, quickRule, rulePatch, ruleSetPatch, type ConnectionCondition } from './connection-config'
import { isAutoGroup, groupMembers, selectedMember } from './proxy-groups'

// Events between the tray panel and the main window. The main window owns configuration; the panel only reads summaries and delegates node switches and navigation to the main window.

export type TrayProfile = {
  id: string
  name: string
  active: boolean
  readOnly?: boolean
}

export type TrayGroup = {
  name: string
  icon?: string
  type?: GroupType
  selected: string | null
  members: string[]
  countries?: Record<string, string>
  automatic?: boolean
  balancing?: boolean
}

export const trayEvents = {
  /** Main window -> panel: proxy group summary. */
  groups: 'tray:groups',
  /** Main window -> panel: local profile list summary. */
  profiles: 'tray:profiles',
  /** Panel -> main window: switch the active profile. */
  switchProfile: 'tray:switch-profile',
  /** Main window -> panel: profile switch result. */
  switchProfileResult: 'tray:switch-profile-result',
  ruleSets: 'tray:rule-sets',
  routing: 'tray:routing',
  changeRouting: 'tray:change-routing',
  routingResult: 'tray:routing-result',
  /** Panel -> main window: request resending config summaries. */
  requestConfig: 'tray:request-config',
  /** Panel -> main window: change the selected member of a proxy group. */
  select: 'tray:select-proxy',
  /** Main window -> panel: selection result, with error reason on failure. */
  selectResult: 'tray:select-result',
  /** Panel -> main window: trigger proxy latency checks. */
  detectLatency: 'tray:detect-latency',
  /** Main window -> panel: live per-node latency check update. */
  latencyProgress: 'tray:latency-progress',
  /** Main window -> panel: latency check completion. */
  latencyResult: 'tray:latency-result',
  /** Panel -> main window: add a routing rule or rule-set condition for an active connection. */
  quickRule: 'tray:quick-rule',
  /** Main window -> panel: quick-rule action result. */
  quickRuleResult: 'tray:quick-rule-result',
  /** Panel -> main window: navigate to the specified page. */
  navigate: 'tray:navigate',
} as const

export type TraySwitchProfile = { id: string }
export type TraySwitchProfileResult = { error: string | null }
export type TraySelect = { group: string; member: string }
export type TraySelectResult = { group: string; error: string | null }
export type TrayDetectLatency = { names?: string[] }
export type TrayLatencyProgress = { name: string; latencyMs: number | null; error: string | null; country?: string | null }
export type TrayLatencyResult = { error: string | null }
export type TrayQuickRuleTarget = { policy: string } | { ruleSet: string }
export type TrayQuickRule = ConnectionCondition & { suffix?: boolean } & TrayQuickRuleTarget
export type TrayQuickRuleResult = { error: string | null; message?: string }
export type TrayNavigate = { tab: TabKey }

export function trayQuickRulePatch(settings: Settings, request: TrayQuickRule, netfilter: boolean): Partial<Settings> {
  const value = request.kind === 'ip' ? hostCidr(request.value) ?? request.value : request.value
  const suffix = request.kind === 'domain' && (request.suffix ?? true)
  if ('ruleSet' in request) {
    return ruleSetPatch(settings, request.ruleSet, quickCondition(request, value, suffix))
  }
  return rulePatch(settings, quickRule(request, value, request.policy, suffix), netfilter)
}

export function trayProfiles(profiles?: LocalProfiles): TrayProfile[] {
  if (!profiles) return []
  return profiles.profiles.map((profile) => ({
    id: profile.id,
    name: profile.name,
    active: profile.id === profiles.activeProfileId,
    ...(isReadOnlyProfile(profile) ? { readOnly: true } : {}),
  }))
}

export function trayGroups(settings: Settings): TrayGroup[] {
  return (settings.proxyGroups ?? []).map((group) => {
    const members = groupMembers(group, settings.proxies)
    const countries = Object.fromEntries(members.flatMap((proxy) => proxy.country ? [[proxy.name, proxy.country]] : []))
    return {
      name: group.name,
      ...(group.icon === undefined ? {} : { icon: group.icon }),
      type: group.type ?? 'select',
      automatic: isAutoGroup(group),
      balancing: group.type === 'load-balance',
      selected: isAutoGroup(group) ? null : selectedMember(group, settings.proxies)?.name ?? null,
      members: members.map((proxy) => proxy.name),
      ...(Object.keys(countries).length ? { countries } : {}),
    }
  })
}
