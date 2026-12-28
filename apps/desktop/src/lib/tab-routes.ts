import type { DiagnosticTool } from '@/lib/network-diagnostics'
import type { TabKey } from '@/types'

export const TAB_PATHS = {
  overview: '/',
  connections: '/connections',
  'http-records': '/http-records',
  routes: '/routes',
  quality: '/quality',
  usage: '/usage',
  logs: '/logs',
  flows: '/logs',
  profiles: '/profiles',
  proxies: '/proxies',
  providers: '/providers',
  inbounds: '/inbounds',
  dns: '/dns',
  scripts: '/scripts',
  rules: '/rules',
  topology: '/topology',
  settings: '/settings',
  'nearby-devices': '/nearby-devices',
  tweak: '/tweak',
  config: '/config',
  'tls-capture': '/tls-capture',
  diagnostics: '/diagnostics',
  system: '/system',
  about: '/about',
} as const satisfies Record<TabKey, string>

export type AppPath = (typeof TAB_PATHS)[TabKey]

export const CONNECTIONS_TABS = ['connections', 'dns'] as const
export const HTTP_RECORDS_TABS = ['records', 'settings', 'certificate'] as const
export const QUALITY_TABS = ['proxy', 'dns', 'links'] as const
export const USAGE_TABS = ['overview', 'applications', 'outbounds', 'regions'] as const
export const LOGS_TABS = ['connections', 'events', 'runtime'] as const
export const PROFILES_TABS = ['list', 'json'] as const
export const PROXIES_TABS = ['proxies', 'groups', 'providers', 'endpoints'] as const
export const DNS_TABS = ['common', 'global', 'rule', 'direct'] as const
export const RULES_TABS = ['classifier', 'rules', 'ruleSets', 'scripts', 'statistics'] as const
export const SETTINGS_TABS = ['general', 'network', 'tweak', 'advanced', 'data'] as const
export const TLS_TABS = ['settings', 'certificate'] as const
export const DIAGNOSTIC_TOOLS: readonly DiagnosticTool[] = [
  'iperf3',
  'traceroute',
  'ping',
  'pathMtu',
  'dns',
  'tcp',
  'http',
  'stun',
  'nat',
  'dnsLeak',
  'egress',
  'ech',
]

export function tabToPath(tab: TabKey): AppPath {
  return TAB_PATHS[tab] ?? '/'
}

export function parseLegacyTab(value: unknown): TabKey | null {
  if (typeof value !== 'string') return null
  return value in TAB_PATHS ? (value as TabKey) : null
}

export function pickEnum<T extends string>(value: unknown, allowed: readonly T[]): T | undefined {
  return typeof value === 'string' && (allowed as readonly string[]).includes(value)
    ? (value as T)
    : undefined
}

export function pickString(value: unknown): string | undefined {
  return typeof value === 'string' && value.length > 0 ? value : undefined
}

export function validateConnectionsSearch(search: Record<string, unknown>): {
  tab?: (typeof CONNECTIONS_TABS)[number]
  app?: string
} {
  return {
    tab: pickEnum(search.tab, CONNECTIONS_TABS),
    app: pickString(search.app),
  }
}

export function validateQualitySearch(search: Record<string, unknown>): {
  tab?: (typeof QUALITY_TABS)[number]
  focus?: string
} {
  return {
    tab: pickEnum(search.tab, QUALITY_TABS),
    focus: pickString(search.focus),
  }
}

export function validateLogsSearch(
  search: Record<string, unknown>,
  allowRuntime: boolean,
): { tab?: (typeof LOGS_TABS)[number] } {
  const tab = pickEnum(search.tab, LOGS_TABS)
  return {
    tab: tab === 'runtime' && !allowRuntime ? undefined : tab,
  }
}
