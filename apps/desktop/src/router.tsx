import { isTauri } from '@tauri-apps/api/core'
import {
  Navigate,
  Outlet,
  createBrowserHistory,
  createHashHistory,
  createMemoryHistory,
  createRootRoute,
  createRoute,
  createRouter,
  redirect,
  retainSearchParams,
  type RouterHistory,
} from '@tanstack/react-router'
import { DesktopShell } from '@/App'
import { NearbyDevicesView } from '@/components/views/NearbyDevicesView'
import { WelcomeView } from '@/components/views/welcome/WelcomeView'
import { pickWelcomeStep, type WelcomeStepId } from '@/components/views/welcome/steps'
import {
  AboutRoute,
  ConnectionsRoute,
  DiagnosticsRoute,
  DnsRoute,
  HttpRecordsRoute,
  InboundsRoute,
  LogsRoute,
  OverviewRoute,
  ProfilesRoute,
  ProxiesRoute,
  QualityRoute,
  RulesRoute,
  SettingsRoute,
  TopologyRoute,
  UsageRoute,
} from '@/routes/RouteViews'
import {
  DIAGNOSTIC_TOOLS,
  DNS_TABS,
  HTTP_RECORDS_TABS,
  PROFILES_TABS,
  PROXIES_TABS,
  RULES_TABS,
  SETTINGS_TABS,
  TLS_TABS,
  USAGE_TABS,
  parseLegacyTab,
  pickEnum,
  pickString,
  tabToPath,
  validateConnectionsSearch,
  validateLogsSearch,
  validateQualitySearch,
} from '@/lib/tab-routes'
import { remoteAddress } from '@/lib/remote-backends'
import type { TabKey } from '@/types'

let legacyTabHandled = false

const rootRoute = createRootRoute({
  validateSearch: (search: Record<string, unknown>): { mock?: boolean } =>
    import.meta.env.DEV && 'mock' in search && search.mock !== false ? { mock: true } : {},
  search: {
    middlewares: [retainSearchParams(['mock'])],
  },
  component: Outlet,
  notFoundComponent: () => <Navigate to="/" replace />,
})

const workspaceRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: '_workspace',
  component: DesktopShell,
})

const welcomeRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/welcome',
  validateSearch: (search: Record<string, unknown>): { step?: WelcomeStepId } => ({
    step: pickWelcomeStep(search.step),
  }),
  component: WelcomeView,
})

const overviewRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/',
  validateSearch: (search: Record<string, unknown>): { tab?: TabKey } => {
    const tab = parseLegacyTab(search.tab)
    return tab ? { tab } : {}
  },
  beforeLoad: ({ search }) => {
    const legacyTab =
      search.tab ??
      (!legacyTabHandled && typeof window !== 'undefined'
        ? parseLegacyTab(new URLSearchParams(window.location.search).get('tab'))
        : null)
    legacyTabHandled = true
    if (legacyTab && legacyTab !== 'overview') {
      throw redirect({ to: tabToPath(legacyTab), search: {}, replace: true })
    }
  },
  staticData: { tab: 'overview', headerless: true },
  component: OverviewRoute,
})

const connectionsRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/connections',
  validateSearch: validateConnectionsSearch,
  staticData: { tab: 'connections', tabbed: true, viewport: true },
  component: ConnectionsRoute,
})

const httpRecordsRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/http-records',
  validateSearch: (search: Record<string, unknown>): {
    tab?: (typeof HTTP_RECORDS_TABS)[number]
    conn?: string
  } => ({
    tab: pickEnum(search.tab, HTTP_RECORDS_TABS),
    conn: pickString(search.conn),
  }),
  staticData: { tab: 'http-records', tabbed: true, viewport: true },
  component: HttpRecordsRoute,
})

const routesRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/routes',
  validateSearch: (search: Record<string, unknown>): {
    tab?: string
  } => ({
    tab: pickString(search.tab),
  }),
  beforeLoad: ({ search }) => {
    if (search.tab === 'topology') {
      throw redirect({ to: '/topology', replace: true })
    }
    throw redirect({ to: '/', replace: true })
  },
})

const qualityRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/quality',
  validateSearch: validateQualitySearch,
  staticData: { tab: 'quality', tabbed: true },
  component: QualityRoute,
})

const usageRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/usage',
  validateSearch: (search: Record<string, unknown>): {
    tab?: (typeof USAGE_TABS)[number]
  } => ({
    tab: pickEnum(search.tab, USAGE_TABS),
  }),
  staticData: { tab: 'usage', tabbed: true },
  component: UsageRoute,
})

const logsRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/logs',
  validateSearch: (search: Record<string, unknown>) => validateLogsSearch(search, isTauri() && !remoteAddress),
  staticData: { tab: 'logs', tabbed: true, viewport: true },
  component: LogsRoute,
})

const flowsRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/flows',
  beforeLoad: () => {
    throw redirect({ to: '/logs', replace: true })
  },
})

const profilesRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/profiles',
  validateSearch: (search: Record<string, unknown>): {
    tab?: (typeof PROFILES_TABS)[number]
  } => ({
    tab: pickEnum(search.tab, PROFILES_TABS),
  }),
  staticData: { tab: 'profiles', tabbed: true, viewport: true, bleed: true },
  component: ProfilesRoute,
})

const proxiesRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/proxies',
  validateSearch: (search: Record<string, unknown>): {
    tab?: (typeof PROXIES_TABS)[number]
  } => ({
    tab: pickEnum(search.tab, PROXIES_TABS),
  }),
  staticData: { tab: 'proxies', tabbed: true },
  component: ProxiesRoute,
})

const providersRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/providers',
  beforeLoad: () => {
    throw redirect({ to: '/proxies', search: { tab: 'providers' }, replace: true })
  },
})

const inboundsRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/inbounds',
  staticData: { tab: 'inbounds' },
  component: InboundsRoute,
})

const dnsRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/dns',
  validateSearch: (search: Record<string, unknown>): {
    tab?: (typeof DNS_TABS)[number]
  } => ({
    tab: pickEnum(search.tab, DNS_TABS),
  }),
  staticData: { tab: 'dns', tabbed: true },
  component: DnsRoute,
})

const rulesRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/rules',
  validateSearch: (search: Record<string, unknown>): {
    tab?: (typeof RULES_TABS)[number]
    set?: string
    script?: string
  } => ({
    tab: pickEnum(search.tab, RULES_TABS),
    set: pickString(search.set),
    script: pickString(search.script),
  }),
  staticData: { tab: 'rules', tabbed: true },
  component: RulesRoute,
})

const scriptsRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/scripts',
  validateSearch: (search: Record<string, unknown>): { script?: string } => ({
    script: pickString(search.script),
  }),
  beforeLoad: ({ search }) => {
    throw redirect({ to: '/rules', search: { tab: 'scripts', script: search.script }, replace: true })
  },
})

const topologyRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/topology',
  staticData: { tab: 'topology', viewport: true },
  component: TopologyRoute,
})

const settingsRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/settings',
  validateSearch: (search: Record<string, unknown>): {
    tab?: (typeof SETTINGS_TABS)[number]
  } => ({
    tab: pickEnum(search.tab, SETTINGS_TABS),
  }),
  staticData: { tab: 'settings', tabbed: true },
  component: SettingsRoute,
})

const tweakRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/tweak',
  beforeLoad: () => {
    throw redirect({ to: '/settings', search: { tab: 'tweak' }, replace: true })
  },
})

const configRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/config',
  beforeLoad: () => {
    throw redirect({ to: '/profiles', search: { tab: 'json' }, replace: true })
  },
})

const tlsCaptureRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/tls-capture',
  validateSearch: (search: Record<string, unknown>): {
    tab?: (typeof TLS_TABS)[number]
  } => ({
    tab: pickEnum(search.tab, TLS_TABS),
  }),
  beforeLoad: ({ search }) => {
    throw redirect({
      to: '/http-records',
      search: { tab: search.tab === 'certificate' ? 'certificate' : 'settings' },
      replace: true,
    })
  },
})

const diagnosticsRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/diagnostics',
  validateSearch: (search: Record<string, unknown>): {
    tab?: (typeof DIAGNOSTIC_TOOLS)[number]
  } => ({
    tab: pickEnum(search.tab, DIAGNOSTIC_TOOLS),
  }),
  staticData: { tab: 'diagnostics', tabbed: true },
  component: DiagnosticsRoute,
})

const nearbyDevicesRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/nearby-devices',
  staticData: { tab: 'nearby-devices' },
  component: NearbyDevicesView,
})

const aboutRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/about',
  staticData: { tab: 'about' },
  component: AboutRoute,
})

const systemRoute = createRoute({
  getParentRoute: () => workspaceRoute,
  path: '/system',
  beforeLoad: () => {
    throw redirect({ to: '/about', replace: true })
  },
})

const routeTree = rootRoute.addChildren([
  workspaceRoute.addChildren([
    overviewRoute,
    connectionsRoute,
    httpRecordsRoute,
    routesRoute,
    qualityRoute,
    usageRoute,
    logsRoute,
    flowsRoute,
    profilesRoute,
    proxiesRoute,
    providersRoute,
    inboundsRoute,
    dnsRoute,
    rulesRoute,
    scriptsRoute,
    topologyRoute,
    settingsRoute,
    tweakRoute,
    configRoute,
    tlsCaptureRoute,
    diagnosticsRoute,
    nearbyDevicesRoute,
    aboutRoute,
    systemRoute,
    welcomeRoute,
  ]),
])

export function createDesktopRouter(history?: RouterHistory) {
  const resolvedHistory =
    history ??
    (typeof window === 'undefined'
      ? createMemoryHistory()
      : isTauri()
        ? createHashHistory()
        : createBrowserHistory())
  return createRouter({
    routeTree,
    history: resolvedHistory,
    defaultPreload: 'intent',
    // View Transition snapshots can briefly turn translucent windows opaque.
    defaultViewTransition: false,
  })
}

export const router = createDesktopRouter()

declare module '@tanstack/react-router' {
  interface StaticDataRouteOption {
    tab?: TabKey
    tabbed?: boolean
    viewport?: boolean
    bleed?: boolean
    headerless?: boolean
  }

  interface Register {
    router: typeof router
  }
}
