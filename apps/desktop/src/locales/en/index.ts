import backend from './backend.json'
import common from './common.json'
import connections from './connections.json'
import diagnostics from './diagnostics.json'
import dns from './dns.json'
import observability from './observability.json'
import profiles from './profiles.json'
import proxies from './proxies.json'
import rules from './rules.json'
import settings from './settings.json'
import shell from './shell.json'
import tray from './tray.json'
import validation from './validation.json'

export const en = {
  backend,
  common,
  shell,
  tray,
  settings,
  proxies,
  profiles,
  rules,
  dns,
  connections,
  observability,
  diagnostics,
  validation,
} as const

export type LocaleResources = typeof en
export type Namespace = keyof LocaleResources
