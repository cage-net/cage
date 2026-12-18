import type { Connection, ConnectionSnapshot } from '@/types'
import { activeLocale } from './i18n'

export interface ConnectionApp {
  key: string
  name: string
  identifier: string
  path: string
  activeCount: number
}

export const connectionAppKey = (conn: Connection) =>
  conn.appIdentifier || conn.appPath || conn.appName

// Sort by name so the list does not jump as connection counts change.
export function groupConnectionApps(snapshot: ConnectionSnapshot): ConnectionApp[] {
  const apps = new Map<string, ConnectionApp>()
  const add = (conn: Connection, active: boolean) => {
    const key = connectionAppKey(conn)
    let app = apps.get(key)
    if (!app) {
      app = { key, name: conn.appName, identifier: conn.appIdentifier, path: conn.appPath, activeCount: 0 }
      apps.set(key, app)
    }
    if (active) app.activeCount += 1
  }
  for (const conn of snapshot.active) add(conn, true)
  for (const conn of snapshot.closed) add(conn, false)
  const locale = activeLocale()
  return [...apps.values()].sort((a, b) =>
    (a.name || '\uffff').localeCompare(b.name || '\uffff', locale) || a.key.localeCompare(b.key))
}
