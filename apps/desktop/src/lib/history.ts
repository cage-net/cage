import type { Connection, RouteKind } from '@/types'

export type HistoryQuery = {
  before?: number
  limit?: number
  since?: number
  until?: number
  application?: string
  proxyId?: string
  revision?: string
  transport?: string
  status?: string
  failed?: boolean
  route?: string
  routeKind?: RouteKind
  search?: string
}
export type HistoryRequest =
  | { kind: 'list'; query: HistoryQuery }
  | { kind: 'detail'; instanceId: string; id: string }
  | { kind: 'settings'; enabled?: boolean }
  | { kind: 'clear' }
export type HistoryPage = {
  enabled: boolean
  storageError: string | null
  dropped: number
  evicted: number
  persistedAt: number | null
  availableSince: number | null
  interrupted: boolean
  items: Connection[]
  next: number | null
  detail: Connection | null
}

/** Uses the same instance-scoped ID format as live connections; the original ID is still used for history detail queries. */
export function historyConnection(item: Connection): Connection {
  return { ...item, id: `${item.instanceId}/${item.id}`, capabilities: { ...item.capabilities, canClose: false } }
}
