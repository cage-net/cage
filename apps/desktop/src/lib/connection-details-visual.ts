import type { Connection, LinkFeedback, RouteKind } from '@/types'
import { connectionRouteKind } from './connection-route'
import { normalizeNodeLabel } from './countries'
import { i18n } from './i18n'
import { linkFeedback } from './link-feedback'

export type TrafficSplit = {
  totalBytes: number
  uploadPercent: number
  downloadPercent: number
  hasTraffic: boolean
}

export type ProcessLineageNode = {
  name: string
  fullPath?: string
  current: boolean
}

export type ProcessLineage = {
  nodes: ProcessLineageNode[]
  hasAncestors: boolean
}

export type OutboundHop = {
  name: string
  protocol: string | null
  isFinal: boolean
}

export type ConnectionJourney = {
  routeKind: RouteKind
  routeLabel: string
  routeTone: 'ok' | 'brand' | 'fail' | 'neutral'
  matchedRule: string | null
  policyName: string | null
  policySelected: string | null
  outbounds: OutboundHop[]
  tags: { key: string; value: boolean | string; display: string }[]
  traceIncomplete: boolean
  traceMissing: boolean
}

export type LinkRailStatus = 'ok' | 'active' | 'fail' | 'pending' | 'skipped'

export type LinkRailModel = {
  carrier: string
  clientNode: { label: string; status: LinkRailStatus }
  clientToServer: { status: LinkRailStatus; label: string; error: string | null }
  serverNode: { label: string; subtitle: string; status: LinkRailStatus }
  serverToTarget: { status: LinkRailStatus; label: string; error: string | null }
  targetNode: { label: string; status: LinkRailStatus }
  failedSegment: 'clientServer' | 'serverTarget' | null
}

/** Computes upload/download byte bar percentages; preserves at least 2% width on each side when both have traffic. */
export function computeTrafficSplit(uploadBytes: number, downloadBytes: number): TrafficSplit {
  const up = Math.max(0, uploadBytes)
  const down = Math.max(0, downloadBytes)
  const totalBytes = up + down
  if (totalBytes <= 0) {
    return { totalBytes: 0, uploadPercent: 0, downloadPercent: 0, hasTraffic: false }
  }
  if (up === 0) {
    return { totalBytes, uploadPercent: 0, downloadPercent: 100, hasTraffic: true }
  }
  if (down === 0) {
    return { totalBytes, uploadPercent: 100, downloadPercent: 0, hasTraffic: true }
  }
  const rawUp = (up / totalBytes) * 100
  const uploadPercent = Math.min(98, Math.max(2, rawUp))
  return {
    totalBytes,
    uploadPercent,
    downloadPercent: 100 - uploadPercent,
    hasTraffic: true,
  }
}

export function basenameOfPath(path: string): string {
  const trimmed = path.trim().replace(/[\\/]+$/, '')
  if (!trimmed) return path
  const slash = Math.max(trimmed.lastIndexOf('/'), trimmed.lastIndexOf('\\'))
  return slash >= 0 ? trimmed.slice(slash + 1) : trimmed
}

/** Converts `appAncestors` (nearest-to-farthest) into a farthest-to-nearest call chain including the current process. */
export function computeProcessLineage(
  connection: Pick<Connection, 'appAncestors' | 'appPath' | 'appName'>,
  executableName?: string | null,
): ProcessLineage {
  const ancestors = (connection.appAncestors ?? []).filter(Boolean)
  const currentPath = connection.appPath || undefined
  const currentName = executableName || (currentPath ? basenameOfPath(currentPath) : connection.appName)

  const nodes: ProcessLineageNode[] = [...ancestors]
    .reverse()
    .map((fullPath) => ({
      name: basenameOfPath(fullPath),
      fullPath,
      current: false,
    }))

  if (currentName) {
    const last = nodes.at(-1)
    if (last && currentPath && last.fullPath === currentPath) {
      last.current = true
    } else {
      nodes.push({
        name: currentName,
        fullPath: currentPath,
        current: true,
      })
    }
  }

  return {
    nodes,
    hasAncestors: ancestors.length > 0,
  }
}

/** Builds the routing path model in actual forwarding order (upstream hops -> final exit outbound). */
export function computeConnectionJourney(connection: Connection): ConnectionJourney {
  const trace = connection.routeTrace
  const routeKind = connectionRouteKind(connection)
  const routeLabel = normalizeNodeLabel(connection.route).name

  const routeTone: ConnectionJourney['routeTone'] =
    routeKind === 'proxy'
      ? 'brand'
      : routeKind === 'direct' || routeKind === 'pass'
        ? 'ok'
        : routeKind === 'blocked'
          ? 'fail'
          : 'neutral'

  const outbounds: OutboundHop[] = []
  if (trace && trace.outbounds.length > 0) {
    // routeTrace.outbounds[0] is the final exit outbound, followed by upstream dependencies; reversing matches actual packet traversal order.
    const reversed = [...trace.outbounds].reverse()
    reversed.forEach((hop, idx) => {
      outbounds.push({
        name: normalizeNodeLabel(hop.name).name,
        protocol: hop.protocol || null,
        isFinal: idx === reversed.length - 1,
      })
    })
  } else if (connection.outboundName) {
    outbounds.push({
      name: normalizeNodeLabel(connection.outboundName).name,
      protocol: null,
      isFinal: true,
    })
  }

  const tags = Object.entries(connection.tags ?? {}).map(([key, value]) => ({
    key,
    value,
    display: value === true ? key : `${key}=${typeof value === 'string' ? value : JSON.stringify(value)}`,
  }))

  return {
    routeKind,
    routeLabel,
    routeTone,
    matchedRule: connection.matchedRule || null,
    policyName: trace?.policy?.name ?? null,
    policySelected: trace?.policy?.selected ? normalizeNodeLabel(trace.policy.selected).name : null,
    outbounds,
    tags,
    traceIncomplete: Boolean(trace && !trace.complete),
    traceMissing: !trace && routeKind !== 'pending',
  }
}

/** Maps `timing.link` into a 3-node, 2-segment end-to-end link rail to pinpoint failing segments directly. */
export function computeLinkRail(
  link: LinkFeedback | undefined,
  outboundLabel?: string,
): LinkRailModel | null {
  if (!link) return null
  const fb = linkFeedback(link)

  const csStatus: LinkRailStatus =
    link.clientServer === 'connected'
      ? 'ok'
      : link.clientServer === 'failed'
        ? 'fail'
        : 'active'

  const serverStatus: LinkRailStatus =
    csStatus === 'fail'
      ? 'skipped'
      : link.requestAccepted
        ? 'ok'
        : csStatus === 'ok'
          ? 'pending'
          : 'active'

  const serverTargetFailed = link.serverTarget === 'failed' || Boolean(link.targetError)
  const serverTargetOk = ['replied', 'sent', 'connected', 'associated'].includes(link.serverTarget)

  const stStatus: LinkRailStatus =
    csStatus === 'fail'
      ? 'skipped'
      : serverTargetFailed
        ? 'fail'
        : serverTargetOk
          ? 'ok'
          : 'pending'

  const targetStatus: LinkRailStatus =
    csStatus === 'fail'
      ? 'skipped'
      : serverTargetFailed
        ? 'fail'
        : serverTargetOk
          ? 'ok'
          : 'pending'

  const failedSegment: LinkRailModel['failedSegment'] =
    csStatus === 'fail' || link.transportError
      ? 'clientServer'
      : serverTargetFailed
        ? 'serverTarget'
        : null

  return {
    carrier: link.carrier,
    clientNode: { label: i18n.t('common:labels.thisDevice'), status: 'ok' },
    clientToServer: {
      status: csStatus,
      label: i18n.t(csStatus === 'ok' ? 'connections:linkRail.connected' : csStatus === 'fail' ? 'connections:linkRail.failed' : 'connections:linkRail.connecting'),
      error: fb.transportError ?? null,
    },
    serverNode: {
      label: outboundLabel ? normalizeNodeLabel(outboundLabel).name : i18n.t('connections:linkRail.proxyNode'),
      subtitle: i18n.t(csStatus === 'fail' ? 'connections:linkRail.notReached' : link.requestAccepted ? 'connections:linkRail.accepted' : 'connections:linkRail.pending'),
      status: serverStatus,
    },
    serverToTarget: {
      status: stStatus,
      label: fb.serverTarget,
      error: fb.targetError ?? null,
    },
    targetNode: {
      label: i18n.t('connections:linkRail.target'),
      status: targetStatus,
    },
    failedSegment,
  }
}
