import { useEffect, useMemo, useState } from 'react'
import { backend } from '@/lib/backend'
import type { LinkCheckSnapshot } from '@/lib/link-check'
import { mockLinkCheckSnapshot } from '@/lib/mock/mock-connections'
import { computeNodeHealthMap, listUnhealthyNodes, type NodeHealth } from '@/lib/node-health'
import type { QualitySnapshot } from '@/lib/quality'
import type { ConnectionSnapshot, ProxyNode, ProxyStatus } from '@/types'

const POLL_INTERVAL_MS = 10_000

const mockPreview =
  !backend &&
  import.meta.env.DEV &&
  typeof window !== 'undefined' &&
  new URLSearchParams(window.location.search).has('mock')

export interface SharedNodeHealth {
  linkCheck: LinkCheckSnapshot | null
  quality: QualitySnapshot | null
  healthByNode: Map<string, NodeHealth>
  downNodes: NodeHealth[]
}

/**
 * Shared shell-level node health polling: fetches link checks and 24-hour connection quality at low frequency
 * for the sidebar "Proxies" status dot, connection viewer alert banner, and detail drawer to avoid duplicate requests across views.
 */
export function useNodeHealth({
  status,
  proxies,
  snapshot,
  visible,
}: {
  status: ProxyStatus | null
  proxies: ProxyNode[]
  snapshot: ConnectionSnapshot
  visible: boolean
}): SharedNodeHealth {
  const linkChecksSupported = status?.capabilities?.includes('linkChecks') ?? false
  const qualitySupported = status?.capabilities?.includes('qualityStatistics') ?? false

  const [polledLinkCheck, setPolledLinkCheck] = useState<LinkCheckSnapshot | null>(null)
  const [quality, setQuality] = useState<QualitySnapshot | null>(null)

  const mockLinkCheck = useMemo(
    () => (mockPreview ? mockLinkCheckSnapshot(proxies) : null),
    [proxies],
  )
  const linkCheck = mockPreview ? mockLinkCheck : polledLinkCheck

  useEffect(() => {
    if (!backend || !visible || (!linkChecksSupported && !qualitySupported)) return
    let active = true
    let timer: ReturnType<typeof setTimeout> | undefined
    const load = async () => {
      await Promise.all([
        linkChecksSupported
          ? backend!
              .linkCheck({ operation: 'read', hours: 24 })
              .then((value) => {
                if (active) setPolledLinkCheck(value)
              })
              .catch(() => {})
          : Promise.resolve(),
        qualitySupported
          ? backend!
              .quality({ hours: 24, includeBuckets: true })
              .then((value) => {
                if (active) setQuality(value)
              })
              .catch(() => {})
          : Promise.resolve(),
      ])
      if (active) {
        timer = setTimeout(() => {
          void load()
        }, POLL_INTERVAL_MS)
      }
    }
    void load()
    return () => {
      active = false
      if (timer) clearTimeout(timer)
    }
  }, [visible, linkChecksSupported, qualitySupported, status?.revision, status?.enabled])

  const liveConnections = useMemo(
    () => [...snapshot.active, ...snapshot.closed],
    [snapshot.active, snapshot.closed],
  )

  const healthByNode = useMemo(
    () =>
      computeNodeHealthMap({
        proxies,
        linkCheck,
        quality,
        connections: liveConnections,
      }),
    [proxies, linkCheck, quality, liveConnections],
  )

  const downNodes = useMemo(
    () => listUnhealthyNodes(healthByNode, { includeDegraded: false }),
    [healthByNode],
  )

  return { linkCheck, quality, healthByNode, downNodes }
}
