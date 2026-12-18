import type { DnsExitMapModel, DnsExitResolver } from './dns-exit-map'
import { i18n } from './i18n'
import type { DnsExitReport } from './network-diagnostics'

export type DnsExitBadgeTone = 'running' | 'ok' | 'info' | 'warn' | 'fail' | 'neutral'

export type DnsExitStep = {
  key: 'create' | 'resolve' | 'collect'
  label: string
  detail: string
  status: 'done' | 'active' | 'pending'
}

export type DnsExitResolverBar = {
  index: number
  resolver: DnsExitResolver
  countryCode: string | null
  sharePercent: number
  barPercent: number
  isObserver: boolean
}

export type DnsExitVisualModel = {
  running: boolean
  headline: string
  subtitle: string
  badgeText: string
  badgeTone: DnsExitBadgeTone
  progressPercent: number
  steps: DnsExitStep[]
  primaryCount: number
  observerCount: number
  regionCount: number
  ecsCount: number
  totalHits: number
  resolverBars: DnsExitResolverBar[]
}

export function computeDnsExitModel(
  report: DnsExitReport,
  map: DnsExitMapModel,
  running: boolean,
  stage?: string,
): DnsExitVisualModel {
  const scopeLabel = report.scope === 'cage' ? 'Cage DNS' : i18n.t('dns:exit.systemResolver')
  const expected = Math.max(report.expectedQueries, 0)
  const sent = report.queries.length
  const observed = report.observedQueries

  const createDone = Boolean(report.testId) || (stage !== 'dnsLeakCreating' && (sent > 0 || !running))
  const resolveDone = !running || stage === 'dnsLeakCollecting' || stage === 'finished' || (expected > 0 && sent >= expected)
  const collectDone = !running || stage === 'finished' || (expected > 0 && observed >= expected)

  const steps: DnsExitStep[] = [
    {
      key: 'create',
      label: i18n.t('dns:exit.stepCreate'),
      detail: report.provider,
      status: createDone ? 'done' : running ? 'active' : 'pending',
    },
    {
      key: 'resolve',
      label: i18n.t('dns:exit.stepResolve'),
      detail: expected > 0 ? `${sent} / ${expected}` : i18n.t('dns:exit.queryCount', { count: sent }),
      status: resolveDone && createDone ? 'done' : createDone && running ? 'active' : 'pending',
    },
    {
      key: 'collect',
      label: i18n.t('dns:exit.stepCollect'),
      detail: expected > 0 ? `${observed} / ${expected}` : i18n.t('dns:exit.queryCount', { count: observed }),
      status: collectDone && createDone ? 'done' : resolveDone && running ? 'active' : 'pending',
    },
  ]

  let progressPercent = 100
  if (running) {
    if (!createDone) {
      progressPercent = 15
    } else if (expected > 0) {
      const qRatio = Math.min(1, sent / expected)
      const oRatio = Math.min(1, observed / expected)
      progressPercent = Math.round(20 + qRatio * 40 + oRatio * 40)
    } else {
      progressPercent = stage === 'dnsLeakCollecting' ? 75 : 45
    }
  }

  const primaryCount = report.resolvers.filter((r) => r.role === 'resolver').length
  const observerCount = report.resolvers.filter((r) => r.role === 'observer').length
  const ecsCount = report.resolvers.filter((r) => Boolean(r.ecs)).length
  const regionCount = map.regions.length
  const totalHits = report.resolvers.reduce((sum, r) => sum + r.count, 0)
  const maxHits = Math.max(1, ...report.resolvers.map((r) => r.count))

  const resolverBars: DnsExitResolverBar[] = report.resolvers.map((resolver, index) => ({
    index,
    resolver,
    countryCode: map.resolverCountries[index] ?? null,
    sharePercent: totalHits > 0 ? (resolver.count / totalHits) * 100 : 0,
    barPercent: Math.max(4, (resolver.count / maxHits) * 100),
    isObserver: resolver.role === 'observer',
  }))

  let headline = i18n.t('dns:exit.waitingHeadline')
  let subtitle = i18n.t('dns:exit.defaultSubtitle', { scope: scopeLabel, provider: report.provider })
  let badgeText = i18n.t('dns:exit.badgeCompleted')
  let badgeTone: DnsExitBadgeTone = 'neutral'

  if (running) {
    headline = i18n.t(
      stage === 'dnsLeakCreating'
        ? 'dns:exit.creatingHeadline'
        : stage === 'dnsLeakResolving'
          ? 'dns:exit.resolvingHeadline'
          : 'dns:exit.collectingHeadline',
    )
    badgeText = i18n.t('dns:exit.badgeTesting')
    badgeTone = 'running'
    if (report.resolvers.length > 0) {
      subtitle = i18n.t('dns:exit.runningSubtitle', {
        scope: scopeLabel,
        exits: i18n.t('dns:exit.exitCount', { count: report.resolvers.length }),
        regions: i18n.t('dns:exit.regionCount', { count: regionCount }),
      })
    }
  } else if (report.resolvers.length === 0) {
    headline = i18n.t('dns:exit.noExitsHeadline')
    badgeText = i18n.t(report.issue === 'serviceUnavailable' || report.issue === 'rateLimited' ? 'dns:exit.badgeServiceLimited' : 'dns:exit.badgeNoResults')
    badgeTone = report.issue ? 'warn' : 'neutral'
  } else {
    const shownCount = primaryCount > 0 ? primaryCount : report.resolvers.length
    headline = i18n.t('dns:exit.observedHeadline', { count: shownCount })
    const parts = [
      scopeLabel,
      regionCount > 0 ? i18n.t('dns:exit.regionCount', { count: regionCount }) : null,
      observerCount > 0 ? i18n.t('dns:exit.observerCount', { count: observerCount }) : null,
      ecsCount > 0 ? i18n.t('dns:exit.ecsCount', { count: ecsCount }) : null,
    ].filter(Boolean)
    subtitle = parts.join(' · ')

    if (ecsCount > 0) {
      badgeText = i18n.t('dns:exit.badgeEcs')
      badgeTone = 'warn'
    } else if (regionCount > 1) {
      badgeText = i18n.t('dns:exit.badgeMultiRegion', { count: regionCount })
      badgeTone = 'info'
    } else {
      badgeText = i18n.t('dns:exit.badgeSingleRegion')
      badgeTone = 'ok'
    }
  }

  return {
    running,
    headline,
    subtitle,
    badgeText,
    badgeTone,
    progressPercent,
    steps,
    primaryCount,
    observerCount,
    regionCount,
    ecsCount,
    totalHits,
    resolverBars,
  }
}
