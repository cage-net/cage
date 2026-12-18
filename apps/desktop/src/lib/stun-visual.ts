import type { DiagnosticSnapshot, NatBehavior, StunProbe, StunReport } from './network-diagnostics'
import { i18n } from './i18n'
import { formatMsCompact, niceMsCeiling } from './ping-visual'

const dt = (key: string, options?: Record<string, unknown>) =>
  i18n.t(`diagnostics:${key}` as never, options as never) as unknown as string

export type StunBadgeTone = 'running' | 'ok' | 'info' | 'warn' | 'fail' | 'neutral'
export type StunNatType = NonNullable<StunReport['natType']>

export type SplitAddress = {
  raw: string
  host: string
  port: string | null
}

export type TranslationRelation = 'direct' | 'portPreserved' | 'portRewritten' | 'unknown'

export type NatMatrixCell = {
  mapping: NatBehavior
  filtering: NatBehavior
  natType: Exclude<StunNatType, 'noNat'>
  label: string
  shortLabel: string
  tone: 'ok' | 'info' | 'warn' | 'fail'
  active: boolean
  rowMatched: boolean
  colMatched: boolean
}

export type NatProbeTone = 'ok' | 'blocked' | 'warn' | 'fail'

export type NatProbeItem = {
  index: number
  probe: StunProbe
  stepLabel: string
  group: 'binding' | 'filtering' | 'mapping'
  tone: NatProbeTone
  statusLabel: string
  mappingMatch: 'same' | 'changed' | null
}

export type NatProbeGroup = {
  id: 'binding' | 'filtering' | 'mapping'
  title: string
  description: string
  active: boolean
  items: NatProbeItem[]
}

export type StunAttemptSlot = {
  sequence: number
  probeIndex: number | null
  probe: StunProbe | null
  status: 'ok' | 'drifted' | 'fail' | 'probing' | 'pending'
  elapsedMs: number | null
  widthPercent: number
  mapped: SplitAddress | null
  statusLabel: string
}

export type StunVisualModel = {
  nat: boolean
  running: boolean
  earlyError: string | null
  server: string
  local: SplitAddress | null
  mapped: SplitAddress | null
  other: SplitAddress | null
  translation: TranslationRelation
  translationLabel: string
  headline: string
  headlineMs: number | null
  subtitle: string | null
  badgeText: string
  badgeTone: StunBadgeTone
  issueText: string | null
  support: StunReport['support']
  supportLabel: string
  mapping: NatBehavior | null
  filtering: NatBehavior | null
  natType: StunNatType | null
  scanningAxis: 'binding' | 'filtering' | 'mapping' | null
  matrixRows: {
    behavior: NatBehavior
    label: string
    shortLabel: string
    matched: boolean
    cells: NatMatrixCell[]
  }[]
  matrixCols: {
    behavior: NatBehavior
    label: string
    shortLabel: string
    matched: boolean
  }[]
  natGroups: NatProbeGroup[]
  // STUN binding mode fields
  stunAvgMs: number | null
  stunMinMs: number | null
  stunMaxMs: number | null
  stunSucceeded: number
  stunAttempted: number
  stunTotalSlots: number
  stunConsistent: boolean | null
  stunUniqueMapped: number
  stunAxisMaxMs: number
  stunAvgPercent: number | null
  stunTicks: { ms: number; label: string; percent: number }[]
  stunSlots: StunAttemptSlot[]
}

export const NAT_BEHAVIOR_ORDER: readonly NatBehavior[] = [
  'endpointIndependent',
  'addressDependent',
  'addressAndPortDependent',
]

export function natBehaviorLabel(behavior: NatBehavior): { label: string; shortLabel: string } {
  return {
    label: dt(`stun.behavior.${behavior}.label`),
    shortLabel: dt(`stun.behavior.${behavior}.short`),
  }
}

const NAT_TYPE_TONES: Record<StunNatType, StunBadgeTone> = {
  noNat: 'ok',
  fullCone: 'ok',
  restrictedCone: 'info',
  portRestrictedCone: 'warn',
  symmetric: 'fail',
}

export function natTypeMeta(natType: StunNatType): { title: string; badge: string; tone: StunBadgeTone; hint: string } {
  return {
    title: dt(`stun.natType.${natType}.title`),
    badge: dt(`stun.natType.${natType}.badge`),
    tone: NAT_TYPE_TONES[natType],
    hint: dt(`stun.natType.${natType}.hint`),
  }
}

export function stunStepLabel(step: StunProbe['step']): string {
  return dt(`stun.steps.${step}`)
}

export function stunOutcomeLabel(outcome: StunProbe['outcome']): string {
  return dt(`stun.outcomes.${outcome}`)
}

export function stunIssueMessage(issue: NonNullable<StunReport['issue']>): string {
  return dt(`stun.issues.${issue}`)
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value))
}

/** Splits `IP:Port` or `[IPv6]:Port` so port changes can be highlighted separately. */
export function splitSocketAddress(raw: string | null | undefined): SplitAddress | null {
  if (!raw) return null
  const trimmed = raw.trim()
  if (!trimmed) return null
  if (trimmed.startsWith('[')) {
    const close = trimmed.indexOf(']')
    if (close !== -1) {
      const host = trimmed.slice(1, close)
      const rest = trimmed.slice(close + 1)
      return { raw: trimmed, host, port: rest.startsWith(':') ? rest.slice(1) : null }
    }
  }
  const lastColon = trimmed.lastIndexOf(':')
  const firstColon = trimmed.indexOf(':')
  if (lastColon > 0 && lastColon === firstColon) {
    return {
      raw: trimmed,
      host: trimmed.slice(0, lastColon),
      port: trimmed.slice(lastColon + 1) || null,
    }
  }
  return { raw: trimmed, host: trimmed, port: null }
}

function classifyMatrixCell(
  mapping: NatBehavior,
  filtering: NatBehavior,
): { natType: Exclude<StunNatType, 'noNat'>; label: string; shortLabel: string; tone: NatMatrixCell['tone'] } {
  if (mapping === 'endpointIndependent') {
    if (filtering === 'endpointIndependent') {
      return { natType: 'fullCone', label: dt('stun.matrixCell.fullCone.label'), shortLabel: dt('stun.matrixCell.fullCone.short'), tone: 'ok' }
    }
    if (filtering === 'addressDependent') {
      return { natType: 'restrictedCone', label: dt('stun.matrixCell.restrictedCone.label'), shortLabel: dt('stun.matrixCell.restrictedCone.short'), tone: 'info' }
    }
    return { natType: 'portRestrictedCone', label: dt('stun.matrixCell.portRestrictedCone.label'), shortLabel: dt('stun.matrixCell.portRestrictedCone.short'), tone: 'warn' }
  }
  return { natType: 'symmetric', label: dt('stun.matrixCell.symmetric.label'), shortLabel: dt('stun.matrixCell.symmetric.short'), tone: 'fail' }
}

function probeGroup(step: StunProbe['step']): 'binding' | 'filtering' | 'mapping' {
  switch (step) {
    case 'binding':
    case 'bindingControl':
      return 'binding'
    case 'changeIpAndPort':
    case 'changePort':
    case 'verifyChangeIpAndPort':
    case 'verifyChangePort':
      return 'filtering'
    case 'mappingAlternateIp':
    case 'mappingAlternatePort':
    case 'mappingPrimaryAlternatePort':
      return 'mapping'
  }
}

function describeNatProbe(
  probe: StunProbe,
  baselineMapped: string | null,
): { tone: NatProbeTone; statusLabel: string; mappingMatch: 'same' | 'changed' | null } {
  const group = probeGroup(probe.step)
  const formatOutcome = (outcome: StunProbe['outcome'], code: number | null) =>
    code !== null ? dt('stun.outcomeWithCode', { label: stunOutcomeLabel(outcome), code }) : stunOutcomeLabel(outcome)
  if (probe.step === 'changeIpAndPort' || probe.step === 'changePort') {
    if (probe.outcome === 'success') {
      return { tone: 'ok', statusLabel: dt('stun.probeStatus.natAllowed'), mappingMatch: null }
    }
    if (probe.outcome === 'timeout') {
      return { tone: 'blocked', statusLabel: dt('stun.probeStatus.natBlocked'), mappingMatch: null }
    }
    return {
      tone: 'fail',
      statusLabel: formatOutcome(probe.outcome, probe.errorCode),
      mappingMatch: null,
    }
  }
  if (probe.step === 'verifyChangeIpAndPort' || probe.step === 'verifyChangePort') {
    if (probe.outcome === 'success') {
      return { tone: 'ok', statusLabel: dt('stun.probeStatus.verifyPassed'), mappingMatch: null }
    }
    return {
      tone: 'fail',
      statusLabel: probe.outcome === 'timeout' ? dt('stun.probeStatus.verifyTimeout') : stunOutcomeLabel(probe.outcome),
      mappingMatch: null,
    }
  }
  if (group === 'mapping' || probe.step === 'bindingControl') {
    if (probe.outcome !== 'success') {
      return { tone: 'fail', statusLabel: stunOutcomeLabel(probe.outcome), mappingMatch: null }
    }
    if (baselineMapped && probe.mappedAddress) {
      const same = probe.mappedAddress === baselineMapped
      if (probe.step === 'bindingControl') {
        return {
          tone: same ? 'ok' : 'fail',
          statusLabel: same ? dt('stun.probeStatus.mappingStable') : dt('stun.probeStatus.mappingDrifted'),
          mappingMatch: same ? 'same' : 'changed',
        }
      }
      return {
        tone: same ? 'ok' : 'warn',
        statusLabel: same ? dt('stun.probeStatus.mappingConsistent') : dt('stun.probeStatus.mappingChanged'),
        mappingMatch: same ? 'same' : 'changed',
      }
    }
    return { tone: 'ok', statusLabel: stunOutcomeLabel('success'), mappingMatch: null }
  }
  if (probe.outcome === 'success') {
    return { tone: 'ok', statusLabel: dt('stun.probeStatus.mapped'), mappingMatch: null }
  }
  return {
    tone: 'fail',
    statusLabel: formatOutcome(probe.outcome, probe.errorCode),
    mappingMatch: null,
  }
}

export function computeStunModel(snapshot: DiagnosticSnapshot): StunVisualModel {
  const nat = snapshot.params.tool === 'nat'
  const running = snapshot.state === 'running'
  const report = snapshot.report.stun ?? null
  const earlyError = !report
    ? (snapshot.report.samples[0]?.error ?? snapshot.error ?? null)
    : null

  const server =
    report?.server ??
    (snapshot.report.selectedIp && snapshot.params.port
      ? `${snapshot.report.selectedIp}:${snapshot.params.port}`
      : snapshot.params.target)

  const local = splitSocketAddress(report?.localAddress)
  const mapped = splitSocketAddress(report?.mappedAddress)
  const other = splitSocketAddress(report?.otherAddress)

  let translation: TranslationRelation = 'unknown'
  let translationLabel = dt('stun.translation.waiting')
  if (local && mapped) {
    if (local.host === mapped.host && local.port === mapped.port) {
      translation = 'direct'
      translationLabel = dt('stun.translation.direct')
    } else if (local.port !== null && local.port === mapped.port) {
      translation = 'portPreserved'
      translationLabel = dt('stun.translation.portPreserved')
    } else {
      translation = 'portRewritten'
      translationLabel = dt('stun.translation.portRewritten')
    }
  } else if (!running && mapped && !local) {
    translationLabel = dt('stun.translation.publicMapped')
  } else if (!running && !mapped) {
    translationLabel = dt('stun.translation.unmapped')
  }

  const support: StunReport['support'] = report?.support ?? 'notTested'
  const supportLabel =
    support === 'supported'
      ? dt('stun.support.supported')
      : support === 'unsupported'
        ? dt('stun.support.unsupported')
        : support === 'inconclusive'
          ? running
            ? dt('stun.support.verifying')
            : dt('stun.support.inconclusive')
          : dt('stun.support.notTested')

  const scanningAxis: StunVisualModel['scanningAxis'] = running
    ? snapshot.report.stage === 'natFiltering'
      ? 'filtering'
      : snapshot.report.stage === 'natMapping'
        ? 'mapping'
        : 'binding'
    : null

  const mapping = report?.mapping ?? null
  const filtering = report?.filtering ?? null
  const natType = report?.natType ?? null

  const matrixCols = NAT_BEHAVIOR_ORDER.map((behavior) => ({
    behavior,
    ...natBehaviorLabel(behavior),
    matched: filtering === behavior,
  }))

  const matrixRows = NAT_BEHAVIOR_ORDER.map((rowBehavior) => ({
    behavior: rowBehavior,
    ...natBehaviorLabel(rowBehavior),
    matched: mapping === rowBehavior,
    cells: NAT_BEHAVIOR_ORDER.map((colBehavior) => {
      const meta = classifyMatrixCell(rowBehavior, colBehavior)
      const rowMatched = mapping === rowBehavior
      const colMatched = filtering === colBehavior
      return {
        mapping: rowBehavior,
        filtering: colBehavior,
        ...meta,
        active: rowMatched && colMatched && natType !== 'noNat',
        rowMatched,
        colMatched,
      }
    }),
  }))

  const probes = report?.probes ?? []
  const baselineMapped = report?.mappedAddress ?? probes.find((p) => p.outcome === 'success')?.mappedAddress ?? null

  const natItems: NatProbeItem[] = probes.map((probe, index) => ({
    index,
    probe,
    stepLabel: stunStepLabel(probe.step),
    group: probeGroup(probe.step),
    ...describeNatProbe(probe, baselineMapped),
  }))

  const natGroups: NatProbeGroup[] = [
    {
      id: 'binding',
      title: dt('stun.groups.bindingTitle'),
      description: dt('stun.groups.bindingDesc'),
      active: scanningAxis === 'binding',
      items: natItems.filter((item) => item.group === 'binding'),
    },
    {
      id: 'filtering',
      title: dt('stun.groups.filteringTitle'),
      description: dt('stun.groups.filteringDesc'),
      active: scanningAxis === 'filtering',
      items: natItems.filter((item) => item.group === 'filtering'),
    },
    {
      id: 'mapping',
      title: dt('stun.groups.mappingTitle'),
      description: dt('stun.groups.mappingDesc'),
      active: scanningAxis === 'mapping',
      items: natItems.filter((item) => item.group === 'mapping'),
    },
  ]

  // STUN Binding mode calculations
  const stunTotalSlots = earlyError ? 0 : Math.max(snapshot.params.attempts, probes.length, 1)
  const okProbes = probes.filter((probe) => probe.outcome === 'success')
  const okRtts = okProbes.map((probe) => probe.elapsedMs)
  const stunAvgMs = okRtts.length > 0 ? okRtts.reduce((sum, v) => sum + v, 0) / okRtts.length : null
  const stunMinMs = okRtts.length > 0 ? Math.min(...okRtts) : null
  const stunMaxMs = okRtts.length > 0 ? Math.max(...okRtts) : null
  const uniqueMappedSet = new Set(
    okProbes.map((probe) => probe.mappedAddress).filter((addr): addr is string => Boolean(addr)),
  )
  const stunUniqueMapped = uniqueMappedSet.size
  const stunConsistent =
    okProbes.length >= 2 ? stunUniqueMapped <= 1 : okProbes.length === 1 ? true : null
  const firstMapped = okProbes.find((probe) => probe.mappedAddress)?.mappedAddress ?? null

  const scaleSource =
    okRtts.length > 0
      ? Math.max(...okRtts)
      : probes.length > 0
        ? Math.max(...probes.map((probe) => probe.elapsedMs))
        : 20
  const stunAxisMaxMs = niceMsCeiling(Math.max(scaleSource * 1.15, 1))

  const stunSlots: StunAttemptSlot[] = []
  for (let seq = 1; seq <= stunTotalSlots; seq++) {
    const probeIndex = seq - 1
    const probe = probes[probeIndex] ?? null
    if (probe) {
      if (probe.outcome === 'success') {
        const drifted = Boolean(firstMapped && probe.mappedAddress && probe.mappedAddress !== firstMapped)
        stunSlots.push({
          sequence: seq,
          probeIndex,
          probe,
          status: drifted ? 'drifted' : 'ok',
          elapsedMs: probe.elapsedMs,
          widthPercent: clamp((probe.elapsedMs / stunAxisMaxMs) * 100, 4, 100),
          mapped: splitSocketAddress(probe.mappedAddress),
          statusLabel: drifted ? dt('stun.probeStatus.mappingChanged') : dt('stun.probeStatus.mappingConsistent'),
        })
      } else {
        stunSlots.push({
          sequence: seq,
          probeIndex,
          probe,
          status: 'fail',
          elapsedMs: probe.elapsedMs,
          widthPercent: clamp((probe.elapsedMs / stunAxisMaxMs) * 100, 8, 100),
          mapped: null,
          statusLabel: probe.errorCode !== null
            ? dt('stun.outcomeWithCode', { label: stunOutcomeLabel(probe.outcome), code: probe.errorCode })
            : stunOutcomeLabel(probe.outcome),
        })
      }
    } else if (running && seq === probes.length + 1) {
      stunSlots.push({
        sequence: seq,
        probeIndex: null,
        probe: null,
        status: 'probing',
        elapsedMs: null,
        widthPercent: 0,
        mapped: null,
        statusLabel: dt('stun.probeStatus.querying'),
      })
    } else {
      stunSlots.push({
        sequence: seq,
        probeIndex: null,
        probe: null,
        status: 'pending',
        elapsedMs: null,
        widthPercent: 0,
        mapped: null,
        statusLabel: dt('stun.probeStatus.pending'),
      })
    }
  }

  const stunTicks = [0, 0.5, 1].map((ratio) => {
    const value = stunAxisMaxMs * ratio
    return {
      ms: value,
      label: ratio === 0 ? '0' : `${formatMsCompact(value)} ms`,
      percent: ratio * 100,
    }
  })

  // Hero verdict & badge
  let headline = dt('stun.verdict.waiting')
  let headlineMs: number | null = null
  let subtitle: string | null = null
  let badgeText = dt('stun.verdict.completed')
  let badgeTone: StunBadgeTone = 'neutral'

  if (running) {
    headline = nat
      ? snapshot.report.stage === 'natFiltering'
        ? dt('stun.verdict.runningFiltering')
        : snapshot.report.stage === 'natMapping'
          ? dt('stun.verdict.runningMapping')
          : dt('stun.verdict.runningBinding')
      : dt('stun.verdict.runningStun')
    headlineMs = !nat ? stunAvgMs : null
    badgeText = dt('stun.verdict.probingBadge')
    badgeTone = 'running'
  } else if (earlyError) {
    headline = dt('stun.verdict.earlyErrorHeadline')
    badgeText = dt('stun.verdict.earlyErrorBadge')
    badgeTone = 'fail'
    subtitle = earlyError
  } else if (snapshot.state === 'cancelled') {
    headline = dt('stun.verdict.cancelledHeadline')
    badgeText = dt('stun.verdict.cancelledBadge')
    badgeTone = 'neutral'
  } else if (nat) {
    if (natType) {
      const meta = natTypeMeta(natType)
      headline = meta.title
      badgeText = meta.badge
      badgeTone = meta.tone
      subtitle = meta.hint
    } else if (support === 'unsupported') {
      headline = mapped ? dt('stun.verdict.natUnsupportedMapped') : dt('stun.verdict.natUnsupportedUnmapped')
      badgeText = dt('stun.verdict.natUnsupportedBadge')
      badgeTone = 'warn'
      subtitle = mapped ? dt('stun.verdict.natUnsupportedHint') : null
    } else if (report?.issue === 'bindingFailed' || !mapped) {
      headline = dt('stun.verdict.natNoMappingHeadline')
      badgeText = dt('stun.verdict.natNoMappingBadge')
      badgeTone = 'fail'
    } else {
      headline = dt('stun.verdict.natInconclusiveHeadline')
      badgeText = dt('stun.verdict.natInconclusiveBadge')
      badgeTone = 'warn'
      subtitle = dt('stun.verdict.natInconclusiveHint')
    }
  } else {
    headlineMs = stunAvgMs
    if (okProbes.length === 0) {
      headline = dt('stun.verdict.stunFailedHeadline')
      badgeText = dt('stun.verdict.stunFailedBadge')
      badgeTone = 'fail'
    } else if (okProbes.length < probes.length) {
      headline = mapped?.raw ?? dt('stun.verdict.stunPartialHeadline')
      badgeText = dt('stun.verdict.stunPartialBadge', { ok: okProbes.length, total: probes.length })
      badgeTone = 'warn'
    } else if (stunConsistent === false) {
      headline = mapped?.raw ?? dt('stun.verdict.stunDriftedHeadline')
      badgeText = dt('stun.verdict.stunDriftedBadge')
      badgeTone = 'warn'
      subtitle = dt('stun.verdict.stunDriftedHint', { count: stunUniqueMapped })
    } else {
      headline = mapped?.raw ?? dt('stun.verdict.stunSuccessHeadline')
      badgeText = dt('stun.verdict.stunStableBadge')
      badgeTone = 'ok'
    }
  }

  const issueText = report?.issue ? stunIssueMessage(report.issue) : earlyError

  return {
    nat,
    running,
    earlyError,
    server,
    local,
    mapped,
    other,
    translation,
    translationLabel,
    headline,
    headlineMs,
    subtitle,
    badgeText,
    badgeTone,
    issueText,
    support,
    supportLabel,
    mapping,
    filtering,
    natType,
    scanningAxis,
    matrixRows,
    matrixCols,
    natGroups,
    stunAvgMs,
    stunMinMs,
    stunMaxMs,
    stunSucceeded: okProbes.length,
    stunAttempted: probes.length,
    stunTotalSlots,
    stunConsistent,
    stunUniqueMapped,
    stunAxisMaxMs,
    stunAvgPercent: stunAvgMs !== null ? clamp((stunAvgMs / stunAxisMaxMs) * 100, 0, 100) : null,
    stunTicks,
    stunSlots,
  }
}
