import { i18n } from './i18n'
import type { DiagnosticSnapshot } from './network-diagnostics'

export type EchStepKey = 'discovery' | 'connect' | 'handshake'
export type EchStepStatus = 'ok' | 'fail' | 'active' | 'pending' | 'skipped' | 'shared'
export type EchBadgeTone = 'running' | 'ok' | 'warn' | 'fail' | 'neutral'

export type EchLaneStep = {
  key: EchStepKey
  label: string
  subtitle: string
  status: EchStepStatus
  message: string | null
}

export type EchLane = {
  id: 'ech' | 'baseline'
  label: string
  tag: string
  outcome: 'ok' | 'fail' | 'running' | 'skipped'
  steps: EchLaneStep[]
}

export type EchVisualModel = {
  running: boolean
  target: string
  endpoint: string | null
  iface: string | null
  transparentProxyVerified: boolean | null
  headline: string
  badgeText: string
  badgeTone: EchBadgeTone
  diagnosis: string | null
  failureDetail: string | null
  lanes: EchLane[]
}

type RawOutcome = NonNullable<DiagnosticSnapshot['report']['ech']>['ech']

function buildEchSteps(outcome: RawOutcome | null, running: boolean): EchLaneStep[] {
  const t = i18n.getFixedT(null, 'diagnostics', 'ech.steps')
  if (!outcome) {
    return [
      {
        key: 'discovery',
        label: t('discoveryLabel'),
        subtitle: t('discoverySubtitleInit'),
        status: running ? 'active' : 'skipped',
        message: running ? t('discoveryMessageRunning') : null,
      },
      {
        key: 'connect',
        label: t('connectLabel'),
        subtitle: t('connectSubtitleInit'),
        status: running ? 'pending' : 'skipped',
        message: null,
      },
      {
        key: 'handshake',
        label: t('handshakeLabel'),
        subtitle: t('handshakeSubtitleInit'),
        status: running ? 'pending' : 'skipped',
        message: null,
      },
    ]
  }

  if (outcome.status === 'success') {
    return [
      {
        key: 'discovery',
        label: t('discoveryLabel'),
        subtitle: t('discoverySubtitleOk'),
        status: 'ok',
        message: t('discoveryMessageOk'),
      },
      {
        key: 'connect',
        label: t('connectLabel'),
        subtitle: t('connectSubtitleOk'),
        status: 'ok',
        message: t('connectMessageOk'),
      },
      {
        key: 'handshake',
        label: t('handshakeLabel'),
        subtitle: t('handshakeSubtitleOk'),
        status: 'ok',
        message: t('handshakeMessageOk'),
      },
    ]
  }

  const stage = outcome.stage
  return [
    {
      key: 'discovery',
      label: t('discoveryLabel'),
      subtitle: stage === 'discovery' ? t('discoverySubtitleFail') : t('discoverySubtitleOk'),
      status: stage === 'discovery' ? 'fail' : 'ok',
      message: stage === 'discovery' ? outcome.message : t('discoveryMessageOk'),
    },
    {
      key: 'connect',
      label: t('connectLabel'),
      subtitle: stage === 'discovery' ? t('connectSubtitleSkipped') : stage === 'connect' ? t('connectSubtitleFail') : t('connectSubtitleOk'),
      status: stage === 'discovery' ? 'skipped' : stage === 'connect' ? 'fail' : 'ok',
      message: stage === 'connect' ? outcome.message : stage === 'handshake' ? t('connectMessageOk') : null,
    },
    {
      key: 'handshake',
      label: t('handshakeLabel'),
      subtitle: stage === 'handshake' ? t('handshakeSubtitleFail') : t('connectSubtitleSkipped'),
      status: stage === 'handshake' ? 'fail' : 'skipped',
      message: stage === 'handshake' ? outcome.message : null,
    },
  ]
}

function buildBaselineSteps(
  baseline: RawOutcome | null,
  echOutcome: RawOutcome | null,
  running: boolean,
): EchLaneStep[] {
  const t = i18n.getFixedT(null, 'diagnostics', 'ech.steps')
  if (!baseline) {
    const skippedByDiscovery = echOutcome?.status === 'failed' && echOutcome.stage === 'discovery'
    return [
      {
        key: 'discovery',
        label: t('reuseLabel'),
        subtitle: running ? t('reuseSubtitleWaiting') : skippedByDiscovery ? t('reuseSubtitleNoEndpoint') : t('connectSubtitleSkipped'),
        status: running ? 'pending' : 'skipped',
        message: skippedByDiscovery ? t('reuseMessageSkipped') : null,
      },
      {
        key: 'connect',
        label: t('connectLabel'),
        subtitle: running ? t('connectSubtitleWaiting') : t('connectSubtitleSkipped'),
        status: running ? 'pending' : 'skipped',
        message: null,
      },
      {
        key: 'handshake',
        label: t('baselineHandshakeLabel'),
        subtitle: running ? t('baselineHandshakeSubtitleInit') : t('connectSubtitleSkipped'),
        status: running ? 'pending' : 'skipped',
        message: null,
      },
    ]
  }

  if (baseline.status === 'success') {
    return [
      {
        key: 'discovery',
        label: t('reuseLabel'),
        subtitle: t('reuseSubtitleShared'),
        status: 'shared',
        message: t('reuseMessageShared'),
      },
      {
        key: 'connect',
        label: t('connectLabel'),
        subtitle: t('connectSubtitleOk'),
        status: 'ok',
        message: t('connectBaselineMessageOk'),
      },
      {
        key: 'handshake',
        label: t('baselineHandshakeLabel'),
        subtitle: t('baselineHandshakeSubtitleOk'),
        status: 'ok',
        message: t('baselineHandshakeMessageOk'),
      },
    ]
  }

  const stage = baseline.stage
  return [
    {
      key: 'discovery',
      label: t('reuseLabel'),
      subtitle: t('reuseSubtitleShared'),
      status: 'shared',
      message: t('reuseMessageShared'),
    },
    {
      key: 'connect',
      label: t('connectLabel'),
      subtitle: stage === 'connect' ? t('connectSubtitleFail') : t('connectSubtitleOk'),
      status: stage === 'connect' ? 'fail' : 'ok',
      message: stage === 'connect' ? baseline.message : t('connectBaselineMessageOk'),
    },
    {
      key: 'handshake',
      label: t('baselineHandshakeLabel'),
      subtitle: stage === 'handshake' ? t('handshakeSubtitleFail') : t('connectSubtitleSkipped'),
      status: stage === 'handshake' ? 'fail' : 'skipped',
      message: stage === 'handshake' ? baseline.message : null,
    },
  ]
}

export function computeEchModel(snapshot: DiagnosticSnapshot): EchVisualModel {
  const running = snapshot.state === 'running'
  const report = snapshot.report.ech ?? null
  const earlyError = !report ? (snapshot.report.samples[0]?.error ?? snapshot.error ?? null) : null
  const target = report?.target ?? snapshot.params.target

  const echOutcome = report?.ech ?? null
  const baselineOutcome = report?.baseline ?? null

  const lanes: EchLane[] = [
    {
      id: 'ech',
      label: i18n.t('diagnostics:ech.lanes.echLabel'),
      tag: i18n.t('diagnostics:ech.lanes.echTag'),
      outcome: running && !echOutcome
        ? 'running'
        : echOutcome?.status === 'success'
          ? 'ok'
          : echOutcome?.status === 'failed'
            ? 'fail'
            : 'skipped',
      steps: buildEchSteps(echOutcome, running),
    },
    {
      id: 'baseline',
      label: i18n.t('diagnostics:ech.lanes.baselineLabel'),
      tag: i18n.t('diagnostics:ech.lanes.baselineTag'),
      outcome: running && !baselineOutcome
        ? 'running'
        : baselineOutcome?.status === 'success'
          ? 'ok'
          : baselineOutcome?.status === 'failed'
            ? 'fail'
            : 'skipped',
      steps: buildBaselineSteps(baselineOutcome, echOutcome, running),
    },
  ]

  const v = i18n.getFixedT(null, 'diagnostics', 'ech.verdict')
  let headline = v('waitingHeadline')
  let badgeText = i18n.t('diagnostics:state.completed')
  let badgeTone: EchBadgeTone = 'neutral'
  let diagnosis: string | null = null
  let failureDetail: string | null = earlyError

  if (running) {
    headline = v('runningHeadline')
    badgeText = v('runningBadge')
    badgeTone = 'running'
  } else if (earlyError) {
    headline = v('earlyErrorHeadline')
    badgeText = v('earlyErrorBadge')
    badgeTone = 'fail'
    diagnosis = earlyError
  } else if (snapshot.state === 'cancelled') {
    headline = v('cancelledHeadline')
    badgeText = v('cancelledBadge')
    badgeTone = 'neutral'
  } else if (echOutcome?.status === 'success') {
    headline = v('okHeadline')
    badgeText = v('okBadge')
    badgeTone = 'ok'
    diagnosis = baselineOutcome?.status === 'failed'
      ? v('okDiagnosisBaselineFailed')
      : v('okDiagnosis')
  } else if (echOutcome?.status === 'failed') {
    failureDetail = echOutcome.message
    if (echOutcome.stage === 'discovery') {
      headline = v('discoveryFailHeadline')
      badgeText = v('discoveryFailBadge')
      badgeTone = 'warn'
      diagnosis = v('discoveryFailDiagnosis')
    } else if (echOutcome.stage === 'handshake') {
      if (baselineOutcome?.status === 'success') {
        headline = v('handshakeBlockedHeadline')
        badgeText = v('onlyPlainTlsBadge')
        badgeTone = 'warn'
        diagnosis = v('handshakeBlockedDiagnosis')
      } else {
        headline = v('bothHandshakeFailHeadline')
        badgeText = v('bothFailedBadge')
        badgeTone = 'fail'
        diagnosis = v('bothHandshakeFailDiagnosis')
      }
    } else {
      if (baselineOutcome?.status === 'success') {
        headline = v('connectAnomalyHeadline')
        badgeText = v('onlyPlainTlsBadge')
        badgeTone = 'warn'
        diagnosis = v('connectAnomalyDiagnosis')
      } else {
        headline = v('unreachableHeadline')
        badgeText = v('unreachableBadge')
        badgeTone = 'fail'
        diagnosis = v('unreachableDiagnosis')
      }
    }
  }

  return {
    running,
    target,
    endpoint: report?.endpoint ?? null,
    iface: report?.interface ?? null,
    transparentProxyVerified: report ? report.transparentProxyVerified : null,
    headline,
    badgeText,
    badgeTone,
    diagnosis,
    failureDetail,
    lanes,
  }
}
