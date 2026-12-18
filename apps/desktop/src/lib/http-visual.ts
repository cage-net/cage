import { i18n } from './i18n'
import type { DiagnosticSample, DiagnosticSnapshot } from './network-diagnostics'

export type HttpPhaseKey = 'dns' | 'connect' | 'tls' | 'ttfb' | 'body'
export type HttpPhaseStatus = 'done' | 'active' | 'failed' | 'pending' | 'skipped'
export type HttpBadgeTone = 'running' | 'ok' | 'info' | 'warn' | 'fail' | 'neutral'

export type HttpPhase = {
  key: HttpPhaseKey
  label: string
  status: HttpPhaseStatus
  startMs: number
  durationMs: number | null
  startPercent: number
  widthPercent: number
  sharePercent: number
  detail: string | null
  error: string | null
}

export type HttpVisualModel = {
  running: boolean
  isHttps: boolean
  method: string
  hostLabel: string
  pathLabel: string
  sample: DiagnosticSample | null
  statusCode: number | null
  tlsLabel: string | null
  bodyBytes: number | null
  bodyTruncated: boolean
  totalMs: number | null
  requestMs: number | null
  responseHeadMs: number | null
  axisMaxMs: number
  ticks: { ms: number; percent: number }[]
  badgeText: string
  badgeTone: HttpBadgeTone
  headlineFallback: string
  bottleneck: { key: HttpPhaseKey; label: string; sharePercent: number } | null
  phases: HttpPhase[]
  errorMessage: string | null
}

function clamp(value: number, min: number, max: number): number {
  return Math.min(max, Math.max(min, value))
}

export function formatTlsVersion(raw: string | null | undefined): string | null {
  if (!raw) return null
  const normalized = raw.trim()
  if (/^TLSv1_3$/i.test(normalized)) return 'TLS 1.3'
  if (/^TLSv1_2$/i.test(normalized)) return 'TLS 1.2'
  if (/^TLSv1_1$/i.test(normalized)) return 'TLS 1.1'
  if (/^TLSv1_0$/i.test(normalized)) return 'TLS 1.0'
  return normalized
}

export function formatBodySize(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`
}

function parseTarget(raw: string): { isHttps: boolean; hostLabel: string; pathLabel: string } {
  try {
    const parsed = new URL(raw)
    return {
      isHttps: parsed.protocol === 'https:',
      hostLabel: parsed.host,
      pathLabel: `${parsed.pathname || '/'}${parsed.search}`,
    }
  } catch {
    return {
      isHttps: raw.trim().toLowerCase().startsWith('https://'),
      hostLabel: raw,
      pathLabel: '/',
    }
  }
}

function stageOrder(stage: string): number {
  switch (stage) {
    case 'resolving':
      return 0
    case 'connecting':
      return 1
    case 'tls':
      return 2
    case 'response':
      return 3
    case 'finished':
      return 4
    default:
      return 1
  }
}

export function computeHttpModel(snapshot: DiagnosticSnapshot): HttpVisualModel {
  const running = snapshot.state === 'running'
  const { isHttps, hostLabel, pathLabel } = parseTarget(snapshot.params.target)
  const method = snapshot.params.method || 'GET'
  const isProxy = Boolean(snapshot.params.proxyId)
  const sample = snapshot.report.samples[0] ?? null
  const resolveMs = snapshot.report.resolveMs
  const stage = snapshot.report.stage

  const dnsFailed =
    sample !== null &&
    sample.error !== null &&
    (sample.errorKind === 'resolve' ||
      sample.errorKind === 'noAddress' ||
      (sample.errorKind === 'timeout' && !snapshot.report.selectedIp && snapshot.report.addresses.length === 0))

  const proxyFailed = sample?.errorKind === 'proxyUnavailable'

  const dnsLabel = i18n.t('diagnostics:http.phases.dns')
  const connectLabel = isProxy ? i18n.t('diagnostics:http.phases.proxyConnect') : i18n.t('diagnostics:http.phases.tcpConnect')
  const tlsPhaseLabel = i18n.t('diagnostics:http.phases.tls')
  const ttfbLabel = i18n.t('diagnostics:http.phases.ttfb')
  const bodyLabel = i18n.t('diagnostics:http.phases.body')
  const includeDns = resolveMs !== null || dnsFailed || (running && stage === 'resolving')
  const includeBody =
    method !== 'HEAD' ||
    (sample !== null && (sample.bodyBytes > 0 || sample.errorKind === 'body'))

  const rawPhases: Omit<HttpPhase, 'startPercent' | 'widthPercent' | 'sharePercent'>[] = []

  if (!sample) {
    // Live run in progress: final sample not yet recorded; render pipeline progress from report.stage.
    const order = stageOrder(stage)
    if (includeDns) {
      rawPhases.push({
        key: 'dns',
        label: dnsLabel,
        status: resolveMs !== null ? 'done' : running && order === 0 ? 'active' : 'pending',
        startMs: 0,
        durationMs: resolveMs,
        detail: snapshot.report.selectedIp,
        error: null,
      })
    }
    const offset = resolveMs ?? 0
    rawPhases.push({
      key: 'connect',
      label: connectLabel,
      status: running ? (order === 1 ? 'active' : order > 1 ? 'done' : 'pending') : 'skipped',
      startMs: offset,
      durationMs: null,
      detail: isProxy ? snapshot.pathName : null,
      error: null,
    })
    if (isHttps) {
      rawPhases.push({
        key: 'tls',
        label: tlsPhaseLabel,
        status: running ? (order === 2 ? 'active' : order > 2 ? 'done' : 'pending') : 'skipped',
        startMs: offset,
        durationMs: null,
        detail: null,
        error: null,
      })
    }
    rawPhases.push({
      key: 'ttfb',
      label: ttfbLabel,
      status: running ? (order === 3 ? 'active' : order > 3 ? 'done' : 'pending') : 'skipped',
      startMs: offset,
      durationMs: null,
      detail: null,
      error: null,
    })
    if (includeBody) {
      rawPhases.push({
        key: 'body',
        label: bodyLabel,
        status: running ? (order > 3 ? 'done' : 'pending') : 'skipped',
        startMs: offset,
        durationMs: null,
        detail: null,
        error: null,
      })
    }
  } else if (dnsFailed) {
    rawPhases.push({
      key: 'dns',
      label: dnsLabel,
      status: 'failed',
      startMs: 0,
      durationMs: sample.elapsedMs,
      detail: null,
      error: sample.error,
    })
    rawPhases.push({
      key: 'connect',
      label: connectLabel,
      status: 'skipped',
      startMs: sample.elapsedMs,
      durationMs: null,
      detail: null,
      error: null,
    })
    if (isHttps) {
      rawPhases.push({
        key: 'tls',
        label: tlsPhaseLabel,
        status: 'skipped',
        startMs: sample.elapsedMs,
        durationMs: null,
        detail: null,
        error: null,
      })
    }
    rawPhases.push({
      key: 'ttfb',
      label: ttfbLabel,
      status: 'skipped',
      startMs: sample.elapsedMs,
      durationMs: null,
      detail: null,
      error: null,
    })
    if (includeBody) {
      rawPhases.push({
        key: 'body',
        label: bodyLabel,
        status: 'skipped',
        startMs: sample.elapsedMs,
        durationMs: null,
        detail: null,
        error: null,
      })
    }
  } else {
    const dnsDuration = resolveMs ?? 0
    if (includeDns) {
      rawPhases.push({
        key: 'dns',
        label: dnsLabel,
        status: 'done',
        startMs: 0,
        durationMs: dnsDuration,
        detail: snapshot.report.selectedIp,
        error: null,
      })
    }

    const connectDone = sample.connectMs !== null
    const connectDuration = connectDone ? sample.connectMs! : sample.elapsedMs
    rawPhases.push({
      key: 'connect',
      label: connectLabel,
      status: connectDone ? 'done' : 'failed',
      startMs: dnsDuration,
      durationMs: proxyFailed ? 0 : connectDuration,
      detail: isProxy ? snapshot.pathName : null,
      error: connectDone ? null : sample.error,
    })

    const afterConnect = dnsDuration + (sample.connectMs ?? 0)
    const tlsDone = isHttps ? sample.tlsMs !== null : true
    const tlsFailed = isHttps && connectDone && !tlsDone

    if (isHttps) {
      const tlsDuration = tlsDone
        ? sample.tlsMs!
        : tlsFailed
          ? Math.max(0, sample.elapsedMs - (sample.connectMs ?? 0))
          : null
      rawPhases.push({
        key: 'tls',
        label: tlsPhaseLabel,
        status: !connectDone ? 'skipped' : tlsDone ? 'done' : 'failed',
        startMs: afterConnect,
        durationMs: tlsDuration,
        detail: formatTlsVersion(sample.tlsVersion),
        error: tlsFailed ? sample.error : null,
      })
    }

    const preHeadLocal = (sample.connectMs ?? 0) + (isHttps ? (sample.tlsMs ?? 0) : 0)
    const afterTls = dnsDuration + preHeadLocal
    const headDone = sample.responseHeadMs !== null
    const headFailed = connectDone && tlsDone && !headDone

    rawPhases.push({
      key: 'ttfb',
      label: ttfbLabel,
      status: !connectDone || !tlsDone ? 'skipped' : headDone ? 'done' : 'failed',
      startMs: afterTls,
      durationMs: headDone
        ? Math.max(0, sample.responseHeadMs! - preHeadLocal)
        : headFailed
          ? Math.max(0, sample.elapsedMs - preHeadLocal)
          : null,
      detail: sample.statusCode !== null ? `HTTP ${sample.statusCode}` : null,
      error: headFailed ? sample.error : null,
    })

    if (includeBody) {
      const bodyStart = dnsDuration + (sample.responseHeadMs ?? sample.elapsedMs)
      const bodyFailed = headDone && sample.error !== null
      const bodyDuration = headDone ? Math.max(0, sample.elapsedMs - sample.responseHeadMs!) : null
      const formattedSize = formatBodySize(sample.bodyBytes)
      rawPhases.push({
        key: 'body',
        label: bodyLabel,
        status: !headDone ? 'skipped' : bodyFailed ? 'failed' : 'done',
        startMs: bodyStart,
        durationMs: bodyDuration,
        detail: headDone
          ? sample.bodyTruncated
            ? i18n.t('diagnostics:http.bodyTruncatedDetail', { size: formattedSize })
            : formattedSize
          : null,
        error: bodyFailed ? sample.error : null,
      })
    }
  }

  const requestMs = sample && !dnsFailed && !proxyFailed ? sample.elapsedMs : null
  const totalMs = sample
    ? dnsFailed
      ? sample.elapsedMs
      : (resolveMs ?? 0) + sample.elapsedMs
    : resolveMs

  const axisMaxMs = Math.max(totalMs ?? 0, 1)

  const phases: HttpPhase[] = rawPhases.map((phase) => {
    const dur = phase.durationMs ?? 0
    const hasExtent =
      sample !== null &&
      phase.durationMs !== null &&
      (phase.status === 'done' || phase.status === 'failed')
    const startPercent = hasExtent ? clamp((phase.startMs / axisMaxMs) * 100, 0, 100) : 0
    const rawWidth = hasExtent ? (dur / axisMaxMs) * 100 : 0
    const widthPercent = hasExtent ? clamp(rawWidth, 0, Math.max(0, 100 - startPercent)) : 0
    const sharePercent = hasExtent && axisMaxMs > 0 ? clamp((dur / axisMaxMs) * 100, 0, 100) : 0
    return {
      ...phase,
      startPercent,
      widthPercent,
      sharePercent,
    }
  })

  let bottleneck: HttpVisualModel['bottleneck'] = null
  if (sample && !sample.error && (totalMs ?? 0) >= 40) {
    const donePhases = phases.filter((phase) => phase.status === 'done' && phase.durationMs !== null)
    if (donePhases.length >= 2) {
      const biggest = donePhases.reduce((best, cur) =>
        (cur.durationMs ?? 0) > (best.durationMs ?? 0) ? cur : best,
      )
      if (biggest.sharePercent >= 45) {
        bottleneck = {
          key: biggest.key,
          label: biggest.label,
          sharePercent: Math.round(biggest.sharePercent),
        }
      }
    }
  }

  const statusCode = sample?.statusCode ?? null
  let badgeText = i18n.t('diagnostics:http.badges.completed')
  let badgeTone: HttpBadgeTone = 'neutral'
  if (running) {
    badgeText =
      stage === 'resolving'
        ? i18n.t('diagnostics:http.badges.resolving')
        : stage === 'connecting'
          ? i18n.t('diagnostics:http.badges.connecting')
          : stage === 'tls'
            ? i18n.t('diagnostics:http.badges.tls')
            : stage === 'response'
              ? i18n.t('diagnostics:http.badges.waiting')
              : i18n.t('diagnostics:http.badges.running')
    badgeTone = 'running'
  } else if (snapshot.state === 'cancelled') {
    badgeText = i18n.t('diagnostics:http.badges.cancelled')
    badgeTone = 'neutral'
  } else if (sample?.error) {
    badgeText =
      dnsFailed
        ? i18n.t('diagnostics:http.badges.dnsFailed')
        : sample.errorKind === 'tls'
          ? i18n.t('diagnostics:http.badges.tlsFailed')
          : sample.errorKind === 'timeout'
            ? i18n.t('diagnostics:http.badges.timeout')
            : sample.errorKind === 'refused'
              ? i18n.t('diagnostics:http.badges.refused')
              : statusCode !== null
                ? i18n.t('diagnostics:http.badges.bodyError', { code: statusCode })
                : i18n.t('diagnostics:http.badges.requestFailed')
    badgeTone = 'fail'
  } else if (statusCode !== null) {
    badgeText = `HTTP ${statusCode}`
    badgeTone =
      statusCode >= 200 && statusCode < 300
        ? 'ok'
        : statusCode >= 300 && statusCode < 400
          ? 'info'
          : statusCode >= 400 && statusCode < 500
            ? 'warn'
            : 'fail'
  }

  const ticks = [0, 0.5, 1].map((ratio) => ({
    ms: axisMaxMs * ratio,
    percent: ratio * 100,
  }))

  return {
    running,
    isHttps,
    method,
    hostLabel,
    pathLabel,
    sample,
    statusCode,
    tlsLabel: isHttps ? formatTlsVersion(sample?.tlsVersion) ?? 'HTTPS' : 'HTTP',
    bodyBytes: statusCode !== null ? (sample?.bodyBytes ?? 0) : null,
    bodyTruncated: sample?.bodyTruncated ?? false,
    totalMs,
    requestMs,
    responseHeadMs: sample?.responseHeadMs ?? null,
    axisMaxMs,
    ticks,
    badgeText,
    badgeTone,
    headlineFallback: running ? i18n.t('diagnostics:http.headlineRunning') : i18n.t('diagnostics:http.headlineFailed'),
    bottleneck,
    phases,
    errorMessage: sample?.error ?? snapshot.error ?? null,
  }
}
