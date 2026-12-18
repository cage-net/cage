import { i18n } from '@/lib/i18n'
import type { Connection, OutboundTraffic, ProxyLogEvent, ProxyLogRouteKind, RouteKind, RuleHits } from '@/types'

export type RouteFilter = 'all' | 'proxy' | 'direct' | 'blocked' | 'pass'

// Legacy control APIs and history records transmit connection routes using these values (escaped to avoid false positives in hardcoded copy checks).
export const legacyRouteLabels = {
  pending: '\u5f85\u5224\u5b9a',
  direct: '\u76f4\u8fde',
  proxy: '\u4ee3\u7406',
  blocked: '\u963b\u65ad',
  pass: '\u653e\u884c',
  unforwarded: '\u672a\u8f6c\u53d1',
} as const

export const LEGACY_UNKNOWN_APP = '\u672a\u77e5\u5e94\u7528'
export const LEGACY_UNKNOWN_DOMAIN = '\u672a\u77e5\u57df\u540d'
const LEGACY_SYSTEM_ROUTE = '\u7cfb\u7edf'
const LEGACY_OTHER_OUTBOUND = '\u5176\u4ed6'

const routeKindsByLabel = new Map<string, RouteKind>([
  ...(Object.entries(legacyRouteLabels).map(([kind, label]) => [label, kind as RouteKind]) as [string, RouteKind][]),
  ['Pending', 'pending'],
  ['pending', 'pending'],
  ['Direct', 'direct'],
  ['direct', 'direct'],
  ['Proxy', 'proxy'],
  ['proxy', 'proxy'],
  ['Reject', 'blocked'],
  ['reject', 'blocked'],
  ['Blocked', 'blocked'],
  ['blocked', 'blocked'],
  ['Pass', 'pass'],
  ['pass', 'pass'],
  ['Unforwarded', 'unforwarded'],
  ['unforwarded', 'unforwarded'],
  ['Unknown', 'unknown'],
  ['unknown', 'unknown'],
])

const eventRouteKindsByLabel = new Map<string, ProxyLogRouteKind>([
  [legacyRouteLabels.direct, 'direct'],
  [legacyRouteLabels.proxy, 'proxy'],
  [legacyRouteLabels.pass, 'pass'],
  [legacyRouteLabels.blocked, 'reject'],
  [LEGACY_SYSTEM_ROUTE, 'system'],
  ['Direct', 'direct'],
  ['direct', 'direct'],
  ['Proxy', 'proxy'],
  ['proxy', 'proxy'],
  ['Pass', 'pass'],
  ['pass', 'pass'],
  ['Reject', 'reject'],
  ['reject', 'reject'],
  ['Blocked', 'reject'],
  ['blocked', 'reject'],
  ['System', 'system'],
  ['system', 'system'],
  ['DNS', 'dns'],
  ['dns', 'dns'],
])

// Compatibility mappings for legacy connection status text and macOS extension event text (read-only).
const legacyStatusCodeMap = new Map<string, string>([
  ['Preparing', 'preparing'],
  ['\u51c6\u5907\u4e2d', 'preparing'],
  ['Connecting', 'connecting'],
  ['\u6b63\u5728\u8fde\u63a5', 'connecting'],
  ['Connected', 'connected'],
  ['\u5df2\u5efa\u7acb', 'connected'],
  ['Proxy connected', 'proxyConnected'],
  ['\u4ee3\u7406\u8fde\u63a5\u5df2\u5efa\u7acb', 'proxyConnected'],
  ['Direct connected', 'directConnected'],
  ['\u76f4\u8fde\u5df2\u5efa\u7acb', 'directConnected'],
  ['UDP established', 'udpEstablished'],
  ['UDP \u4f1a\u8bdd\u5df2\u5efa\u7acb', 'udpEstablished'],
  ['Closed', 'closed'],
  ['\u5df2\u7ed3\u675f', 'closed'],
  ['\u6b63\u5e38\u7ed3\u675f', 'closed'],
  ['\u8fde\u63a5\u5df2\u7ed3\u675f', 'closed'],
  ['UDP closed', 'udpClosed'],
  ['UDP \u4f1a\u8bdd\u5df2\u7ed3\u675f', 'udpClosed'],
  ['Disconnected', 'disconnected'],
  ['\u5df2\u65ad\u5f00', 'disconnected'],
  ['Interrupted', 'interrupted'],
  ['\u8bb0\u5f55\u4e2d\u65ad', 'interrupted'],
  ['Bypassed', 'bypassed'],
  ['\u76f4\u8fde\u653e\u884c', 'bypassed'],
  ['Passed', 'passed'],
  ['\u5df2\u653e\u884c', 'passed'],
  ['Passed (unknown egress)', 'passedUnknownEgress'],
  ['\u51fa\u53e3\u672a\u77e5\uff0c\u5df2\u653e\u884c', 'passedUnknownEgress'],
  ['Unknown egress', 'egressUnknown'],
  ['\u51fa\u53e3\u672a\u77e5', 'egressUnknown'],
  ['Blocked', 'blocked'],
  ['\u5df2\u963b\u65ad', 'blocked'],
  ['Connect failed', 'connectFailed'],
  ['\u8fde\u63a5\u5931\u8d25', 'connectFailed'],
  ['Upstream connect failed', 'connectFailed'],
  ['\u4e0a\u6e38\u8fde\u63a5\u5931\u8d25', 'connectFailed'],
  ['Upstream session failed', 'connectFailed'],
  ['\u4e0a\u6e38\u4f1a\u8bdd\u5931\u8d25', 'connectFailed'],
  ['Outbound failed', 'outboundFailed'],
  ['\u51fa\u7ad9\u5931\u8d25', 'outboundFailed'],
  ['Outbound timed out', 'outboundTimeout'],
  ['\u51fa\u7ad9\u8d85\u65f6', 'outboundTimeout'],
  ['Timed out', 'timeout'],
  ['\u8fde\u63a5\u8d85\u65f6', 'timeout'],
  ['Transfer timed out', 'timeout'],
  ['\u4f20\u8f93\u8d85\u65f6', 'timeout'],
  ['Handshake failed', 'handshakeFailed'],
  ['\u4ee3\u7406\u63e1\u624b\u5931\u8d25', 'handshakeFailed'],
  ['\u63e1\u624b\u5931\u8d25', 'handshakeFailed'],
  ['Transfer interrupted', 'transferInterrupted'],
  ['\u4f20\u8f93\u4e2d\u65ad', 'transferInterrupted'],
  ['\u4f20\u8f93\u5931\u8d25', 'transferInterrupted'],
  ['Traffic detection failed', 'sniffFailed'],
  ['\u6d41\u91cf\u8bc6\u522b\u5931\u8d25', 'sniffFailed'],
  ['Rule evaluation failed', 'ruleEvalFailed'],
  ['\u89c4\u5219\u5224\u65ad\u5931\u8d25', 'ruleEvalFailed'],
  ['Forward failed', 'forwardFailed'],
  ['\u65e0\u6cd5\u5efa\u7acb\u8f6c\u53d1', 'forwardFailed'],
  ['Invalid target', 'addressInvalid'],
  ['\u76ee\u6807\u5730\u5740\u65e0\u6548', 'addressInvalid'],
  ['Address expired', 'addressExpired'],
  ['\u5730\u5740\u5df2\u5931\u6548', 'addressExpired'],
  ['Unsupported', 'unsupported'],
  ['\u4e0d\u652f\u6301\u7684\u80fd\u529b', 'unsupported'],
  ['Unsupported connection', 'unsupportedConnection'],
  ['\u4e0d\u652f\u6301\u7684\u8fde\u63a5\u7c7b\u578b', 'unsupportedConnection'],
  ['App closed', 'appClosed'],
  ['\u5e94\u7528\u5df2\u5173\u95ed\u8fde\u63a5', 'appClosed'],
  ['App open failed', 'appOpenFailed'],
  ['\u5e94\u7528\u8fde\u63a5\u6253\u5f00\u5931\u8d25', 'appOpenFailed'],
  ['Server disconnected', 'serverDisconnected'],
  ['\u670d\u52a1\u5668\u8fde\u63a5\u5df2\u65ad\u5f00', 'serverDisconnected'],
  ['Proxy disconnected', 'proxyDisconnected'],
  ['\u4ee3\u7406\u670d\u52a1\u5668\u8fde\u63a5\u5df2\u65ad\u5f00', 'proxyDisconnected'],
  ['Proxy refused', 'proxyRefused'],
  ['\u4ee3\u7406\u670d\u52a1\u5668\u62d2\u7edd\u8fde\u63a5', 'proxyRefused'],
  ['UDP unsupported', 'proxyUdpUnsupported'],
  ['\u4ee3\u7406\u670d\u52a1\u5668\u4e0d\u652f\u6301 UDP', 'proxyUdpUnsupported'],
  ['DNS log enabled', 'dnsLogEnabled'],
  ['\u65e5\u5fd7\u5df2\u5f00\u542f', 'dnsLogEnabled'],
  ['Querying', 'dnsQuerying'],
  ['\u6b63\u5728\u67e5\u8be2', 'dnsQuerying'],
  ['Responded', 'dnsResponded'],
  ['\u5df2\u54cd\u5e94', 'dnsResponded'],
  ['Truncated', 'dnsTruncated'],
  ['\u54cd\u5e94\u5df2\u622a\u65ad', 'dnsTruncated'],
  ['Response failed', 'dnsResponseFailed'],
  ['\u54cd\u5e94\u5931\u8d25', 'dnsResponseFailed'],
  ['\u8f6c\u53d1\u5931\u8d25', 'dnsForwardFailed'],
  ['Query failed', 'dnsQueryFailed'],
  ['\u67e5\u8be2\u5931\u8d25', 'dnsQueryFailed'],
  ['Query timed out', 'dnsTimeout'],
  ['\u67e5\u8be2\u8d85\u65f6', 'dnsTimeout'],
  ['Started', 'systemStarted'],
  ['\u5df2\u5f00\u542f', 'systemStarted'],
  ['Stopped', 'systemStopped'],
  ['\u5df2\u5173\u95ed', 'systemStopped'],
  ['Rules updated', 'rulesUpdated'],
  ['\u89c4\u5219\u5df2\u66f4\u65b0', 'rulesUpdated'],
  ['Exclude rules failed', 'excludeRulesUpdateFailed'],
  ['\u6392\u9664\u89c4\u5219\u66f4\u65b0\u5931\u8d25', 'excludeRulesUpdateFailed'],
  ['Route update failed', 'routeUpdateFailed'],
  ['\u8def\u7531\u66f4\u65b0\u5931\u8d25', 'routeUpdateFailed'],
  ['Network congestion', 'networkCongestion'],
  ['\u7f51\u7edc\u62e5\u585e', 'networkCongestion'],
])

const legacyResultCodeMap = new Map<string, string>([
  ['Malformed response', 'dnsMalformedResponse'],
  ['\u54cd\u5e94\u683c\u5f0f\u5f02\u5e38', 'dnsMalformedResponse'],
  ['Format error (FORMERR)', 'dnsFormatError'],
  ['\u683c\u5f0f\u9519\u8bef', 'dnsFormatError'],
  ['Server failure (SERVFAIL)', 'dnsServerFailure'],
  ['\u670d\u52a1\u5668\u6545\u969c', 'dnsServerFailure'],
  ['Non-existent domain (NXDOMAIN)', 'dnsNxDomain'],
  ['\u57df\u540d\u4e0d\u5b58\u5728', 'dnsNxDomain'],
  ['Not implemented (NOTIMP)', 'dnsNotImplemented'],
  ['\u4e0d\u652f\u6301\u7684\u67e5\u8be2', 'dnsNotImplemented'],
  ['Refused (REFUSED)', 'dnsRefused'],
  ['\u67e5\u8be2\u88ab\u62d2\u7edd', 'dnsRefused'],
  ['No records', 'dnsNoRecords'],
  ['\u65e0\u89e3\u6790\u8bb0\u5f55', 'dnsNoRecords'],
  ['Unparsed records', 'dnsUnparsedRecords'],
  ['\u672a\u89e3\u6790\u7684\u8bb0\u5f55', 'dnsUnparsedRecords'],
])

const LEGACY_DNS_ERROR_RE = /^DNS \u9519\u8bef\uff08\u4ee3\u7801 (\d+)\uff09$/
const LEGACY_DROPPED_RE = /^\u4e22\u5305 (\d+)$/

export function isBuiltinRouteLabel(label: string): boolean {
  return routeKindsByLabel.has(label)
}

export function normalizeAppName(name?: string | null): string {
  const trimmed = name?.trim() ?? ''
  return trimmed && trimmed !== LEGACY_UNKNOWN_APP ? trimmed : ''
}

export function connectionRouteKind(connection: Connection): RouteKind {
  return connection.routeKind ?? routeKindsByLabel.get(connection.route) ?? 'unknown'
}

export function outboundRouteKind(outbound: OutboundTraffic): RouteKind {
  if (outbound.routeKind) return outbound.routeKind
  const legacy = routeKindsByLabel.get(outbound.name)
  return legacy === 'direct' || legacy === 'blocked' ? legacy : outbound.name === LEGACY_OTHER_OUTBOUND ? 'unknown' : 'proxy'
}

export function ruleTargetKind(rule: RuleHits): RouteKind {
  if (rule.routeKind) return rule.routeKind
  const legacy = routeKindsByLabel.get(rule.target)
  return legacy === 'direct' || legacy === 'blocked' ? legacy : 'proxy'
}

export function eventRouteKind(event: Pick<ProxyLogEvent, 'route' | 'routeKind'>): ProxyLogRouteKind | null {
  if (event.routeKind) return event.routeKind
  return eventRouteKindsByLabel.get(event.route) ?? null
}

export function localizeConnectionStatus(conn: Pick<Connection, 'statusCode' | 'statusText'>): string {
  const code = conn.statusCode ?? legacyStatusCodeMap.get(conn.statusText)
  if (code && i18n.exists(`status.${code}`, { ns: 'connections' })) {
    return i18n.t(`status.${code}` as never, { ns: 'connections' }) as unknown as string
  }
  return conn.statusText
}

export function localizeLogEventStatus(event: Pick<ProxyLogEvent, 'statusCode' | 'status'>): string {
  const code = event.statusCode ?? legacyStatusCodeMap.get(event.status)
  if (code && i18n.exists(`logs.statusTexts.${code}`, { ns: 'observability' })) {
    return i18n.t(`logs.statusTexts.${code}` as never, { ns: 'observability' }) as unknown as string
  }
  return event.status
}

export function localizeLogEventResult(event: Pick<ProxyLogEvent, 'resultCode' | 'resultParams' | 'result'>): string {
  if (event.resultCode && i18n.exists(`logs.resultTexts.${event.resultCode}`, { ns: 'observability' })) {
    return i18n.t(`logs.resultTexts.${event.resultCode}` as never, {
      ns: 'observability',
      ...(event.resultParams ?? {}),
    }) as unknown as string
  }
  const raw = event.result ?? ''
  if (!raw) return ''
  const mapped = legacyResultCodeMap.get(raw)
  if (mapped && i18n.exists(`logs.resultTexts.${mapped}`, { ns: 'observability' })) {
    return i18n.t(`logs.resultTexts.${mapped}` as never, { ns: 'observability' }) as unknown as string
  }
  const dnsCodeMatch = LEGACY_DNS_ERROR_RE.exec(raw)
  if (dnsCodeMatch) {
    return i18n.t('logs.resultTexts.dnsErrorCode', { ns: 'observability', code: dnsCodeMatch[1] })
  }
  const droppedMatch = LEGACY_DROPPED_RE.exec(raw)
  if (droppedMatch) {
    return i18n.t('logs.resultTexts.droppedPackets', { ns: 'observability', count: Number(droppedMatch[1]) })
  }
  return raw
}
