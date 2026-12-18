import { useEffect, useRef } from 'react'
import { isTauri } from '@tauri-apps/api/core'
import { emitTo, listen } from '@tauri-apps/api/event'
import type { ProxyStatus, Settings, TabKey } from '@/types'
import type { LocalProfiles } from '@/lib/profiles'
import { backend } from '@/lib/backend'
import { i18n } from '@/lib/i18n'
import { remoteAddress } from '@/lib/remote-backends'
import { routingView, changeRouting, type RoutingChange } from '@/lib/routing'
import { fillProxyCountries } from '@/lib/latency'
import { outboundFingerprint, saveMeasurements } from '@/lib/measurements'
import {
  trayEvents,
  trayGroups,
  trayProfiles,
  trayQuickRulePatch,
  type TrayDetectLatency,
  type TrayLatencyProgress,
  type TrayLatencyResult,
  type TrayNavigate,
  type TrayQuickRule,
  type TrayQuickRuleResult,
  type TraySelect,
  type TraySelectResult,
  type TraySwitchProfile,
  type TraySwitchProfileResult,
} from '@/lib/tray-bridge'

function sendTrayConfig(settings: Settings, profiles?: LocalProfiles) {
  void emitTo('tray-panel', trayEvents.groups, trayGroups(settings)).catch(() => {})
  void emitTo('tray-panel', trayEvents.profiles, trayProfiles(profiles)).catch(() => {})
  void emitTo('tray-panel', trayEvents.routing, routingView(settings)).catch(() => {})
  void emitTo('tray-panel', trayEvents.ruleSets, (settings.ruleSets ?? []).map((set) => set.name)).catch(() => {})
}

export interface TraySyncOptions {
  settings: Settings
  profiles?: LocalProfiles
  status: ProxyStatus | null
  handleUpdateProxies: (patch: Partial<Settings>) => Promise<string | null>
  onSwitchProfile?: (id: string) => Promise<string | null>
  selectTab: (tab: TabKey) => void
  refresh: () => Promise<void>
}

/** Tray panel bridge: pushes config summaries on change and forwards tray switch, latency test, quick-rule, and navigation events to the main window. */
export function useTraySync({ settings, profiles, status, handleUpdateProxies, onSwitchProfile, selectTab, refresh }: TraySyncOptions) {
  const latest = useRef({ settings, profiles, status, handleUpdateProxies, onSwitchProfile, selectTab, refresh })
  const latencyInFlight = useRef(false)

  useEffect(() => {
    latest.current = { settings, profiles, status, handleUpdateProxies, onSwitchProfile, selectTab, refresh }
  })

  useEffect(() => {
    if (!isTauri() || remoteAddress) return
    sendTrayConfig(settings, profiles)
  }, [settings, profiles])

  useEffect(() => {
    if (!isTauri() || remoteAddress) return
    const sendConfig = () => sendTrayConfig(latest.current.settings, latest.current.profiles)
    const stops = [
      listen(trayEvents.requestConfig, () => {
        sendConfig()
        void latest.current.refresh()
      }),
      listen<TraySwitchProfile>(trayEvents.switchProfile, ({ payload }) => {
        const switcher = latest.current.onSwitchProfile
        if (!switcher) {
          const result: TraySwitchProfileResult = { error: i18n.t('tray:errors.profileSwitchUnsupported') }
          void emitTo('tray-panel', trayEvents.switchProfileResult, result).catch(() => {})
          return
        }
        void switcher(payload.id).then((error) => {
          if (error) sendConfig()
          const result: TraySwitchProfileResult = { error }
          void emitTo('tray-panel', trayEvents.switchProfileResult, result).catch(() => {})
        })
      }),
      listen<RoutingChange>(trayEvents.changeRouting, ({ payload }) => {
        const { settings: current, handleUpdateProxies: update } = latest.current
        void update({ routing: changeRouting(current, payload) }).then((error) => {
          void emitTo('tray-panel', trayEvents.routingResult, { error }).catch(() => {})
          if (error) sendConfig()
        })
      }),
      listen<TraySelect>(trayEvents.select, ({ payload }) => {
        const { settings: current, handleUpdateProxies: update } = latest.current
        const proxyGroups = (current.proxyGroups ?? []).map((group) =>
          group.name === payload.group ? { ...group, selected: payload.member } : group,
        )
        void update({ proxyGroups }).then((error) => {
          if (error) sendConfig()
          const result: TraySelectResult = { group: payload.group, error }
          void emitTo('tray-panel', trayEvents.selectResult, result).catch(() => {})
        })
      }),
      listen<TrayDetectLatency>(trayEvents.detectLatency, ({ payload }) => {
        if (!backend || latencyInFlight.current) {
          const result: TrayLatencyResult = { error: backend ? null : i18n.t('tray:errors.latencyUnavailable') }
          void emitTo('tray-panel', trayEvents.latencyResult, result).catch(() => {})
          return
        }
        const { settings: current } = latest.current
        const endpoints = current.endpoints ?? []
        const hasProviders = Boolean(current.providers?.length)
        // Without providers and when a node subset is specified, test only the selected nodes and their upstream dialer chain to reduce wait time.
        const subset = !hasProviders && payload.names?.length ? (() => {
          const byName = new Map(current.proxies.map((proxy) => [proxy.name.toLowerCase(), proxy]))
          const needed = new Set<string>()
          const queue = payload.names.map((name) => name.toLowerCase())
          while (queue.length) {
            const key = queue.pop()!
            if (needed.has(key)) continue
            const proxy = byName.get(key)
            if (!proxy) continue
            needed.add(key)
            if (proxy.dialer) queue.push(proxy.dialer.toLowerCase())
          }
          const filtered = current.proxies.filter((proxy) => needed.has(proxy.name.toLowerCase()))
          return filtered.length ? filtered : current.proxies
        })() : current.proxies
        const allOutbounds = [...current.proxies, ...endpoints]
        if (subset.length + endpoints.length === 0 && !hasProviders) {
          const result: TrayLatencyResult = { error: null }
          void emitTo('tray-panel', trayEvents.latencyResult, result).catch(() => {})
          return
        }
        latencyInFlight.current = true
        const record = (results: { name: string; latencyMs: number | null; error: string | null; country?: string | null }[]) => {
          const testedAt = Date.now()
          const latestSettings = latest.current.settings
          saveMeasurements(
            (saved) => ({
              ...saved,
              latency: {
                ...saved.latency,
                ...Object.fromEntries(results.map((item) => [item.name, {
                  fingerprint: outboundFingerprint(allOutbounds, item.name),
                  testedAt,
                  result: item,
                }])),
              },
            }),
            [...latestSettings.proxies, ...(latestSettings.endpoints ?? [])].map((outbound) => outbound.name),
          )
        }
        void backend.detectProxyLatency({
          providers: current.providers,
          proxies: subset,
          endpoints: !hasProviders && payload.names?.length ? [] : endpoints,
          rules: [],
          bypassDscp: current.bypassDscp,
          inbounds: current.inbounds,
        }, (item) => {
          record([item])
          const progress: TrayLatencyProgress = { name: item.name, latencyMs: item.latencyMs, error: item.error, country: item.country }
          void emitTo('tray-panel', trayEvents.latencyProgress, progress).catch(() => {})
        }).then(async (results) => {
          record(results)
          const nextProxies = fillProxyCountries(latest.current.settings.proxies, results)
          if (nextProxies) {
            await latest.current.handleUpdateProxies({ proxies: nextProxies })
          }
          const done: TrayLatencyResult = { error: null }
          void emitTo('tray-panel', trayEvents.latencyResult, done).catch(() => {})
        }).catch((reason) => {
          const done: TrayLatencyResult = { error: typeof reason === 'string' ? reason : i18n.t('tray:errors.latencyFailed') }
          void emitTo('tray-panel', trayEvents.latencyResult, done).catch(() => {})
        }).finally(() => {
          latencyInFlight.current = false
        })
      }),
      listen<TrayQuickRule>(trayEvents.quickRule, ({ payload }) => {
        const { settings: current, status: currentStatus, handleUpdateProxies: update } = latest.current
        const addingToSet = 'ruleSet' in payload
        let patch: Partial<Settings>
        try {
          patch = trayQuickRulePatch(current, payload, currentStatus?.backend === 'netfilter')
        } catch (reason) {
          const result: TrayQuickRuleResult = {
            error: reason instanceof Error
              ? reason.message
              : i18n.t(addingToSet ? 'tray:errors.addRuleSetFailed' : 'tray:errors.addRuleFailed'),
          }
          void emitTo('tray-panel', trayEvents.quickRuleResult, result).catch(() => {})
          return
        }
        const message = addingToSet
          ? i18n.t('tray:quickRule.addedToRuleSet', { name: payload.ruleSet })
          : currentStatus?.enabled
            ? i18n.t('tray:quickRule.appliedNewConnections')
            : i18n.t('tray:quickRule.added')
        void update(patch).then((error) => {
          const result: TrayQuickRuleResult = error ? { error } : { error: null, message }
          void emitTo('tray-panel', trayEvents.quickRuleResult, result).catch(() => {})
        })
      }),
      listen<TrayNavigate>(trayEvents.navigate, ({ payload }) => latest.current.selectTab(payload.tab)),
    ]
    return () => {
      for (const stop of stops) void stop.then((unlisten) => unlisten())
    }
  }, [])
}
