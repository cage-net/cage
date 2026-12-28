import { useId } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate } from '@tanstack/react-router'
import { isTauri } from '@tauri-apps/api/core'
import { Monitor, Moon, Sun } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { backend } from '@/lib/backend'
import { activeCaptureMode, type CaptureSettings, type CaptureStatus } from '@/lib/capture-settings'
import { remoteAddress } from '@/lib/remote-backends'
import { modeDns } from '@/lib/routing'
import type { ProxyStatus, Settings } from '@/types'
import {
  ConfigForm,
  Section,
  TextField,
  NumberField,
  Choice,
  ListField,
  Toggle,
} from '@/components/common/ConfigForm'
import { PageTabs } from '@/components/layout/PageTabs'
import { ApplicationFilterMode } from './ApplicationFilterMode'
import { CaptureModeSection } from './CaptureModeSection'
import { DnsLogSection } from './DnsLogSection'
import { GeoDataSection } from './GeoDataSection'
import { useTheme } from '@/hooks/use-theme'
import { useLocale } from '@/hooks/use-locale'
import { LOCALE_NATIVE_NAMES } from '@/lib/i18n'
import { isMacDesktop } from '@/lib/platform'
import { useRouteTab } from '@/hooks/use-route-tab'
import { type SETTINGS_TABS } from '@/lib/tab-routes'
import { RuntimeLogSettings } from '../logs/RuntimeLogs'
import { DataManagement } from './DataManagement'
import { ManagementPassword } from './ManagementPassword'
import { TrafficPanelSettings } from './TrafficPanelSettings'
import { TweakView } from '../TweakView'
import { cleanSettings, settingsError } from '@/lib/config-form'

type SystemSectionProps = {
  status: ProxyStatus | null
  dnsEnabled: boolean
  dnsBusy: boolean
  dnsError?: string
  unavailable: boolean
  onToggleDns: (enabled: boolean) => void
  capture?: CaptureStatus | null
  captureError?: string
  onCaptureSettings?: (settings: CaptureSettings) => Promise<void>
}

type Props = {
  settings: Settings
  busy: boolean
  isProxyRunning: boolean
  supportsConnectionRates: boolean
  onUpdate: (patch: Partial<Settings>) => Promise<string | null>
  system?: SystemSectionProps
}

type SettingsTab = (typeof SETTINGS_TABS)[number]

const SETTING_TAB_IDS: readonly SettingsTab[] = [
  'general',
  'network',
  'tweak',
  'advanced',
  'data',
]

export function SettingsView(props: Props) {
  const { t } = useTranslation('settings')
  const [tab, setTab] = useRouteTab<SettingsTab>('general')
  const isFormTab = tab === 'network' || tab === 'advanced'
  const settingTabs = SETTING_TAB_IDS.map((value) => ({ value, label: t(`tabs.${value}`) }))
  const system = props.system
  const isMac = isMacDesktop || system?.status?.backend === 'macos' || system?.status?.backend === 'macos-packet'
  const captureMode = system?.capture?.settings.mode ?? activeCaptureMode(system?.status?.backend)
  const usesExtension = isMac && captureMode !== 'systemProxy' && captureMode !== 'tun'

  return (
    <>
      <PageTabs label={t('tabsAria')} value={tab} options={settingTabs} onChange={setTab} />
      {tab === 'general' && (
        <div className="space-y-8">
          <AppearanceSection />
          {!remoteAddress && isMacDesktop && <TrafficPanelSettings />}
          {!remoteAddress && <WelcomeGuideSection />}
        </div>
      )}
      {tab === 'network' && system && (
        <CaptureModeSection
          status={system.status}
          busy={props.busy}
          dnsBusy={system.dnsBusy}
          unavailable={system.unavailable}
          capture={system.capture}
          captureError={system.captureError}
          onCaptureSettings={system.onCaptureSettings}
        />
      )}
      <ConfigSections {...props} tab={tab} visible={isFormTab} />
      {tab === 'tweak' && (
        <TweakView
          settings={props.settings}
          busy={props.busy}
          isProxyRunning={props.isProxyRunning}
          onUpdate={props.onUpdate}
        />
      )}
      {tab === 'data' && (
        <div className="space-y-8">
          {isTauri() && <GeoDataSection usesExtension={usesExtension} />}
          {backend ? <DataManagement /> : <p className="text-sm text-muted-foreground">{t('dataOffline')}</p>}
        </div>
      )}
    </>
  )
}

function WelcomeGuideSection() {
  const { t } = useTranslation('settings')
  const navigate = useNavigate()
  return (
    <Section title={t('guide.sectionTitle')}>
      <div className="flex items-center justify-between gap-6 py-2.5">
        <div className="min-w-0">
          <div className="text-[13px]">{t('guide.rowTitle')}</div>
          <p className="mt-0.5 text-xs text-muted-foreground">{t('guide.description')}</p>
        </div>
        <Button size="sm" variant="outline" onClick={() => void navigate({ to: '/welcome' })}>
          {t('guide.open')}
        </Button>
      </div>
    </Section>
  )
}

function AppearanceSection() {
  const { t } = useTranslation('settings')
  const { preference, setPreference } = useTheme()
  const { preference: localePreference, setPreference: setLocalePreference } = useLocale()
  const themeId = useId()
  const languageId = useId()
  return (
    <Section title={t('appearance.title')}>
      {/* Avoid fieldset/legend layout: legend does not participate in flex layout in WebKit. */}
      <div className="flex items-center justify-between gap-8 py-2.5">
        <span id={`${themeId}-label`} className="text-[13px]">{t('appearance.theme')}</span>
        <div role="radiogroup" aria-labelledby={`${themeId}-label`} className="grid w-72 shrink-0 grid-cols-3 gap-0.5 rounded-lg bg-muted p-0.5">
          {([
            { value: 'system', label: t('appearance.themes.system'), icon: Monitor },
            { value: 'light', label: t('appearance.themes.light'), icon: Sun },
            { value: 'dark', label: t('appearance.themes.dark'), icon: Moon },
          ] as const).map(({ value, label, icon: Icon }) => (
            <label key={value} className="min-w-0">
              <input
                type="radio"
                name={themeId}
                value={value}
                checked={preference === value}
                onChange={() => setPreference(value)}
                className="peer sr-only"
              />
              <span className="flex h-7 cursor-pointer items-center justify-center gap-1.5 rounded-md px-2 text-[13px] text-muted-foreground transition-colors hover:text-foreground peer-checked:bg-card dark:peer-checked:bg-[color-mix(in_oklch,var(--muted),var(--foreground)_12%)] peer-checked:text-foreground peer-checked:shadow-sm peer-focus-visible:ring-1 peer-focus-visible:ring-brand">
                <Icon aria-hidden="true" className="size-3.5 shrink-0" strokeWidth={1.5} />
                <span className="truncate">{label}</span>
              </span>
            </label>
          ))}
        </div>
      </div>
      <div className="flex items-center justify-between gap-8 py-2.5">
        <span id={`${languageId}-label`} className="text-[13px]">{t('appearance.language')}</span>
        <div role="radiogroup" aria-labelledby={`${languageId}-label`} className="grid w-72 shrink-0 grid-cols-3 gap-0.5 rounded-lg bg-muted p-0.5">
          {([
            { value: 'system', label: t('appearance.languageSystem') },
            { value: 'en', label: LOCALE_NATIVE_NAMES.en },
            { value: 'zh-CN', label: LOCALE_NATIVE_NAMES['zh-CN'] },
          ] as const).map(({ value, label }) => (
            <label key={value} className="min-w-0">
              <input
                type="radio"
                name={languageId}
                value={value}
                checked={localePreference === value}
                onChange={() => { void setLocalePreference(value) }}
                className="peer sr-only"
              />
              <span className="flex h-7 cursor-pointer items-center justify-center rounded-md px-2 text-[13px] text-muted-foreground transition-colors hover:text-foreground peer-checked:bg-card dark:peer-checked:bg-[color-mix(in_oklch,var(--muted),var(--foreground)_12%)] peer-checked:text-foreground peer-checked:shadow-sm peer-focus-visible:ring-1 peer-focus-visible:ring-brand">
                <span className="truncate">{label}</span>
              </span>
            </label>
          ))}
        </div>
      </div>
    </Section>
  )
}

function ConfigSections({ settings, busy, isProxyRunning, supportsConnectionRates, onUpdate, system, tab, visible }: Props & { tab: SettingsTab; visible: boolean }) {
  const { t } = useTranslation(['settings', 'common'])
  const saved = {
    applicationFilter: settings.applicationFilter,
    bypassCidr: settings.bypassCidr,
    bypassPorts: settings.bypassPorts,
    bypassDscp: settings.bypassDscp,
    egress: settings.egress,
    privacy: { blockStun: settings.privacy?.blockStun ?? false },
    controller: settings.controller,
    connectionRateHistory: settings.connectionRateHistory ?? false,
  }
  return (
    <div className={visible ? 'space-y-8' : 'hidden'}>
      <ConfigForm
        saved={saved}
        busy={busy}
        isProxyRunning={isProxyRunning}
        showActions={visible}
        onSave={async (draft) => {
          const next = cleanSettings({
            ...draft,
            dns: modeDns({ dns: settings.dns, routing: settings.routing }, settings.routing?.mode ?? 'rule'),
            routing: settings.routing,
          })
          const error = settingsError(next)
          if (error) return error
          const { dns: _dns, routing: _routing, ...patch } = next
          return onUpdate(patch)
        }}
      >
        {(draft, update) => {
          const patch = (next: Partial<typeof draft>) => update({ ...draft, ...next })
          const filter = draft.applicationFilter ?? { mode: 'all' as const, include: [], exclude: [] }
          const controller = draft.controller

          if (tab === 'advanced') {
            return (
              <>
                {supportsConnectionRates && <Section title={t('advanced.traffic.title')}>
                  <Toggle
                    label={t('advanced.traffic.connectionRateHistory')}
                    checked={draft.connectionRateHistory}
                    onChange={(connectionRateHistory) => patch({ connectionRateHistory })}
                    hint={t('advanced.traffic.connectionRateHistoryHint')}
                  />
                </Section>}
                <Section title={t('advanced.controller.title')}>
                  <Toggle
                    label={t('advanced.controller.enable')}
                    checked={!!controller}
                    onChange={(enabled) =>
                      patch({ controller: enabled ? { listen: '127.0.0.1:9090', webui: true } : undefined })
                    }
                  />
                  {controller && (
                    <>
                      <ListField
                        label={t('advanced.controller.listen')}
                        value={controller.listen}
                        onChange={(listen) => patch({ controller: { ...controller, listen } })}
                        hint={t('advanced.controller.listenHint')}
                        required
                      />
                      <Toggle
                        label={t('advanced.controller.webui')}
                        checked={controller.webui ?? true}
                        onChange={(webui) => patch({ controller: { ...controller, webui } })}
                      />
                      <TextField
                        label={t('advanced.controller.domain')}
                        value={controller.domain ?? ''}
                        onChange={(domain) => patch({ controller: { ...controller, domain } })}
                        hint={t('advanced.controller.domainHint')}
                      />
                      <TextField
                        label={t('advanced.controller.httpsHost')}
                        value={controller.httpsHost ?? ''}
                        onChange={(httpsHost) => patch({ controller: { ...controller, httpsHost } })}
                        placeholder="manage.example.com"
                      />
                      <TextField
                        label={t('advanced.controller.lanHttp')}
                        value={controller.lanHttp ?? ''}
                        onChange={(lanHttp) => patch({ controller: { ...controller, lanHttp } })}
                        placeholder="192.168.1.1:1909"
                        hint={t('advanced.controller.lanHttpHint')}
                      />
                      <TextField
                        label={t('advanced.controller.address')}
                        value={controller.address ?? ''}
                        onChange={(address) => patch({ controller: { ...controller, address } })}
                        placeholder="198.19.255.254"
                      />
                    </>
                  )}
                </Section>
              </>
            )
          }

          return (
            <>
              <Section title={t('network.appFilter.title')}>
                <ApplicationFilterMode
                  value={filter.mode}
                  onChange={(mode) => patch({ applicationFilter: { ...filter, mode } })}
                />
                {filter.mode !== 'all' && (
                  <ListField
                    key={filter.mode}
                    label={t('network.appFilter.processNames')}
                    value={filter[filter.mode]}
                    onChange={(names) => patch({ applicationFilter: { ...filter, [filter.mode]: names } })}
                    placeholder={'Example.exe\nAnother.exe'}
                    hint={t('network.appFilter.processNamesHint')}
                  />
                )}
                <p className="text-xs text-muted-foreground">{t('network.appFilter.transparentOnly')}</p>
              </Section>
              <Section title={t('network.bypass.title')}>
                <ListField
                  label={t('network.bypass.cidr')}
                  value={draft.bypassCidr}
                  onChange={(bypassCidr) => patch({ bypassCidr })}
                  placeholder={'192.168.0.0/16\nfc00::/7'}
                  hint={t('network.bypass.cidrHint')}
                />
                <NumberField
                  label={t('network.bypass.dscp')}
                  value={draft.bypassDscp}
                  onChange={(bypassDscp) => patch({ bypassDscp })}
                  min={0}
                  max={63}
                  placeholder="0"
                  hint={t('network.bypass.dscpHint')}
                />
              </Section>
              <Section title={t('network.privacy.title')}>
                <Toggle
                  label={t('network.privacy.blockStun')}
                  checked={draft.privacy?.blockStun ?? false}
                  onChange={(blockStun) => patch({ privacy: { ...draft.privacy, blockStun } })}
                  hint={t('network.privacy.blockStunHint')}
                />
              </Section>
              <Section title={t('network.egress.title')}>
                <NumberField label={t('network.egress.soMark')} value={draft.egress?.mark} min={1} max={4294967295} onChange={mark => patch({ egress: { ...draft.egress, mark } })} placeholder={t('common:labels.systemDefault')} />
                <TextField label={t('network.egress.interface')} value={draft.egress?.interface ?? ''} onChange={value => patch({ egress: { ...draft.egress, interface: value || undefined } })} placeholder={t('common:labels.systemDefault')} />
                <TextField label={t('network.egress.sourceIpv4')} value={draft.egress?.sourceIpv4 ?? ''} onChange={value => patch({ egress: { ...draft.egress, sourceIpv4: value || undefined } })} placeholder={t('network.egress.systemChoice')} />
                <TextField label={t('network.egress.sourceIpv6')} value={draft.egress?.sourceIpv6 ?? ''} onChange={value => patch({ egress: { ...draft.egress, sourceIpv6: value || undefined } })} placeholder={t('network.egress.systemChoice')} />
                <Choice label={t('network.egress.targetFamily')} value={draft.egress?.targetFamily ?? 'dual'} onChange={targetFamily => patch({ egress: { ...draft.egress, targetFamily } })} options={[{ value: 'dual', label: t('network.egress.families.dual') }, { value: 'ipv4', label: t('network.egress.families.ipv4') }, { value: 'ipv6', label: t('network.egress.families.ipv6') }]} />
                <p className="text-xs text-muted-foreground">{t('network.egress.overrideHint')}</p>
              </Section>
            </>
          )
        }}
      </ConfigForm>
      {tab === 'advanced' && <ManagementPassword />}
      {tab === 'advanced' && system && (
        <DnsLogSection
          status={system.status}
          dnsEnabled={system.dnsEnabled}
          dnsBusy={system.dnsBusy}
          dnsError={system.dnsError}
          unavailable={system.unavailable}
          onToggleDns={system.onToggleDns}
        />
      )}
      {tab === 'advanced' && isTauri() && !remoteAddress && <RuntimeLogSettings />}
    </div>
  )
}
