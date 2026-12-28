import { useTranslation } from 'react-i18next'
import type { ProxyStatus } from '@/types'
import { Section, Toggle } from '@/components/common/ConfigForm'
import { isMacDesktop } from '@/lib/platform'

export interface DnsLogSectionProps {
  status: ProxyStatus | null
  dnsEnabled: boolean
  dnsBusy: boolean
  dnsError?: string
  unavailable: boolean
  onToggleDns: (enabled: boolean) => void
}

export function DnsLogSection({
  status,
  dnsEnabled,
  dnsBusy,
  dnsError,
  unavailable,
  onToggleDns,
}: DnsLogSectionProps) {
  const { t } = useTranslation('settings')
  const isMac = isMacDesktop || status?.backend === 'macos' || status?.backend === 'macos-packet'
  if (!isMac || status?.backend === 'macos-packet') return null

  return (
    <Section title={t('system.dnsLog.title')}>
      <Toggle
        label={t('system.dnsLog.toggle')}
        hint={t('system.dnsLog.hint')}
        checked={dnsEnabled}
        disabled={dnsBusy || unavailable}
        onChange={onToggleDns}
      />
      {dnsError && (
        <p role="alert" className="text-xs text-destructive">{dnsError}</p>
      )}
    </Section>
  )
}
