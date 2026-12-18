import { invoke, isTauri } from '@tauri-apps/api/core'
import { Monitor, Radio, Smartphone } from 'lucide-react'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { activeLocale } from '@/lib/i18n'

const platformNames = {
  android: 'Android',
  ios: 'iOS',
  macos: 'macOS',
  windows: 'Windows',
  linux: 'Linux',
} as const

type Device = { id: string; name: string; platform: keyof typeof platformNames }
type Snapshot = { devices: Device[]; unavailable: boolean }

export function NearbyDevicesView() {
  const { t } = useTranslation('shell')
  const [snapshot, setSnapshot] = useState<Snapshot | null>(null)

  useEffect(() => {
    if (!isTauri()) return
    let closed = false
    let timer: ReturnType<typeof setTimeout>
    async function refresh() {
      try {
        const next = await invoke<Snapshot>('nearby_devices')
        if (!closed) setSnapshot(next)
      } catch {
        if (!closed) setSnapshot({ devices: [], unavailable: true })
      } finally {
        if (!closed) timer = setTimeout(refresh, 1000)
      }
    }
    void refresh()
    return () => {
      closed = true
      clearTimeout(timer)
    }
  }, [])

  const locale = activeLocale()
  const devices = [...(snapshot?.devices ?? [])].sort((a, b) => a.name.localeCompare(b.name, locale) || a.id.localeCompare(b.id))
  const emptyMessage = !isTauri() ? t('nearbyDevices.desktopOnly') :
    snapshot === null ? t('nearbyDevices.searching') : snapshot.unavailable ? t('nearbyDevices.unavailable') : t('nearbyDevices.empty')

  return (
    <section className="mx-auto w-full max-w-3xl text-[13px]" aria-label={t('pageTitle.nearby-devices')}>
      {devices.length ? (
        <ul className="divide-y divide-border rounded-xl border border-border bg-card">
          {devices.map((device) => {
            const Icon = device.platform === 'android' || device.platform === 'ios' ? Smartphone : Monitor
            return (
              <li key={device.id} className="flex items-center gap-3 px-4 py-3">
                <Icon aria-hidden="true" className="size-5 shrink-0 text-muted-foreground" />
                <strong className="min-w-0 flex-1 truncate font-medium" title={device.name}>{device.name}</strong>
                <span className="shrink-0 text-muted-foreground">{platformNames[device.platform]}</span>
              </li>
            )
          })}
        </ul>
      ) : (
        <div className="flex flex-col items-center gap-3 rounded-xl border border-border bg-card px-4 py-12 text-muted-foreground" role="status">
          <Radio aria-hidden="true" className="size-6" />
          <p className="font-medium text-foreground">{emptyMessage}</p>
        </div>
      )}
    </section>
  )
}
