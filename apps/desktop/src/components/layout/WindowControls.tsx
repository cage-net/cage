import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { getCurrentWindow } from '@tauri-apps/api/window'
import { Copy, Minus, Square, X } from 'lucide-react'
import { isWindowsDesktop } from '@/lib/platform'

export function WindowControls() {
  const { t } = useTranslation(['shell', 'common'])
  const [maximized, setMaximized] = useState(false)

  useEffect(() => {
    if (!isWindowsDesktop) return
    const window = getCurrentWindow()
    let disposed = false
    let unlisten: (() => void) | undefined
    const update = async () => {
      const value = await window.isMaximized()
      if (!disposed) setMaximized(value)
    }
    void update().catch(console.error)
    void window.onResized(() => void update().catch(console.error)).then((stop) => {
      if (disposed) stop()
      else unlisten = stop
    }).catch(console.error)
    return () => {
      disposed = true
      unlisten?.()
    }
  }, [])

  if (!isWindowsDesktop) return null
  const window = getCurrentWindow()
  const controls = [
    { id: 'minimize', label: t('window.minimize'), icon: Minus, action: () => window.minimize() },
    { id: 'maximize', label: maximized ? t('window.restore') : t('window.maximize'), icon: maximized ? Copy : Square, action: () => window.toggleMaximize() },
    { id: 'close', label: t('common:actions.close'), icon: X, action: () => window.close() },
  ] as const

  return (
    <div data-tauri-drag-region="false" className="flex h-full shrink-0 items-stretch">
      {controls.map(({ id, label, icon: Icon, action }) => (
        <button
          key={id}
          type="button"
          aria-label={label}
          title={label}
          onClick={() => void action().catch(console.error)}
          className={`flex w-11 items-center justify-center outline-none transition-colors focus-visible:ring-1 focus-visible:ring-inset focus-visible:ring-brand ${id === 'close' ? 'hover:bg-red-600 hover:text-white' : 'hover:bg-muted'}`}
        >
          <Icon className="pointer-events-none size-3.5" strokeWidth={1.5} />
        </button>
      ))}
    </div>
  )
}
