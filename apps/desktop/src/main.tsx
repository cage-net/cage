import { StrictMode } from 'react'
import { isTauri } from '@tauri-apps/api/core'
import { createRoot } from 'react-dom/client'
import { I18nextProvider } from 'react-i18next'
import { RouterProvider } from '@tanstack/react-router'
import './index.css'
import './hooks/use-theme'
import { localeReady } from './hooks/use-locale'
import { i18n } from './lib/i18n'
import TrayPanel from './components/TrayPanel.tsx'
import { isMacDesktop, isWindowsDesktop } from './lib/platform'
import { router } from './router'
import { ManagementLogin } from './components/ManagementLogin'
import { remoteAddress } from './lib/remote-backends'
import { listenForAppLinks } from './lib/app-links'

const isTrayPanel = new URLSearchParams(window.location.search).get('view') === 'tray'

if (isTauri() && !remoteAddress && !isTrayPanel) {
  listenForAppLinks((link) => {
    if (link.kind === 'open') void router.navigate({ to: '/' })
    else void router.navigate({ to: '/proxies', search: { tab: 'providers' } })
  })
}

if (isMacDesktop) document.documentElement.dataset.platform = 'macos'

// macOS windows and the tray panel use native vibrancy materials, so the page background must stay transparent.
if (isMacDesktop) document.documentElement.dataset.vibrancy = ''
if (isWindowsDesktop && isTrayPanel) document.documentElement.dataset.windowsTray = ''

// Disable the built-in WebView context menu, except in editable fields to preserve cut/copy/paste.
window.addEventListener('contextmenu', (event) => {
  const target = event.target as HTMLElement | null
  if (!target?.closest('input, textarea, [contenteditable="true"]')) event.preventDefault()
})

void localeReady.then(() => {
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <I18nextProvider i18n={i18n}>
        {import.meta.env.MODE === 'web' || remoteAddress ? (
          <ManagementLogin><RouterProvider router={router} /></ManagementLogin>
        ) : isTrayPanel ? <TrayPanel /> : <RouterProvider router={router} />}
      </I18nextProvider>
    </StrictMode>,
  )
})
