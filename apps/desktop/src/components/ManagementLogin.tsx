import { useEffect, useState, type FormEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { managementSessionChanged, webManagement } from '@/lib/backend'
import { remoteAddress } from '@/lib/remote-backends'
import { BackendSwitcher } from '@/components/layout/BackendSwitcher'

type Session = Awaited<ReturnType<typeof webManagement.session>>

export function ManagementLogin({ children }: { children: ReactNode }) {
  const { t } = useTranslation(['shell', 'common'])
  const [session, setSession] = useState<Session | null>(null)
  const [sessionError, setSessionError] = useState('')
  const [loginError, setLoginError] = useState('')
  const [busy, setBusy] = useState(false)
  const [check, setCheck] = useState(0)
  const canLogin = !!remoteAddress || window.isSecureContext || session?.lanHttp === true

  useEffect(() => {
    const refresh = () => {
      setSession(null)
      setSessionError('')
      setCheck((value) => value + 1)
    }
    window.addEventListener(managementSessionChanged, refresh)
    return () => window.removeEventListener(managementSessionChanged, refresh)
  }, [])

  useEffect(() => {
    let active = true
    void webManagement.session().then(
      (next) => { if (active) { setSession(next); setSessionError('') } },
      (error: unknown) => { if (active) setSessionError(String(error)) },
    )
    return () => { active = false }
  }, [check])

  async function login(event: FormEvent<HTMLFormElement>) {
    event.preventDefault()
    if (busy || !canLogin) return
    const form = event.currentTarget
    const password = String(new FormData(form).get('password') ?? '')
    setBusy(true)
    setLoginError('')
    try {
      await webManagement.login(password)
      form.reset()
      const next = await webManagement.session()
      setSession(next)
      if (next.configured && !next.authenticated) {
        setLoginError(remoteAddress ? t('login.deviceAuthExpired') : t('login.cookieRequired'))
      }
    } catch (error) {
      form.reset()
      setLoginError(String(error))
    } finally {
      setBusy(false)
    }
  }

  if (session?.authenticated) return children

  return (
    <main data-tauri-drag-region="deep" className="grid min-h-dvh place-items-center bg-background p-6 in-data-vibrancy:bg-transparent">
      <section data-tauri-drag-region="false" className="w-full max-w-sm space-y-5 rounded-xl border border-border bg-card p-6">
        {remoteAddress && <BackendSwitcher />}
        <h1 className="text-lg font-semibold">{remoteAddress ? t('login.reconnectTitle') : t('login.title')}</h1>
        {!canLogin && session ? (
          <p className="text-sm text-muted-foreground">{t('login.httpsRequired')}</p>
        ) : session?.configured ? (
          <form className="space-y-4" onSubmit={login}>
            {(session.lanHttp || remoteAddress?.startsWith('http://')) && (
              <p className="text-sm text-muted-foreground">{t('login.insecureLanHttp')}</p>
            )}
            <div className="space-y-2">
              <Label htmlFor="management-password">{t('login.password')}</Label>
              <Input id="management-password" name="password" type="password" autoComplete={remoteAddress ? 'off' : 'current-password'} maxLength={1024} required disabled={busy} />
            </div>
            {loginError && <p role="alert" className="text-sm text-destructive">{loginError}</p>}
            <Button type="submit" className="w-full" disabled={busy}>{busy ? t('login.verifying') : remoteAddress ? t('login.reauthorize') : t('login.signIn')}</Button>
          </form>
        ) : session || sessionError ? (
          <>
            <p role="status" className="text-sm text-muted-foreground">
              {sessionError || t('login.passwordNotConfigured')}
            </p>
            <Button variant="outline" onClick={() => { setSessionError(''); setCheck((value) => value + 1) }}>{t('common:actions.retry')}</Button>
          </>
        ) : <p role="status" className="text-sm text-muted-foreground">{t('login.connecting')}</p>}
      </section>
    </main>
  )
}
