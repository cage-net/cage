import { useEffect, useRef, useState, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { Check, ExternalLink, KeyRound, LoaderCircle } from 'lucide-react'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { backend } from '@/lib/backend'
import { randomUuid } from '@/lib/uuid'
import { addDiscoveredProvider, cancelProviderLogin, signInToProvider, supportsProviderLogin } from '@/lib/provider-login'
import type { DiscoveryDocument } from '@/types'

type AuthMode = 'browser' | 'token'
type ConnectStage = 'address' | 'auth' | 'authorizing' | 'connected'

function normalizeHost(raw: string): string | null {
  const trimmed = raw.trim()
  if (!trimmed) return null
  const withoutScheme = trimmed.replace(/^https?:\/\//i, '')
  const host = withoutScheme.split(/[/?#]/)[0]?.trim().toLowerCase() ?? ''
  if (!host || /\s/.test(host)) return null
  if (!host.includes('.') && !host.startsWith('localhost')) return null
  return host
}

function providerInitial(host: string): string {
  const first = host.replace(/^www\./, '').charAt(0).toUpperCase()
  return first || 'P'
}

function providerTitle(host: string): string {
  const core = host.replace(/^www\./, '').split('.')[0] ?? host
  return core ? core.charAt(0).toUpperCase() + core.slice(1) : host
}

export function ProviderConnectPanel({
  host,
  connected,
  onChange,
}: {
  host: string
  connected: boolean
  onChange: (next: { providerHost: string; providerConnected: boolean }) => void
}) {
  const { t } = useTranslation(['settings', 'common'])
  const [addressInput, setAddressInput] = useState(host)
  const [tokenInput, setTokenInput] = useState('')
  const [authMode, setAuthMode] = useState<AuthMode>('browser')
  const [error, setError] = useState('')
  const [discovery, setDiscovery] = useState<DiscoveryDocument | null>(null)
  const [working, setWorking] = useState(false)
  const [stage, setStage] = useState<ConnectStage>(() =>
    connected && host ? 'connected' : 'address',
  )
  const loginAttempt = useRef<string | null>(null)

  useEffect(() => () => {
    if (loginAttempt.current) void cancelProviderLogin(loginAttempt.current).catch(() => {})
    loginAttempt.current = null
  }, [])

  const submitAddress = async (event: FormEvent) => {
    event.preventDefault()
    const normalized = normalizeHost(addressInput)
    if (!normalized) {
      setError(t('welcome.provider.errors.invalidHost'))
      return
    }
    setError('')
    if (!backend?.discoverProvider) {
      setError(t('welcome.provider.errors.desktopOnly'))
      return
    }
    setWorking(true)
    try {
      const result = await backend.discoverProvider(addressInput.trim())
      const service = result.discovery
      if (!service.capabilities.nodes) throw new Error(t('welcome.provider.errors.noNodes'))
      const browser = supportsProviderLogin(service)
      const token = service.capabilities.auth?.methods?.includes('bearer_token')
      if (!browser && !token) throw new Error(t('welcome.provider.errors.unsupportedAuth'))
      setAuthMode(browser ? 'browser' : 'token')
      setDiscovery(service)
      onChange({ providerHost: normalized, providerConnected: false })
      setStage('auth')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason))
    } finally {
      setWorking(false)
    }
  }

  const startBrowserSignIn = async () => {
    if (!discovery || working) return
    if (loginAttempt.current) void cancelProviderLogin(loginAttempt.current).catch(() => {})
    const attempt = randomUuid()
    loginAttempt.current = attempt
    setError('')
    setStage('authorizing')
    try {
      const oauthCredentialId = await signInToProvider(discovery, attempt)
      if (loginAttempt.current !== attempt) return
      setWorking(true)
      await addDiscoveredProvider(discovery, { oauthCredentialId })
      onChange({ providerHost: host, providerConnected: true })
      setStage('connected')
    } catch (reason) {
      if (loginAttempt.current !== attempt) return
      setError(reason instanceof Error ? reason.message : String(reason))
      setStage('auth')
    } finally {
      if (loginAttempt.current === attempt) {
        loginAttempt.current = null
        setWorking(false)
      }
    }
  }

  const cancelBrowserSignIn = () => {
    if (loginAttempt.current) void cancelProviderLogin(loginAttempt.current).catch(() => {})
    loginAttempt.current = null
    setStage('auth')
  }

  const submitToken = async (event: FormEvent) => {
    event.preventDefault()
    const value = tokenInput.trim()
    if (!value || !discovery || working) return
    setError('')
    setWorking(true)
    try {
      await addDiscoveredProvider(discovery, { authorization: /^Bearer\s/i.test(value) ? value : `Bearer ${value}` })
      setTokenInput('')
      onChange({ providerHost: host, providerConnected: true })
      setStage('connected')
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : String(reason))
    } finally {
      setWorking(false)
    }
  }

  const resetProvider = () => {
    cancelBrowserSignIn()
    setError('')
    setDiscovery(null)
    setTokenInput('')
    setAuthMode('browser')
    onChange({ providerHost: '', providerConnected: false })
    setStage('address')
  }
  const title = discovery?.provider.name || providerTitle(host)
  const capabilityKeys = ([
    discovery?.capabilities.nodes && 'nodes',
    discovery?.capabilities.ruleSets && 'ruleSets',
    discovery?.capabilities.workspace && 'workspace',
  ] as const).filter((key): key is 'nodes' | 'ruleSets' | 'workspace' => Boolean(key))
  const bearer = discovery?.capabilities.auth?.methods?.includes('bearer_token')

  if (stage === 'connected' && host) {
    return (
      <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-brand/25 bg-brand/[0.05] px-3.5 py-2.5">
        <div className="flex min-w-0 items-center gap-2.5">
          <span
            aria-hidden="true"
            className="flex size-7 shrink-0 items-center justify-center rounded-md bg-brand text-brand-foreground"
          >
            <Check className="size-3.5" strokeWidth={2.5} />
          </span>
          <div className="min-w-0">
            <div className="flex items-center gap-2">
              <span className="truncate text-[13px] font-medium text-foreground">
                {title}
              </span>
              <span className="truncate text-xs text-muted-foreground">{host}</span>
            </div>
            <p className="text-xs text-muted-foreground">
              {t('welcome.provider.connected')}
            </p>
          </div>
        </div>
        <Button size="xs" variant="ghost" onClick={resetProvider} className="text-muted-foreground">
          {t('welcome.provider.changeAccount')}
        </Button>
      </div>
    )
  }

  if (stage === 'address') {
    return (
      <form onSubmit={submitAddress} className="space-y-2">
        <div className="flex items-center gap-2">
          <Input
            aria-label={t('welcome.provider.websiteAria')}
            value={addressInput}
            onChange={(event) => {
              setAddressInput(event.target.value)
              if (error) setError('')
            }}
            placeholder={t('welcome.provider.websitePlaceholder')}
            className="bg-background"
          />
          <Button type="submit" size="sm" disabled={working || !addressInput.trim()}>
            {working ? t('welcome.provider.lookingUp') : t('welcome.provider.continue')}
          </Button>
        </div>
        {error ? (
          <p role="alert" className="text-xs text-destructive">
            {error}
          </p>
        ) : (
          <p className="text-xs text-muted-foreground">
            {t('welcome.provider.hint')}
          </p>
        )}
      </form>
    )
  }

  return (
    <div className="space-y-3">
      {/* Recognized provider info bar */}
      <div className="flex flex-wrap items-center justify-between gap-2.5 rounded-lg border border-border bg-muted/35 px-3 py-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <span
            aria-hidden="true"
            className="flex size-7 shrink-0 items-center justify-center rounded-md border border-border bg-card text-xs font-semibold text-foreground"
          >
            {providerInitial(host)}
          </span>
          <div className="min-w-0">
            <div className="truncate text-[13px] font-medium text-foreground">
              {title}
            </div>
            <div className="truncate text-[11px] text-muted-foreground">{host}</div>
          </div>
        </div>
        <div className="flex items-center gap-1.5">
          {capabilityKeys.map((cap) => (
            <Badge
              key={cap}
              variant="secondary"
              className="h-4.5 px-1.5 text-[11px] font-normal text-muted-foreground"
            >
              {t(`welcome.provider.capabilities.${cap}`)}
            </Badge>
          ))}
          <button
            type="button"
            onClick={resetProvider}
            disabled={working}
            className="ml-1 cursor-pointer text-xs text-muted-foreground transition-colors hover:text-foreground"
          >
            {t('welcome.provider.change')}
          </button>
        </div>
      </div>

      {stage === 'authorizing' ? (
        <div className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-border bg-background px-3.5 py-2.5 text-xs">
          <span className="flex items-center gap-2 text-foreground">
            <LoaderCircle className="size-3.5 animate-spin text-brand" />
            {working ? t('welcome.provider.fetchingNodes') : t('welcome.provider.waitingBrowser')}
          </span>
          <div className="flex items-center gap-1">
            <Button size="xs" variant="ghost" disabled={working} onClick={startBrowserSignIn} className="text-muted-foreground">
              {t('welcome.provider.retrySignIn')}
            </Button>
            <Button size="xs" variant="ghost" disabled={working} onClick={cancelBrowserSignIn} className="text-muted-foreground">
              {t('common:actions.cancel')}
            </Button>
          </div>
        </div>
      ) : authMode === 'browser' ? (
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Button type="button" size="sm" onClick={startBrowserSignIn}>
            <ExternalLink data-icon="inline-start" />
            {t('welcome.provider.signInBrowser')}
          </Button>
          {bearer && <button
            type="button"
            onClick={() => {
              setError('')
              setAuthMode('token')
            }}
            className="inline-flex cursor-pointer items-center gap-1.5 text-xs text-muted-foreground transition-colors hover:text-foreground"
          >
            <KeyRound className="size-3" />
            {t('welcome.provider.useToken')}
          </button>}
        </div>
      ) : (
        <form onSubmit={submitToken} className="space-y-2">
          <div className="flex items-center gap-2">
            <Input
              type="password"
              aria-label={t('welcome.provider.tokenAria')}
              value={tokenInput}
              onChange={(event) => {
                setTokenInput(event.target.value)
                if (error) setError('')
              }}
              placeholder={t('welcome.provider.tokenPlaceholder')}
              className="bg-background"
            />
            <Button type="submit" size="sm" disabled={working || !tokenInput.trim()}>
              {t('common:actions.connect')}
            </Button>
          </div>
          <div className="flex items-center justify-between gap-2">
            {error ? (
              <p role="alert" className="text-xs text-destructive">
                {error}
              </p>
            ) : null}
            {discovery && supportsProviderLogin(discovery) && <button
              type="button"
              onClick={() => {
                setError('')
                setAuthMode('browser')
              }}
              className="shrink-0 cursor-pointer text-xs text-muted-foreground transition-colors hover:text-foreground"
            >
              {t('welcome.provider.useBrowser')}
            </button>}
          </div>
        </form>
      )}
      {error && authMode === 'browser' && <p role="alert" className="text-xs text-destructive">{error}</p>}
    </div>
  )
}
