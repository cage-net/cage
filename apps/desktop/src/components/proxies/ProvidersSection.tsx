import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { randomUuid } from '@/lib/uuid'
import {
  Compass,
  ExternalLink,
  Pencil,
  Plus,
  QrCode,
  RefreshCw,
  SlidersHorizontal,
  Trash2,
  X,
} from 'lucide-react'
import type {
  Provider,
  ProviderDiscoveryResult,
  ProviderSnapshot,
  ProviderUpdate,
  Settings,
} from '@/types'
import { ProviderUpdateFields } from './ProviderUpdateFields'
import { providerUpdateLabel, useProviders } from '@/lib/providers'
import { formatDate, formatDateTime } from '@/lib/format'
import { backend } from '@/lib/backend'
import { addDiscoveredProvider, cancelProviderLogin, signInToProvider, supportsProviderLogin } from '@/lib/provider-login'
import { consumeProviderAppLink, useProviderAppLink } from '@/lib/app-links'
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Field } from '@/components/common/Field'
import { QrCodeDialog } from '@/components/common/QrCodeDialog'
import { PageActions } from '@/components/layout/PageActions'
import { SourceSectionCard } from '@/components/common/SourceSection'
import {
  Sheet,
  SheetContent,
  SheetTitle,
  SheetDescription,
} from '@/components/ui/sheet'

const PROVIDER_FORMAT_VALUES = [
  'auto',
  'clash-domain',
  'clash-ipcidr',
  'clash-classical',
  'sing-box-json',
  'sing-box-srs',
  'geoip-mmdb',
  'geosite-dat',
  'asn-mmdb',
] as const

const DISMISSED_NOTICES_KEY = 'cage-dismissed-provider-notices'

function loadDismissedNotices(): Set<string> {
  try {
    const raw = localStorage.getItem(DISMISSED_NOTICES_KEY)
    const parsed = raw ? JSON.parse(raw) : []
    return new Set(Array.isArray(parsed) ? parsed.filter((v): v is string => typeof v === 'string') : [])
  } catch {
    return new Set()
  }
}

function saveDismissedNotices(ids: Set<string>) {
  try {
    localStorage.setItem(DISMISSED_NOTICES_KEY, JSON.stringify(Array.from(ids).slice(-200)))
  } catch {
    /* ignore storage errors */
  }
}

function formatBytesCompact(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B'
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let val = bytes
  let idx = 0
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024
    idx++
  }
  return `${val >= 100 || idx === 0 ? val.toFixed(0) : val.toFixed(1)} ${units[idx]}`
}

function suggestUniqueId(existing: Provider[], preferred?: string): string {
  const reserved = new Set(['local', 'all', 'direct', 'reject', 'pass', 'cage'])
  const raw = (preferred ?? '')
    .trim()
    .toLowerCase()
    .replace(/[^a-z0-9_-]+/g, '-')
    .replace(/^[^a-z]+/, '')
    .slice(0, 28)
  const base = raw && !reserved.has(raw) ? raw : `p${randomUuid().replaceAll('-', '').slice(0, 12)}`
  const taken = new Set(existing.map((p) => p.id.toLowerCase()))
  if (!taken.has(base)) return base
  for (let i = 2; i < 100; i++) {
    const candidate = `${base.slice(0, 28)}-${i}`
    if (!taken.has(candidate)) return candidate
  }
  return `p${randomUuid().replaceAll('-', '').slice(0, 12)}`
}

function AccountSummary({ snapshot }: { snapshot?: ProviderSnapshot }) {
  const { t } = useTranslation('proxies')
  const account = snapshot?.meta?.account
  const ui = snapshot?.meta?.userinfo
  if (!account && !ui) return null
  const used =
    account?.usedBytes ??
    (ui && (ui.upload !== undefined || ui.download !== undefined)
      ? (ui.upload ?? 0) + (ui.download ?? 0)
      : undefined)
  const quota = account?.quotaBytes ?? (ui?.total && ui.total > 0 ? ui.total : undefined)
  const expiresAt = account?.expiresAt ?? (ui?.expire && ui.expire > 0 ? ui.expire : undefined)
  const resetAt = account?.periodResetAt
  const pct = quota && used !== undefined ? Math.min(100, Math.round((used / quota) * 100)) : null

  return (
    <div className="mt-2 space-y-1.5 rounded-lg border border-border/70 bg-muted/25 px-3 py-2">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <span className="font-medium text-foreground">
          {account?.planName ? `${account.planName} · ` : ''}
          {used !== undefined
            ? quota
              ? t('providers.account.usedOfQuota', { used: formatBytesCompact(used), quota: formatBytesCompact(quota), percent: pct })
              : t('providers.account.usedUnlimited', { used: formatBytesCompact(used) })
            : quota
              ? t('providers.account.totalQuota', { quota: formatBytesCompact(quota) })
              : t('providers.account.infoFallback')}
        </span>
        <div className="flex flex-wrap items-center gap-2 text-[11px] text-muted-foreground">
          {account?.status && account.status !== 'active' && (
            <span className="rounded bg-amber-500/15 px-1.5 py-0.5 text-amber-600 dark:text-amber-400">
              {t(
                account.status === 'quota_exceeded'
                  ? 'providers.account.statusQuotaExceeded'
                  : account.status === 'expired'
                    ? 'providers.account.statusExpired'
                    : 'providers.account.statusDisabled',
              )}
            </span>
          )}
          {resetAt && <span>{t('providers.account.resetsAt', { date: formatDate(resetAt * 1000) })}</span>}
          {expiresAt && <span>{t('providers.account.expiresAt', { date: formatDate(expiresAt * 1000) })}</span>}
        </div>
      </div>
      {pct !== null && (
        <div className="h-1.5 w-full overflow-hidden rounded-full bg-foreground/10">
          <div
            className={
              pct >= 95
                ? 'h-full bg-destructive transition-all'
                : pct >= 80
                  ? 'h-full bg-amber-500 transition-all'
                  : 'h-full bg-foreground/70 transition-all'
            }
            style={{ width: `${pct}%` }}
          />
        </div>
      )}
    </div>
  )
}

export function ProvidersSection({
  settings,
  busy: working,
  supported,
  updateSupported,
  onUpdate,
}: {
  settings: Settings
  busy: boolean
  supported: boolean
  updateSupported: boolean
  onUpdate: (patch: Partial<Settings>) => Promise<string | null>
}) {
  const { t } = useTranslation(['proxies', 'common'])
  const providerFormats = PROVIDER_FORMAT_VALUES.map((value) => ({
    value,
    label: t(`providers.formats.${value}`),
  }))
  const busy = working || !supported
  const providers = settings.providers ?? []
  const remote = useProviders(providers)
  const [draft, setDraft] = useState<Provider | null>(null)
  const [fromAppLink, setFromAppLink] = useState(false)
  const [requiresBearer, setRequiresBearer] = useState(false)
  const appLink = useProviderAppLink()
  const [error, setError] = useState<string | null>(null)
  const [saving, setSaving] = useState(false)
  const [deleting, setDeleting] = useState<string | null>(null)
  const [qrProvider, setQrProvider] = useState<Provider | null>(null)
  const [updateDraft, setUpdateDraft] = useState<ProviderUpdate | null>(null)
  const [dismissedNotices, setDismissedNotices] = useState<Set<string>>(() => loadDismissedNotices())

  const [discoverOpen, setDiscoverOpen] = useState(false)
  const [discoverTarget, setDiscoverTarget] = useState('')
  const [discoverAuth, setDiscoverAuth] = useState('')
  const [discovering, setDiscovering] = useState(false)
  const [discoverError, setDiscoverError] = useState<string | null>(null)
  const [discovered, setDiscovered] = useState<ProviderDiscoveryResult | null>(null)
  const loginAttempt = useRef<string | null>(null)
  const [nowSecs] = useState(() => Math.floor(Date.now() / 1000))
  const insecureAppLink = fromAppLink && /^http:\/\//i.test(draft?.url.trim() ?? '')

  useEffect(() => () => {
    if (loginAttempt.current) void cancelProviderLogin(loginAttempt.current).catch(() => {})
    loginAttempt.current = null
  }, [])

  useEffect(() => {
    if (!appLink || working || saving || discovering || !consumeProviderAppLink(appLink)) return
    setError(null)
    setDiscoverAuth('')
    setDiscoverError(null)
    setDiscovered(null)
    if (appLink.kind === 'discoverProvider') {
      setDraft(null)
      setDiscoverTarget(appLink.host)
      setDiscoverOpen(true)
      return
    }
    setDiscoverOpen(false)
    setFromAppLink(true)
    setRequiresBearer(appLink.authMode === 'bearer')
    setDraft({
      id: suggestUniqueId(providers, appLink.id ?? undefined),
      name: appLink.name?.trim() || appLink.host,
      url: appLink.url,
      format: PROVIDER_FORMAT_VALUES.find((value) => value === appLink.format) ?? 'auto',
      updateIntervalHours: appLink.interval ?? 24,
    })
  }, [appLink, discovering, providers, saving, working])

  const dismissNotice = (key: string) => {
    setDismissedNotices((prev) => {
      const next = new Set(prev)
      next.add(key)
      saveDismissedNotices(next)
      return next
    })
  }

  const outboundOptions = [
    ...(settings.proxyGroups ?? []).map((group) => ({ value: group.name, label: group.name })),
    ...settings.proxies.map((proxy) => ({ value: proxy.id ?? proxy.name, label: proxy.name })),
    ...remote.proxies.map((proxy) => ({
      value: proxy.name,
      label: `${proxy.providerName} · ${proxy.displayName ?? proxy.name}`,
    })),
    ...(settings.endpoints ?? []).map((endpoint) => ({ value: endpoint.name, label: endpoint.name })),
  ]
  const updateError = (value?: ProviderUpdate) =>
    value && value.mode !== 'direct' && !value.outbound.trim() ? t('providers.update.selectOutboundError') : null

  const saveUpdate = async () => {
    if (!updateDraft || saving) return
    const problem = updateError(updateDraft)
    if (problem) {
      setError(problem)
      return
    }
    setSaving(true)
    setError(null)
    try {
      const err = await onUpdate({ providerUpdate: updateDraft })
      if (err) setError(err)
      else setUpdateDraft(null)
    } finally {
      setSaving(false)
    }
  }

  const save = async () => {
    if (!draft || saving) return
    setSaving(true)
    setError(null)
    try {
      const next = {
        ...draft,
        name: draft.name.trim(),
        url: draft.url.trim(),
        userAgent: draft.userAgent?.trim() || undefined,
        authorization: draft.authorization?.trim() || undefined,
      }
      if (!next.name || !/^https?:\/\//i.test(next.url)) {
        setError(t('providers.errors.nameAndUrlRequired'))
        return
      }
      if (fromAppLink && requiresBearer && !/^Bearer\s+\S+$/i.test(next.authorization ?? '')) {
        setError(t('providers.errors.bearerRequired'))
        return
      }
      const updateProblem = updateError(next.providerUpdate)
      if (updateProblem) {
        setError(updateProblem)
        return
      }
      if (fromAppLink && providers.some((p) => p.id === next.id)) {
        next.id = suggestUniqueId(providers, next.id)
      }
      const problem = await onUpdate({
        providers: !fromAppLink && providers.some((p) => p.id === next.id)
          ? providers.map((p) => (p.id === next.id ? next : p))
          : [...providers, next],
      })
      if (problem) {
        setError(problem)
        return
      }
      setDraft(null)
      await remote.update(next.id)
    } finally {
      setSaving(false)
    }
  }

  const runDiscover = async () => {
    if (busy || !backend?.discoverProvider || !discoverTarget.trim() || discovering) return
    setDiscovering(true)
    setDiscoverError(null)
    try {
      const result = await backend.discoverProvider(discoverTarget.trim(), discoverAuth.trim() || undefined)
      setDiscovered(result)
    } catch (reason) {
      setDiscovered(null)
      setDiscoverError(String(reason))
    } finally {
      setDiscovering(false)
    }
  }

  const authorizeDiscovery = async () => {
    if (!discovered || discovering) return
    const attempt = randomUuid()
    loginAttempt.current = attempt
    setDiscovering(true)
    setDiscoverError(null)
    try {
      const oauthCredentialId = await signInToProvider(discovered.discovery, attempt)
      if (loginAttempt.current !== attempt) return
      await addDiscoveredProvider(discovered.discovery, { oauthCredentialId })
      setDiscoverOpen(false)
    } catch (reason) {
      if (loginAttempt.current === attempt) setDiscoverError(reason instanceof Error ? reason.message : String(reason))
    } finally {
      if (loginAttempt.current === attempt) {
        loginAttempt.current = null
        setDiscovering(false)
      }
    }
  }

  const openDraftFromDiscovery = (params: {
    preferredId?: string
    name: string
    url: string
    authorization?: string
    intervalHours?: number
  }) => {
    setDiscoverOpen(false)
    setError(null)
    setFromAppLink(false)
    setRequiresBearer(false)
    setDraft({
      id: suggestUniqueId(providers, params.preferredId),
      name: params.name,
      url: params.url,
      format: 'auto',
      authorization: params.authorization?.trim() || undefined,
      updateIntervalHours: params.intervalHours ?? 24,
    })
  }

  return (
    <section className="space-y-3">
      <PageActions>
        {backend?.discoverProvider && (
          <Button
            size="sm"
            variant="outline"
            disabled={busy || saving}
            onClick={() => {
              setDiscoverError(null)
              setDiscoverOpen(true)
            }}
          >
            <Compass data-icon="inline-start" />
            {t('providers.discoverButton')}
          </Button>
        )}
        <Button
          size="sm"
          variant="outline"
          disabled={busy || saving || !updateSupported}
          onClick={() => {
            setError(null)
            setUpdateDraft(settings.providerUpdate ?? { mode: 'direct' })
          }}
        >
          <SlidersHorizontal data-icon="inline-start" />
          {t('providers.updateSettingsButton')}
        </Button>
        <Button
          size="sm"
          disabled={busy || saving}
          onClick={() => {
            setError(null)
            setFromAppLink(false)
            setRequiresBearer(false)
            setDraft({
              id: suggestUniqueId(providers),
              name: '',
              url: '',
              updateIntervalHours: 24,
            })
          }}
        >
          <Plus data-icon="inline-start" />
          {t('providers.addButton')}
        </Button>
      </PageActions>
      {!supported && (
        <p role="alert" className="text-sm text-muted-foreground">
          {t('providers.unsupportedAlert')}
        </p>
      )}
      <p className="text-xs text-muted-foreground">
        {t('providers.intro')}
      </p>
      <p className="text-xs text-muted-foreground">
        {t('providers.defaultUpdateOutbound', { label: providerUpdateLabel(settings.providerUpdate) })}
      </p>
      {(error || remote.error) && (
        <p role="alert" className="text-sm text-destructive">
          {error || remote.error}
        </p>
      )}
      <SourceSectionCard title={t('common:labels.local')} badge={t('common:labels.editable')}>
        <div className="px-4 py-3 text-xs text-muted-foreground">
          {t('providers.nodes', { count: settings.proxies.length })} · {t('providers.ruleSets', { count: settings.ruleSets?.length ?? 0 })} ·{' '}
          {t('providers.scripts', { count: settings.scripts?.length ?? 0 })}
        </div>
      </SourceSectionCard>
      {providers.map((provider) => {
        const snapshot = remote.snapshots.find(
          (s) => s.id === provider.id && s.url === provider.url,
        )
        const providerMeta = snapshot?.meta?.provider
        const ruleSetMeta = snapshot?.meta?.ruleSet
        const homepageUrl = providerMeta?.homepageUrl ?? snapshot?.meta?.webPageUrl
        const supportUrl = providerMeta?.supportUrl ?? snapshot?.meta?.supportUrl
        const activeNotices = (providerMeta?.notices ?? []).filter(
          (n) =>
            (n.expiresAt === undefined || n.expiresAt > nowSecs) &&
            !dismissedNotices.has(`${provider.id}:${n.id}`),
        )
        return (
          <SourceSectionCard
            key={provider.id}
            title={provider.name}
            badge={ruleSetMeta?.version ? t('badges.remoteVersion', { version: ruleSetMeta.version }) : t('badges.remoteReadOnly')}
            tone={snapshot?.error ? 'warning' : 'default'}
            action={
              <div className="flex gap-1">
                <Button
                  size="icon-sm"
                  variant="ghost"
                  title={t('providers.qrTitle')}
                  aria-label={t('providers.qrAria', { name: provider.name })}
                  disabled={!provider.url}
                  onClick={() => setQrProvider(provider)}
                >
                  <QrCode />
                </Button>
                <Button
                  size="icon-sm"
                  variant="ghost"
                  aria-label={t('providers.updateAria', { name: provider.name })}
                  disabled={busy || !!remote.updating}
                  onClick={() => void remote.update(provider.id)}
                >
                  <RefreshCw
                    className={remote.updating === provider.id ? 'animate-spin' : ''}
                  />
                </Button>
                <Button
                  size="icon-sm"
                  variant="ghost"
                  aria-label={t('providers.editAria', { name: provider.name })}
                  disabled={busy}
                  onClick={() => {
                    setError(null)
                    setFromAppLink(false)
                    setRequiresBearer(false)
                    setDraft({ ...provider })
                  }}
                >
                  <Pencil />
                </Button>
                <Button
                  size="icon-sm"
                  variant="ghost"
                  aria-label={t('providers.deleteAria', { name: provider.name })}
                  disabled={busy || !!remote.updating}
                  onClick={() => setDeleting(provider.id)}
                >
                  <Trash2 />
                </Button>
              </div>
            }
          >
            <div className="space-y-1.5 px-4 py-3 text-xs text-muted-foreground">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <p>
                  {t('providers.nodes', { count: snapshot?.resources.proxies.length ?? 0 })} ·{' '}
                  {t('providers.ruleSets', { count: snapshot?.resources.ruleSets.length ?? 0 })} ·{' '}
                  {t('providers.scripts', { count: snapshot?.resources.scripts?.length ?? 0 })}
                  {ruleSetMeta?.sha256 ? ` · ${ruleSetMeta.sha256.slice(0, 8)}` : ''}
                </p>
                {(homepageUrl || supportUrl) && (
                  <div className="flex items-center gap-3">
                    {homepageUrl && (
                      <a
                        href={homepageUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-foreground/80 underline-offset-2 hover:text-foreground hover:underline"
                      >
                        {t('providers.website')}
                        <ExternalLink className="size-3" />
                      </a>
                    )}
                    {supportUrl && (
                      <a
                        href={supportUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-1 text-foreground/80 underline-offset-2 hover:text-foreground hover:underline"
                      >
                        {t('providers.support')}
                        <ExternalLink className="size-3" />
                      </a>
                    )}
                  </div>
                )}
              </div>
              <p>
                {snapshot?.lastUpdatedAt
                  ? t('providers.lastUpdated', { time: formatDateTime(snapshot.lastUpdatedAt * 1000) })
                  : t('providers.notFetchedYet')}{' '}
                ·{' '}
                {provider.updateIntervalHours
                  ? t('providers.updateInterval', { count: provider.updateIntervalHours })
                  : t('providers.manualUpdateOnly')}
              </p>
              <p>
                {t('providers.updateOutboundLine', {
                  label: provider.providerUpdate
                    ? providerUpdateLabel(provider.providerUpdate)
                    : t('providers.inheritGlobalValue', { label: providerUpdateLabel(settings.providerUpdate) }),
                })}
              </p>
              {snapshot?.lastUpdatedVia && (
                <p>
                  {t('providers.lastUpdatedVia', {
                    label: snapshot.lastUpdatedVia === 'DIRECT'
                      ? t('common:route.direct')
                      : outboundOptions.find((option) => option.value === snapshot.lastUpdatedVia)
                          ?.label ?? snapshot.lastUpdatedVia,
                  })}
                </p>
              )}
              <AccountSummary snapshot={snapshot} />
              {activeNotices.length > 0 && (
                <div className="space-y-1.5 pt-1">
                  {activeNotices.map((notice) => {
                    const noticeKey = `${provider.id}:${notice.id}`
                    return (
                      <div
                        key={noticeKey}
                        className={
                          notice.level === 'critical'
                            ? 'flex items-start justify-between gap-2 rounded-lg border border-destructive/40 bg-destructive/10 px-3 py-2 text-foreground'
                            : notice.level === 'warn'
                              ? 'flex items-start justify-between gap-2 rounded-lg border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-foreground'
                              : 'flex items-start justify-between gap-2 rounded-lg border border-border bg-muted/40 px-3 py-2 text-foreground'
                        }
                      >
                        <div className="min-w-0 space-y-0.5">
                          <div className="font-medium">{notice.title}</div>
                          <div className="text-muted-foreground">{notice.message}</div>
                          {notice.url && (
                            <a
                              href={notice.url}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-1 text-[11px] underline underline-offset-2"
                            >
                              {t('providers.noticeDetails')}
                              <ExternalLink className="size-3" />
                            </a>
                          )}
                        </div>
                        <Button
                          size="icon-sm"
                          variant="ghost"
                          aria-label={t('providers.dismissNoticeAria')}
                          onClick={() => dismissNotice(noticeKey)}
                        >
                          <X className="size-3.5" />
                        </Button>
                      </div>
                    )
                  })}
                </div>
              )}
              {snapshot?.error && (
                <p role="alert" className="text-amber-600 dark:text-amber-400">
                  {snapshot.error}
                  {snapshot.lastUpdatedAt ? t('providers.usingLastValidSuffix') : ''}
                  {snapshot.stopAutoRefresh ? t('providers.autoRefreshPausedSuffix') : ''}
                  {snapshot.errorActionUrl && (
                    <>
                      {' · '}
                      <a
                        href={snapshot.errorActionUrl}
                        target="_blank"
                        rel="noreferrer"
                        className="inline-flex items-center gap-0.5 underline underline-offset-2"
                      >
                        {t('providers.resolveAction')}
                        <ExternalLink className="size-3" />
                      </a>
                    </>
                  )}
                </p>
              )}
              {deleting === provider.id && (
                <div className="flex items-center gap-2 pt-2">
                  <span>{t('providers.confirmDeleteMessage')}</span>
                  <Button
                    size="sm"
                    variant="destructive"
                    disabled={busy}
                    onClick={async () => {
                      const problem = await onUpdate({
                        providers: providers.filter((p) => p.id !== provider.id),
                      })
                      if (problem) setError(problem)
                      else setDeleting(null)
                    }}
                  >
                    {t('common:actions.delete')}
                  </Button>
                  <Button size="sm" variant="outline" onClick={() => setDeleting(null)}>
                    {t('common:actions.cancel')}
                  </Button>
                </div>
              )}
            </div>
          </SourceSectionCard>
        )
      })}
      <Sheet
        open={discoverOpen}
        onOpenChange={(open) => {
          if (!open && !discovering) setDiscoverOpen(false)
        }}
      >
        <SheetContent>
          <div className="border-b border-border p-5 pr-12">
            <SheetTitle>{t('providers.discover.title')}</SheetTitle>
          </div>
          <div className="space-y-4 p-5">
            <Field id="discover-target" label={t('providers.discover.targetLabel')}>
              <Input
                id="discover-target"
                value={discoverTarget}
                onChange={(e) => setDiscoverTarget(e.target.value)}
                placeholder="provider.example.com"
                onKeyDown={(e) => {
                  if (e.key === 'Enter') void runDiscover()
                }}
              />
            </Field>
            <Field
              id="discover-auth"
              label={t('providers.discover.authLabel')}
              hint={t('providers.discover.authHint')}
            >
              <Input
                id="discover-auth"
                type="password"
                autoComplete="off"
                value={discoverAuth}
                onChange={(e) => setDiscoverAuth(e.target.value)}
                placeholder="Bearer …"
              />
            </Field>
            <Button
              disabled={busy || discovering || !discoverTarget.trim()}
              onClick={() => void runDiscover()}
            >
              {t(discovering ? 'providers.discover.discovering' : 'providers.discover.discoverButton')}
            </Button>
            {!supported && <p role="status" className="text-sm text-muted-foreground">{t('providers.discover.unavailable')}</p>}
            {discoverError && (
              <p role="alert" className="text-sm text-destructive">
                {discoverError}
              </p>
            )}
            {discovered && (
              <div className="space-y-4 border-t border-border pt-4">
                <div className="space-y-1">
                  <div className="text-sm font-semibold text-foreground">
                    {discovered.discovery.provider.name || discovered.discovery.issuer}
                  </div>
                  <div className="font-mono text-xs text-muted-foreground">
                    {discovered.discovery.issuer}
                  </div>
                </div>
                {discovered.discovery.capabilities.nodes && (
                  <div className="flex items-center justify-between gap-2 rounded-lg border border-border p-3">
                    <div className="min-w-0 text-xs">
                      <div className="font-medium text-foreground">{t('providers.discover.nodesCapability')}</div>
                      <div className="truncate font-mono text-muted-foreground">
                        {discovered.discovery.capabilities.nodes.endpoint}
                      </div>
                    </div>
                    {supportsProviderLogin(discovered.discovery) && (
                      <Button size="sm" disabled={discovering} onClick={() => void authorizeDiscovery()}>
                        {t(discovering ? 'common:actions.connecting' : 'providers.discover.signInBrowser')}
                      </Button>
                    )}
                    <Button
                      size="sm"
                      variant="outline"
                      disabled={discovering}
                      onClick={() =>
                        openDraftFromDiscovery({
                          preferredId: discovered.discovery.provider.id,
                          name: discovered.discovery.provider.name || t('providers.discover.defaultProviderName'),
                          url: discovered.discovery.capabilities.nodes!.endpoint,
                          authorization: discoverAuth,
                          intervalHours:
                            discovered.discovery.provider.updateIntervalHours ?? 12,
                        })
                      }
                    >
                      {t('providers.discover.connectNodes')}
                    </Button>
                  </div>
                )}
                {discovered.discovery.capabilities.ruleSets && (
                  <div className="space-y-2">
                    <div className="flex items-center justify-between gap-2">
                      <span className="text-xs font-medium text-foreground">
                        {t('providers.discover.ruleSetCatalog')}
                        {discovered.ruleSetCatalog
                          ? t('providers.discover.ruleSetCatalogCount', { count: discovered.ruleSetCatalog.ruleSets.length })
                          : ''}
                      </span>
                      {discovered.ruleSetCatalog?.bundleUrl &&
                        discovered.ruleSetCatalog.ruleSets.length > 1 && (
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() =>
                              openDraftFromDiscovery({
                                preferredId: `${discovered.discovery.provider.id ?? 'rules'}-rules`,
                                name: t('providers.discover.allRuleSetsName', { provider: discovered.discovery.provider.name ?? t('providers.discover.defaultHostedPrefix') }),
                                url: discovered.ruleSetCatalog!.bundleUrl!,
                                authorization: discoverAuth,
                                intervalHours: 24,
                              })
                            }
                          >
                            {t('providers.discover.subscribeAll')}
                          </Button>
                        )}
                    </div>
                    {discovered.catalogError && (
                      <p className="text-xs text-amber-600 dark:text-amber-400">
                        {discovered.catalogError}
                      </p>
                    )}
                    {discovered.ruleSetCatalog &&
                      discovered.ruleSetCatalog.ruleSets.length === 0 && (
                        <p className="text-xs text-muted-foreground">
                          {t('providers.discover.emptyCatalog')}
                        </p>
                      )}
                    {discovered.ruleSetCatalog?.ruleSets.map((entry) => (
                      <div
                        key={entry.id}
                        className="flex items-center justify-between gap-2 rounded-lg border border-border/80 px-3 py-2"
                      >
                        <div className="min-w-0 text-xs">
                          <div className="font-medium text-foreground">
                            {entry.name}
                            {entry.version ? (
                              <span className="ml-1.5 font-mono text-[11px] text-muted-foreground">
                                v{entry.version}
                              </span>
                            ) : null}
                          </div>
                          <div className="truncate text-muted-foreground">
                            {entry.description || entry.id}
                            {entry.ruleCount !== undefined ? t('providers.discover.ruleCount', { count: entry.ruleCount }) : ''}
                          </div>
                        </div>
                        <Button
                          size="sm"
                          variant="outline"
                          onClick={() =>
                            openDraftFromDiscovery({
                              preferredId: entry.id,
                              name: entry.name,
                              url: entry.url,
                              authorization:
                                entry.visibility === 'private' ? discoverAuth : undefined,
                              intervalHours: 24,
                            })
                          }
                        >
                          {t('common:actions.add')}
                        </Button>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            )}
          </div>
        </SheetContent>
      </Sheet>
      <Sheet
        open={draft !== null}
        onOpenChange={(open) => {
          if (!open && !saving) setDraft(null)
        }}
      >
        <SheetContent>
          {draft && (
            <>
              <div className="border-b border-border p-5 pr-12">
                <SheetTitle>
                  {t(!fromAppLink && providers.some((p) => p.id === draft.id) ? 'providers.sheet.editTitle' : 'providers.sheet.addTitle')}
                </SheetTitle>
                <SheetDescription className="mt-1">
                  {t('providers.sheet.description')}
                </SheetDescription>
              </div>
              <div className="space-y-4 p-5">
                <Field id="provider-name" label={t('providers.sheet.nameLabel')}>
                  <Input
                    id="provider-name"
                    value={draft.name}
                    onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                  />
                </Field>
                <Field id="provider-url" label={t('providers.sheet.urlLabel')}>
                  <Input
                    id="provider-url"
                    value={draft.url}
                    onChange={(e) => setDraft({ ...draft, url: e.target.value })}
                    placeholder="https://"
                  />
                </Field>
                {insecureAppLink && <p className="text-sm text-amber-700 dark:text-amber-400">{t('providers.sheet.insecureHttpWarning')}</p>}
                <Field id="provider-format" label={t('providers.sheet.formatLabel')}>
                  <Select
                    value={draft.format ?? 'auto'}
                    items={providerFormats}
                    onValueChange={(value) => {
                      if (value) setDraft({ ...draft, format: value })
                    }}
                  >
                    <SelectTrigger id="provider-format" className="w-full">
                      <SelectValue />
                    </SelectTrigger>
                    <SelectContent>
                      {providerFormats.map(({ value, label }) => (
                        <SelectItem key={value} value={value}>
                          {label}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                </Field>
                {updateSupported && (
                  <ProviderUpdateFields
                    id="provider-update"
                    value={draft.providerUpdate}
                    inherited={settings.providerUpdate ?? null}
                    options={outboundOptions}
                    onChange={(providerUpdate) => setDraft({ ...draft, providerUpdate })}
                  />
                )}
                <Field id="provider-user-agent" label="User-Agent" hint={t('providers.sheet.userAgentHint')}>
                  <Input
                    id="provider-user-agent"
                    value={draft.userAgent ?? ''}
                    placeholder={t('providers.sheet.userAgentPlaceholder')}
                    onChange={(event) =>
                      setDraft({ ...draft, userAgent: event.target.value })
                    }
                  />
                </Field>
                <Field
                  id="provider-authorization"
                  label={t('providers.sheet.accessTokenLabel')}
                  hint={t('providers.sheet.accessTokenHint')}
                >
                  <Input
                    id="provider-authorization"
                    type="password"
                    autoComplete="off"
                    value={draft.authorization ?? ''}
                    onChange={(event) =>
                      setDraft({ ...draft, authorization: event.target.value })
                    }
                  />
                </Field>
                <Field
                  id="provider-interval"
                  label={t('providers.sheet.intervalLabel')}
                >
                  <Input
                    id="provider-interval"
                    type="number"
                    min={0}
                    max={8760}
                    value={draft.updateIntervalHours}
                    onChange={(e) =>
                      setDraft({
                        ...draft,
                        updateIntervalHours: Number(e.target.value),
                      })
                    }
                  />
                </Field>
                {error && (
                  <p role="alert" className="text-sm text-destructive">
                    {error}
                  </p>
                )}
                <Button disabled={busy || saving} onClick={() => void save()}>
                  {saving ? t('common:actions.saving') : t(insecureAppLink ? 'providers.sheet.addAnyway' : 'providers.sheet.saveAndUpdate')}
                </Button>
                {!supported && <p role="status" className="text-sm text-muted-foreground">{t('providers.discover.unavailable')}</p>}
              </div>
            </>
          )}
        </SheetContent>
      </Sheet>
      <Sheet
        open={updateDraft !== null}
        onOpenChange={(open) => {
          if (!open && !saving) setUpdateDraft(null)
        }}
      >
        <SheetContent>
          <div className="border-b border-border p-5 pr-12">
            <SheetTitle>{t('providers.globalUpdateSheet.title')}</SheetTitle>
            <SheetDescription className="mt-1">
              {t('providers.globalUpdateSheet.description')}
            </SheetDescription>
          </div>
          {updateDraft && (
            <div className="space-y-4 p-5">
              <ProviderUpdateFields
                id="global-provider-update"
                value={updateDraft}
                options={outboundOptions}
                onChange={(value) => setUpdateDraft(value ?? { mode: 'direct' })}
              />
              {error && (
                <p role="alert" className="text-sm text-destructive">
                  {error}
                </p>
              )}
              <Button disabled={busy || saving} onClick={() => void saveUpdate()}>
                {t(saving ? 'common:actions.saving' : 'common:actions.save')}
              </Button>
            </div>
          )}
        </SheetContent>
      </Sheet>
      <QrCodeDialog
        open={qrProvider !== null}
        onClose={() => setQrProvider(null)}
        title={t('providers.qrTitle')}
        description={qrProvider?.name}
        value={qrProvider?.url}
        qrTitle={qrProvider ? t('providers.qrAria', { name: qrProvider.name }) : ''}
        note={t('providers.qrNote')}
        tooLongMessage={t('providers.qrTooLong')}
      />
    </section>
  )
}
