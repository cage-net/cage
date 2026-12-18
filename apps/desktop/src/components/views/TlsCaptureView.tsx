import { useCallback, useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useRouteTab } from '@/hooks/use-route-tab'
import { Plus, X } from 'lucide-react'
import type { ProxyStatus } from '@/types'
import { backend } from '@/lib/backend'
import { formatDate } from '@/lib/format'
import { captureCall, captureMocked } from '@/lib/mock/mock-capture'
import { isMacDesktop } from '@/lib/platform'
import { usePageVisible } from '@/hooks/use-page-visible'
import { downloadCapture, type CaptureRequest, type CaptureSettings, type CaptureStatus } from '@/lib/tls-capture'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { Switch } from '@/components/ui/switch'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { PageTabs } from '@/components/layout/PageTabs'
import { PageActions } from '@/components/layout/PageActions'

type ManagementRequest = CaptureRequest | { operation: 'installCertificate'; expectedVersion: number; fingerprint: string }
type Confirmation = { title: string; description: string; request: ManagementRequest }
const emptySettings: CaptureSettings = { enabled: false, mode: 'include', include: [], exclude: [] }
const sameScope = (a: CaptureSettings, b: CaptureSettings) => a.mode === b.mode && a.include.join('\n') === b.include.join('\n') && a.exclude.join('\n') === b.exclude.join('\n')

function DomainList({ label, domains, disabled, onChange }: { label: string; domains: string[]; disabled: boolean; onChange: (domains: string[]) => void }) {
  const { t } = useTranslation(['connections', 'common'])
  const [value, setValue] = useState('')
  function add() {
    const added = value.split(/[\s,]+/).map((domain) => domain.trim().toLowerCase()).filter(Boolean)
    if (added.length) onChange([...new Set([...domains, ...added])])
    setValue('')
  }
  return (
    <div className="space-y-2">
      <div className="font-medium">{label}</div>
      <div className="flex gap-2">
        <Input aria-label={t('tls.settings.addToListAria', { label })} disabled={disabled} value={value} placeholder={t('tls.settings.domainPlaceholder')} className="font-mono text-xs" onChange={(event) => setValue(event.target.value)} onKeyDown={(event) => { if (event.key === 'Enter') { event.preventDefault(); add() } }} />
        <Button size="sm" variant="outline" disabled={disabled || !value.trim()} onClick={add}><Plus data-icon="inline-start" />{t('common:actions.add')}</Button>
      </div>
      {domains.length ? <ul aria-label={label} className="max-h-72 overflow-auto">
        {domains.map((domain) => (
          <li key={domain} className="group/domain flex h-7 items-center justify-between rounded px-2 font-mono text-xs even:bg-foreground/[0.03]">
            <span className="min-w-0 select-text truncate">{domain}</span>
            <Button variant="ghost" size="icon-xs" aria-label={t('tls.settings.removeDomainAria', { domain })} title={t('common:actions.remove')} disabled={disabled} className="opacity-0 group-hover/domain:opacity-100 focus-visible:opacity-100" onClick={() => onChange(domains.filter((item) => item !== domain))}><X /></Button>
          </li>
        ))}
      </ul> : <p className="py-3 text-xs text-muted-foreground">{t('tls.settings.emptyList')}</p>}
    </div>
  )
}

export function TlsCaptureView({
  status,
  activeTab,
  onChangeTab,
  embedded = false,
}: {
  status: ProxyStatus | null
  activeTab?: 'settings' | 'certificate'
  onChangeTab?: (tab: 'settings' | 'certificate') => void
  embedded?: boolean
}) {
  const { t } = useTranslation(['connections', 'common'])
  const [routeTab, setRouteTab] = useRouteTab<'settings' | 'certificate'>('settings')
  const tab = embedded && activeTab ? activeTab : routeTab
  const setTab = embedded && onChangeTab ? onChangeTab : setRouteTab
  const [snapshot, setSnapshot] = useState<CaptureStatus | null>(null)
  const [draft, setDraft] = useState<CaptureSettings>(emptySettings)
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [notice, setNotice] = useState('')
  const [confirmation, setConfirmation] = useState<Confirmation | null>(null)
  const latestSnapshot = useRef<CaptureStatus | null>(null)
  const generation = useRef(0), mounted = useRef(true), visible = usePageVisible()
  const supported = captureMocked || !!status?.capabilities?.includes('mitm')
  const instance = useRef(status?.instanceId)
  const call = useCallback(async <T,>(request: CaptureRequest) => await captureCall!(request) as T, [])

  const [prevInstanceId, setPrevInstanceId] = useState(status?.instanceId)
  if (prevInstanceId !== status?.instanceId) {
    setPrevInstanceId(status?.instanceId)
    setNotice('')
    setError('')
    setSnapshot(null)
    setDraft(emptySettings)
    setConfirmation(null)
    setBusy(false)
  }

  useEffect(() => {
    latestSnapshot.current = snapshot
    instance.current = status?.instanceId
  })
  useEffect(() => {
    mounted.current = true
    const gen = generation
    return () => { mounted.current = false; gen.current++ }
  }, [])
  useEffect(() => {
    generation.current++
  }, [status?.instanceId])
  useEffect(() => {
    if (!supported || !visible) return
    let active = true, timer: ReturnType<typeof setTimeout>
    const poll = async () => {
      const observed = generation.current
      try {
        const current = await call<CaptureStatus>({ operation: 'status' })
        if (active && observed === generation.current) {
          if (latestSnapshot.current?.version !== current.version) setDraft(current.settings)
          setSnapshot(current)
        }
      } catch (e) { if (active && observed === generation.current) setError(String(e)) }
      if (active) timer = setTimeout(() => void poll(), 1500)
    }
    void poll()
    return () => { active = false; clearTimeout(timer) }
  }, [supported, visible, status?.instanceId, call])

  async function execute(request: ManagementRequest) {
    const observed = ++generation.current, expectedInstance = instance.current
    setBusy(true); setError(''); setNotice(''); setConfirmation(null)
    try {
      if (request.operation === 'installCertificate') {
        await backend!.installTlsCertificate!(request.expectedVersion, request.fingerprint)
        if (mounted.current && observed === generation.current && expectedInstance === instance.current) setNotice(request.fingerprint)
      } else await call(request)
      const next = await call<CaptureStatus>({ operation: 'status' })
      if (mounted.current && observed === generation.current && expectedInstance === instance.current) { setSnapshot(next); setDraft(next.settings) }
    } catch (e) { if (mounted.current && observed === generation.current) setError(String(e)) }
    finally { if (mounted.current && observed === generation.current) setBusy(false) }
  }
  async function exportCertificate(der: boolean) {
    try {
      const result = await call<{ content: string; base64: boolean }>({ operation: 'exportCertificate', der })
      downloadCapture(result.base64 ? Uint8Array.from(atob(result.content), (c) => c.charCodeAt(0)) : result.content, `Cage-Local-CA.${der ? 'cer' : 'pem'}`, der ? 'application/pkix-cert' : 'application/x-pem-file')
    } catch (e) { setError(String(e)) }
  }
  function configure(settings: CaptureSettings) {
    if (!snapshot) return
    const request: CaptureRequest = { operation: 'configure', settings, expectedVersion: snapshot.version }
    if (settings.enabled && !snapshot.settings.enabled) setConfirmation({ title: t('tls.settings.enableConfirmTitle'), description: t(settings.mode === 'exclude' ? 'tls.settings.enableConfirmExclude' : 'tls.settings.enableConfirmInclude'), request })
    else void execute(request)
  }

  const certificate = snapshot?.certificate ?? null
  const locked = busy || !snapshot || !!snapshot.settings.enabled || snapshot.activeConnections > 0
  const listKey = draft.mode
  const listLabel = t(listKey === 'include' ? 'tls.settings.includeList' : 'tls.settings.excludeList')
  const dirty = !!snapshot && !sameScope(draft, snapshot.settings)

  return <div className="max-w-3xl space-y-5 text-[13px]">
    {!embedded && <PageTabs label={t('tls.title')} value={tab} options={[{ value: 'settings', label: t('tls.tabs.settings') }, { value: 'certificate', label: t('tls.tabs.certificate') }]} onChange={setTab} />}
    {!supported ? <p className="text-muted-foreground">{t(status ? 'tls.unsupported.outdated' : 'tls.unsupported.disconnected')}</p> : <>
      {tab === 'settings' && <section className="space-y-5">
        <div className="flex items-center justify-between gap-4">
          <div>
            <div className="font-medium">{t('tls.title')}</div>
            <p className="mt-1 text-xs text-muted-foreground">{t(snapshot && !certificate ? 'tls.settings.needCertHint' : 'tls.settings.scopeHint')}</p>
          </div>
          {snapshot && !certificate
            ? <Button size="sm" variant="outline" onClick={() => setTab('certificate')}>{t('tls.settings.goToCertificate')}</Button>
            : <Switch aria-label={t('tls.title')} checked={snapshot?.settings.enabled ?? false} disabled={busy || !snapshot} onCheckedChange={(enabled) => configure({ ...snapshot!.settings, enabled })} />}
        </div>
        <div className="space-y-4 border-t border-border pt-4">
          <div className="flex items-center justify-between gap-4">
            <span className="font-medium">{t('tls.settings.scopeTitle')}</span>
            <Segmented disabled={busy} label={t('tls.settings.scopeTitle')} value={draft.mode} options={[{ value: 'include', label: t('tls.settings.modeInclude') }, { value: 'exclude', label: t('tls.settings.modeExclude') }]} onChange={(mode) => setDraft({ ...draft, mode })} />
          </div>
          <DomainList key={listKey} label={listLabel} domains={draft[listKey]} disabled={busy} onChange={(domains) => setDraft({ ...draft, [listKey]: domains })} />
          <PageActions>
            <Button size="sm" disabled={busy || !dirty} onClick={() => snapshot && configure({ ...draft, enabled: snapshot.settings.enabled })}>{t('tls.settings.saveScope')}</Button>
          </PageActions>
          {dirty && snapshot?.settings.enabled && <p className="text-xs text-muted-foreground">{t('tls.settings.dirtyWarning')}</p>}
        </div>
        <p className="border-t border-border pt-4 text-xs leading-relaxed text-muted-foreground">{t('tls.settings.limitations')}</p>
      </section>}
      {tab === 'certificate' && <section className="space-y-4">
        <p className="text-muted-foreground">{t(isMacDesktop ? 'tls.certificate.introMac' : 'tls.certificate.introOther')}</p>
        {certificate && snapshot ? <>
          <dl className="grid grid-cols-[80px_minmax(0,1fr)] gap-x-3 gap-y-2">
            <dt className="text-muted-foreground">{t('tls.certificate.fingerprint')}</dt><dd className="select-text break-all font-mono text-xs">{certificate.fingerprint}</dd>
            <dt className="text-muted-foreground">{t('tls.certificate.algorithm')}</dt><dd>{certificate.algorithm}</dd>
            <dt className="text-muted-foreground">{t('tls.certificate.validity')}</dt><dd>{t('tls.certificate.validityRange', { from: formatDate(certificate.notBefore), to: formatDate(certificate.notAfter) })}</dd>
          </dl>
          <PageActions>
            {isMacDesktop && backend?.installTlsCertificate && <Button size="sm" disabled={busy} onClick={() => setConfirmation({ title: t('tls.certificate.installConfirmTitle'), description: t('tls.certificate.installConfirmDesc'), request: { operation: 'installCertificate', expectedVersion: snapshot.version, fingerprint: certificate.fingerprint } })}>{t(busy ? 'tls.certificate.processing' : 'tls.certificate.installAndTrust')}</Button>}
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void exportCertificate(false)}>{t('tls.certificate.exportPem')}</Button>
            <Button size="sm" variant="outline" disabled={busy} onClick={() => void exportCertificate(true)}>{t('tls.certificate.exportDer')}</Button>
            <Button size="sm" variant="outline" disabled={locked} onClick={() => setConfirmation({ title: t('tls.certificate.rotateConfirmTitle'), description: t('tls.certificate.rotateConfirmDesc'), request: { operation: 'rebuild', expectedVersion: snapshot.version } })}>{t('tls.certificate.rotate')}</Button>
            <Button size="sm" variant="ghost" className="text-destructive hover:text-destructive" disabled={locked} onClick={() => setConfirmation({ title: t('tls.certificate.deleteConfirmTitle'), description: t('tls.certificate.deleteConfirmDesc'), request: { operation: 'removeCertificate', expectedVersion: snapshot.version } })}>{t('tls.certificate.delete')}</Button>
          </PageActions>
          {snapshot.settings.enabled && <p className="text-xs text-muted-foreground">{t('tls.certificate.disableBeforeModify')}</p>}
        </> : <PageActions><Button size="sm" disabled={busy || !snapshot} onClick={() => snapshot && setConfirmation({ title: t('tls.certificate.generateConfirmTitle'), description: t('tls.certificate.generateConfirmDesc'), request: { operation: 'generate', expectedVersion: snapshot.version } })}>{t('tls.certificate.generate')}</Button></PageActions>}
      </section>}
    </>}
    {notice && notice === certificate?.fingerprint && <p role="status" className="text-muted-foreground">{t('tls.certificate.installedNotice')}</p>}
    {error && <p role="alert" className="text-destructive">{error}</p>}
    <Dialog open={!!confirmation} onOpenChange={(open) => { if (!open) setConfirmation(null) }}>
      <DialogContent>
        <DialogTitle className="font-semibold">{confirmation?.title}</DialogTitle>
        <DialogDescription className="mt-3 text-sm leading-relaxed text-muted-foreground">{confirmation?.description}</DialogDescription>
        <div className="mt-5 flex justify-end gap-2">
          <Button variant="ghost" onClick={() => setConfirmation(null)}>{t('common:actions.cancel')}</Button>
          <Button disabled={busy} onClick={() => confirmation && void execute(confirmation.request)}>{t('common:actions.confirm')}</Button>
        </div>
      </DialogContent>
    </Dialog>
  </div>
}
