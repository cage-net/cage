import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Link } from '@tanstack/react-router'
import { ArrowUpRight, Check, Eye, Link2, Pencil, Plus, SquareCode, Trash2 } from 'lucide-react'
import { CodeEditor } from '@/components/common/CodeEditor'
import { SourceFilterBar, SourceSectionCard } from '@/components/common/SourceSection'
import { PageActions } from '@/components/layout/PageActions'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Input } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { Switch } from '@/components/ui/switch'
import { backend } from '@/lib/backend'
import { resourceName, useProviders } from '@/lib/providers'
import { SCRIPT_TEMPLATE, saveScript, scriptDraftError, scriptEditorCode, scriptReferences, type ScriptReference } from '@/lib/scripts'
import type { NamedScript, RuleSet, Settings } from '@/types'

type Section = 'code' | 'references'

type Props = {
  settings: Settings
  busy: boolean
  needsApply: boolean
  running: boolean
  selected?: string
  onSelect: (name?: string) => void
  onUpdate: (patch: Partial<Settings>) => void
  onApply: () => Promise<string | null>
}

export function ScriptsView({ settings, busy, needsApply, running, selected, onSelect, onUpdate, onApply }: Props) {
  const { t } = useTranslation(['rules', 'common'])
  const remote = useProviders(settings.providers)
  const local = settings.scripts ?? []
  const scripts = [...local, ...remote.scripts]
  const sourceOptions = [
    { id: 'all', label: t('common:labels.all'), count: scripts.length },
    { id: 'local', label: t('common:labels.local'), count: scripts.filter((set) => !set.providerId).length },
    ...(settings.providers ?? []).flatMap((provider) => {
      const count = scripts.filter((set) => set.providerId === provider.id).length
      return count ? [{ id: provider.id, label: provider.name, count }] : []
    }),
  ]
  const [query, setQuery] = useState('')
  const [source, setSource] = useState('all')
  const [creating, setCreating] = useState(false)
  const [section, setSection] = useState<Section>('code')
  const [deleting, setDeleting] = useState<NamedScript | null>(null)
  const [applying, setApplying] = useState(false)
  const [applyError, setApplyError] = useState<string | null>(null)
  const [notice, setNotice] = useState<string | null>(null)
  const editorGeneration = useRef(0)
  const activeSource = sourceOptions.some(({ id }) => id === source) ? source : 'all'
  const active = scripts.find((set) => set.name === selected)
  const referencesFor = scriptReferences(settings, remote.ruleSets, remote.scripts)
  const locked = busy || applying
  const commits = running || backend?.ownsConfig === true
  const pending = commits && needsApply
  const available = scripts.filter((set) =>
    (activeSource === 'all' || (set.providerId ?? 'local') === activeSource) &&
    resourceName(set).toLowerCase().includes(query.trim().toLowerCase()),
  )

  const open = (script: NamedScript, next: Section) => {
    editorGeneration.current++
    setCreating(false)
    setSection(next)
    onSelect(script.name)
  }
  const add = () => {
    editorGeneration.current++
    setSection('code')
    setCreating(true)
    onSelect()
  }
  const close = () => {
    editorGeneration.current++
    setCreating(false)
    if (selected) onSelect()
  }
  const apply = async () => {
    setApplying(true)
    setApplyError(null)
    setNotice(null)
    try {
      const error = await onApply()
      if (error) setApplyError(error)
      else setNotice(t(running ? 'actions.applied' : commits ? 'actions.saved' : 'actions.valid'))
    } catch (reason) {
      setApplyError(messageOf(reason, t('actions.applyFailed')))
    } finally {
      setApplying(false)
    }
  }
  const save = (draft: NamedScript) => {
    onUpdate(saveScript(settings, draft, active))
    setApplyError(null)
    setNotice(t('scripts.saved'))
    close()
  }

  return (
    <section className="space-y-4">
      <PageActions>
        <div className="flex flex-wrap items-center justify-end gap-2">
          {pending && <span className="text-xs text-amber-700 dark:text-amber-400">{t('actions.unappliedChanges')}</span>}
          <Button size="sm" variant={pending ? 'default' : 'ghost'} disabled={locked || !backend} onClick={() => void apply()}>
            {applying ? t('actions.applying') : running ? t('actions.applyRules') : commits ? t('actions.saveRules') : t('actions.validateRules')}
          </Button>
          <Button size="sm" variant={pending ? 'secondary' : 'default'} disabled={locked} onClick={add}>
            <Plus data-icon="inline-start" />{t('actions.addScript')}
          </Button>
        </div>
      </PageActions>

      <p className="text-xs text-muted-foreground">{t('scripts.description')}</p>
      {applyError && <p role="alert" className="rounded-lg bg-destructive/10 px-3 py-2 text-[13px] text-destructive">{applyError}</p>}
      {remote.error && settings.providers?.length ? <p role="alert" className="text-xs text-destructive">{remote.error}</p> : null}
      {notice && <p role="status" className="flex items-center gap-1.5 text-xs text-success"><Check className="size-3.5" />{notice}</p>}

      {scripts.length === 0 ? (
        <div className="flex min-h-64 flex-col items-center justify-center gap-3 rounded-xl bg-card px-5 py-10 text-center">
          <span className="grid size-10 place-items-center rounded-lg bg-muted text-muted-foreground"><SquareCode className="size-5" /></span>
          <p className="text-[13px] font-medium">{t('scripts.empty')}</p>
        </div>
      ) : (
        <>
          <SourceFilterBar borderless label={t('scripts.sourceFilterAria')} options={sourceOptions} value={activeSource} onChange={setSource}
            search={{ value: query, onChange: setQuery, placeholder: t('scripts.searchPlaceholder') }} />
          {available.length === 0 && <p className="rounded-xl bg-card py-10 text-center text-[13px] text-muted-foreground">{t('scripts.noMatch')}</p>}
          {sourceOptions.slice(1).map((group) => {
            const entries = available.filter((set) => (set.providerId ?? 'local') === group.id)
            if (!entries.length) return null
            return (
              <SourceSectionCard borderless key={group.id} title={group.label} badge={group.id === 'local' ? undefined : t('ruleSets.remoteReadOnly')}>
                <ul className="space-y-0.5 p-1">
                  {entries.map((script) => {
                    const count = referencesFor(script).length
                    return (
                      <li key={script.name} className="grid min-h-14 grid-cols-[minmax(0,1fr)_auto_auto] items-center gap-2 rounded-lg px-2.5 py-2 hover:bg-muted/30 sm:gap-5">
                        <button type="button" onClick={() => open(script, 'code')}
                          className="flex min-w-0 cursor-pointer items-center gap-2.5 rounded-md text-left outline-none focus-visible:ring-1 focus-visible:ring-brand">
                          <span className="grid size-8 shrink-0 place-items-center rounded-md bg-muted text-muted-foreground"><SquareCode className="size-4" /></span>
                          <span className="truncate text-[13px] font-medium">{resourceName(script)}</span>
                        </button>
                        <Button size="xs" variant="ghost" className="text-muted-foreground" onClick={() => open(script, 'references')}
                          aria-label={t('scripts.viewRefsAria', { name: resourceName(script) })}>
                          <Link2 />{count ? t('scripts.refCount', { count }) : t('scripts.unused')}
                        </Button>
                        <div className="flex items-center gap-0.5">
                          <Button size="icon-sm" variant="ghost" onClick={() => open(script, 'code')}
                            aria-label={t(script.providerId ? 'ruleSets.viewAria' : 'ruleSets.editAria', { name: resourceName(script) })}>
                            {script.providerId ? <Eye /> : <Pencil />}
                          </Button>
                          {!script.providerId && <Button size="icon-sm" variant="ghost" aria-label={t('ruleSets.deleteAria', { name: script.name })}
                            title={count ? t('scripts.removeRefsBeforeDelete') : t('scripts.deleteScriptTitle')} disabled={locked || count > 0}
                            onClick={() => setDeleting(script)}><Trash2 /></Button>}
                        </div>
                      </li>
                    )
                  })}
                </ul>
              </SourceSectionCard>
            )
          })}
        </>
      )}

      {selected && !active && !busy && <p role="status" className="text-xs text-muted-foreground">{t('scripts.notFound')}</p>}
      <Sheet open={creating || !!active} onOpenChange={(open) => { if (!open) close() }}>
        {(creating || active) && <ScriptSheet key={creating ? 'new' : 'set:' + active?.name}
          script={creating ? undefined : active} scripts={scripts} section={section} onSection={setSection}
          references={active ? referencesFor(active) : []} locked={locked} onSave={save} onClose={close}
          editorGeneration={editorGeneration} />}
      </Sheet>
      <Dialog open={!!deleting} onOpenChange={(open) => { if (!open) setDeleting(null) }}>
        {deleting && <DialogContent className="border-0">
          <DialogTitle className="text-[15px] font-semibold">{t('scripts.deleteDialogTitle')}</DialogTitle>
          <DialogDescription className="mt-2 text-[13px] text-muted-foreground">{t('scripts.deleteDialogConfirm', { name: deleting.name })}</DialogDescription>
          <div className="mt-5 flex justify-end gap-2">
            <Button size="sm" variant="ghost" onClick={() => setDeleting(null)}>{t('common:actions.cancel')}</Button>
            <Button size="sm" variant="destructive" disabled={locked || !local.includes(deleting) || referencesFor(deleting).length > 0}
              onClick={() => {
                if (referencesFor(deleting).length) return
                onUpdate({ scripts: local.filter((script) => script !== deleting) })
                setNotice(t('scripts.deleted'))
                setDeleting(null)
              }}>{t('common:actions.delete')}</Button>
          </div>
        </DialogContent>}
      </Dialog>
    </section>
  )
}

function messageOf(reason: unknown, fallback: string) {
  return typeof reason === 'string' ? reason : reason instanceof Error ? reason.message : fallback
}

function ScriptSheet({ script, scripts, section, onSection, references, locked, onSave, onClose, editorGeneration }: {
  script?: NamedScript
  scripts: NamedScript[]
  section: Section
  onSection: (value: Section) => void
  references: ScriptReference[]
  locked: boolean
  onSave: (value: NamedScript) => void
  onClose: () => void
  editorGeneration: { current: number }
}) {
  const { t } = useTranslation(['rules', 'common'])
  const remote = !!script?.providerId
  const [original] = useState(script)
  const [name, setName] = useState(script ? resourceName(script) : '')
  const [initialCode] = useState(() => remote ? script?.code ?? ''
    : script ? scriptEditorCode(script.code ?? '') : SCRIPT_TEMPLATE)
  const [code, setCode] = useState(initialCode)
  const [geoip, setGeoip] = useState(!!script?.geoip)
  const [categories, setCategories] = useState(script?.geosite?.join(', ') ?? '')
  const [checking, setChecking] = useState(false)
  const [feedback, setFeedback] = useState<{ ok: boolean; text: string } | null>(null)
  const current = useRef({ script, onSave })
  useEffect(() => {
    current.current = { script, onSave }
  })
  const mounted = useRef(false)
  useEffect(() => {
    mounted.current = true
    return () => { mounted.current = false }
  }, [])
  const disabled = locked || checking
  const edit = <T,>(update: (value: T) => void, value: T) => {
    update(value)
    setFeedback(null)
  }
  const submit = async (save: boolean) => {
    if (disabled || (save && remote)) return
    const geosite = [...new Set(categories.split(/[\s,，]+/).filter(Boolean).map((site) => site.toUpperCase()))]
    const draft: NamedScript = {
      id: script?.id, name: remote ? script!.name : name.trim(),
      code: script && code === initialCode ? script.code : code,
      ...(geoip ? { geoip: true } : {}), ...(geosite.length ? { geosite } : {}),
    }
    const error = scriptDraftError(draft, scripts, script)
    if (error) { setFeedback({ ok: false, text: error }); return }
    setFeedback(null)
    setChecking(true)
    const generation = editorGeneration.current
    try {
      if (backend) {
        await backend.validateConfig({ proxies: [], rules: [`script.ref,${draft.name},DIRECT`], scripts: [draft] })
      }
      if (!mounted.current || generation !== editorGeneration.current) return
      if (save && current.current.script !== original) {
        setFeedback({ ok: false, text: t('scripts.updatedElsewhere') })
        return
      }
      if (save) current.current.onSave(draft)
      else if (backend) setFeedback({ ok: true, text: t('scripts.valid') })
    } catch (reason) {
      setFeedback({ ok: false, text: messageOf(reason, t('scripts.validationFailed')) })
    } finally {
      setChecking(false)
    }
  }

  return (
    <SheetContent className="max-w-3xl border-0">
      <header className="space-y-3 bg-card px-5 py-4 pr-12">
        <div>
          <SheetTitle className="truncate text-[15px] font-semibold">{script ? resourceName(script) : t('actions.addScript')}</SheetTitle>
          {remote && (
            <SheetDescription className="mt-1 text-xs text-muted-foreground">
              {t('scripts.remoteDescription', { provider: script?.providerName ?? '' })}
            </SheetDescription>
          )}
        </div>
        {script && <Segmented label={t('scripts.detailsAria')} value={section} disabled={checking} onChange={onSection} options={[
          { value: 'code', label: remote ? t('scripts.tabScript') : t('common:actions.edit') },
          { value: 'references', label: t('scripts.tabReferences', { count: references.length }) },
        ]} />}
      </header>
      {section === 'references' ? (
        <ReferencesList entries={references} />
      ) : (
        <form className="flex min-h-0 flex-1 flex-col" onSubmit={(event) => { event.preventDefault(); void submit(true) }}>
          <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-5">
            {!remote && <div className="space-y-1.5">
              <label htmlFor="script-name" className="text-xs font-medium">{t('scripts.nameLabel')}</label>
              <Input id="script-name" className="border-0 bg-muted/60 shadow-none focus-visible:ring-1" value={name} placeholder={t('scripts.namePlaceholder')} disabled={disabled}
                onChange={(event) => edit(setName, event.target.value)} />
            </div>}
            <div className="flex min-h-56 grow flex-col gap-1.5">
              <span className="text-xs font-medium">JavaScript</span>
              <CodeEditor label={t('scripts.codeEditorAria')} language="javascript" scriptKind="flow" variant="plain"
                className="min-h-48 flex-1 rounded-lg bg-card focus-within:ring-1 focus-within:ring-brand"
                value={code} readOnly={remote || disabled} onChange={(value) => edit(setCode, value)} />
            </div>
            <fieldset className="grid gap-3 rounded-lg bg-card px-3.5 pt-2 pb-3 sm:grid-cols-[minmax(10rem,1fr)_minmax(0,2fr)] sm:items-end" disabled={disabled || remote}>
              <legend className="px-1 text-xs font-medium">{t('scripts.geoData')}</legend>
              <label className="flex h-8 items-center justify-between gap-3 text-xs">
                {t('scripts.geoipLabel')}
                <Switch checked={geoip} aria-label={t('scripts.geoipLabel')} disabled={disabled || remote} onCheckedChange={(value) => edit(setGeoip, value)} />
              </label>
              <div className="space-y-1.5">
                <label htmlFor="script-geosite" className="text-xs">{t('scripts.geositeLabel')}</label>
                <Input id="script-geosite" className="border-0 bg-muted/60 shadow-none focus-visible:ring-1" value={categories} disabled={disabled || remote} placeholder={t('scripts.geositePlaceholder')}
                  onChange={(event) => edit(setCategories, event.target.value)} />
              </div>
            </fieldset>
          </div>
          <footer className="space-y-3 bg-card px-5 py-4">
            {feedback && <p role={feedback.ok ? 'status' : 'alert'} className={feedback.ok
              ? 'flex items-center gap-1.5 text-xs text-success'
              : 'whitespace-pre-wrap break-words rounded-md bg-destructive/10 px-3 py-2 text-xs text-destructive'}>
              {feedback.ok && <Check className="size-3.5" />}{feedback.text}
            </p>}
            <div className="flex items-center justify-between gap-2">
              <Button type="button" size="sm" variant="secondary" disabled={disabled || !backend}
                onClick={() => void submit(false)}>{checking ? t('actions.validating') : t('scripts.validateScript')}</Button>
              <div className="flex gap-2">
                <Button type="button" size="sm" variant="ghost" onClick={onClose}>{t(remote ? 'common:actions.close' : 'common:actions.cancel')}</Button>
                {!remote && <Button type="submit" size="sm" disabled={disabled}>{t('common:actions.save')}</Button>}
              </div>
            </div>
          </footer>
        </form>
      )}
    </SheetContent>
  )
}

function ReferencesList({ entries }: { entries: ScriptReference[] }) {
  const { t } = useTranslation('rules')
  const groups = new Map<RuleSet | undefined, ScriptReference[]>()
  for (const entry of entries) {
    const group = groups.get(entry.set) ?? []
    group.push(entry)
    groups.set(entry.set, group)
  }
  return (
    <div className="min-h-0 flex-1 space-y-4 overflow-y-auto p-5">
      {entries.length === 0 && <p className="rounded-lg bg-card py-12 text-center text-[13px] text-muted-foreground">{t('scripts.noReferences')}</p>}
      {[...groups].sort(([a], [b]) => Number(!!a) - Number(!!b)).map(([set, group]) => (
        <SourceSectionCard borderless key={set ? `set:${set.name}` : 'rules'} title={set ? resourceName(set) : t('tabs.rules')} badge={set ? t('scripts.ruleSetBadge') : undefined}
          action={<Link to="/rules" search={set ? { tab: 'ruleSets', set: set.name } : {}}
            className="inline-flex items-center gap-1 rounded text-xs text-muted-foreground outline-none hover:text-foreground focus-visible:ring-1 focus-visible:ring-brand">
            {t(set ? 'scripts.viewRuleSet' : 'scripts.viewRules')}<ArrowUpRight className="size-3" />
          </Link>}>
          <ul className="space-y-1">
            {group.toSorted((a, b) => a.number - b.number).map((entry) => (
              <li key={entry.number} className="space-y-1.5 px-3.5 py-2.5">
                <div className="flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
                  <span>{t('scripts.ruleNumber', { number: entry.number })}</span>
                  {!entry.enabled && <Badge variant="secondary">{t('scripts.disabledBadge')}</Badge>}
                  {entry.via && <span>{t('scripts.viaRuleSet', { name: resourceName(entry.via) })}</span>}
                </div>
                <code className="block whitespace-pre-wrap break-words font-mono text-xs leading-relaxed">{entry.text}</code>
              </li>
            ))}
          </ul>
        </SourceSectionCard>
      ))}
    </div>
  )
}
