import { useProviders, resourceName } from '@/lib/providers'
import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useRouteTab } from '@/hooks/use-route-tab'
import { policyNames } from '@/lib/proxy-groups'
import { Plus, Trash2, Pencil, ScanSearch, FileCode, Eye } from 'lucide-react'
import type { RuleSet, Settings, TabKey, ProxyStatus } from '@/types'
import { PageTabs } from '@/components/layout/PageTabs'
import { PageActions } from '@/components/layout/PageActions'
import { ruleEntries, ruleSnapshot, storedRuleLines } from '@/lib/rules'
import { RuleUsage } from './usage/RuleUsage'
import { ScriptsView } from './ScriptsView'
import { countRules, ruleLines } from '@/types'
import { Textarea } from '@/components/ui/textarea'
import { Input } from '@/components/ui/input'
import { Button } from '@/components/ui/button'
import { Segmented } from '@/components/ui/segmented'
import { Sheet, SheetContent, SheetTitle, SheetDescription } from '@/components/ui/sheet'
import { RuleListEditor } from '@/components/rules/RuleListEditor'
import { RuleDetector } from '@/components/rules/RuleDetector'
import { SourceFilterBar, SourceSectionCard } from '@/components/common/SourceSection'
import { backend } from '@/lib/backend'
import { toEngineConfig } from '@/lib/settings'
import { Field } from '@/components/common/Field'
import { ResourceIcon } from '@/components/common/ResourceIcon'
import { ResourceIconPicker } from '@/components/common/ResourceIconPicker'

type EditingSet = {
  index: number | null
  name: string
  icon?: string
  text: string
}

const setDraft = (index: number | null, set?: RuleSet): EditingSet =>
  ({ index, name: set?.name ?? '', icon: set?.icon, text: set?.rules.join('\n') ?? '' })

interface RulesViewProps {
  status?: ProxyStatus | null
  settings: Settings
  busy?: boolean
  appliedRules?: string
  isProxyRunning: boolean
  onUpdateSettings: (patch: Partial<Settings>) => void
  onApplyRules: () => Promise<string | null>
  focusedSet?: string
  onCloseFocusedSet: () => void
  selectedScript?: string
  onSelectScript?: (name?: string) => void
  onNavigateTab?: (tab: TabKey) => void
}

export function RulesView({
  status,
  settings,
  busy = false,
  appliedRules,
  isProxyRunning,
  onUpdateSettings,
  onApplyRules,
  focusedSet,
  onCloseFocusedSet,
  selectedScript,
  onSelectScript,
  onNavigateTab,
}: RulesViewProps) {
  const { t } = useTranslation(['rules', 'common'])
  const [view, setView] = useRouteTab<'classifier' | 'rules' | 'ruleSets' | 'scripts' | 'statistics'>('rules')
  const [applying, setApplying] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [successNotice, setSuccessNotice] = useState<string | null>(null)
  const [mode, setMode] = useState<'list' | 'text'>('list')
  const [prevRules, setPrevRules] = useState(settings.rules)
  const [textRules, setTextRules] = useState(() => settings.rules.join('\n'))
  const [setEdit, setEditingSet] = useState<EditingSet | null>(null)
  const [ruleSetError, setRuleSetError] = useState<string | null>(null)
  const [ruleSetSourceFilter, setRuleSetSourceFilter] = useState('all')
  const [ruleSetQuery, setRuleSetQuery] = useState('')
  const [detecting, setDetecting] = useState(false)
  const [classifierDraft, setClassifierDraft] = useState<string | null>(null)
  const [savingClassifier, setSavingClassifier] = useState(false)

  const saveClassifier = async () => {
    if (classifierDraft === null || savingClassifier) return
    setError(null)
    let classifier: NonNullable<Settings['classifier']>
    try {
      classifier = JSON.parse(classifierDraft)
      if (!Array.isArray(classifier)) {
        setError(t('classifier.mustBeArray'))
        return
      }
    } catch {
      setError(t('classifier.invalidJson'))
      return
    }
    setSavingClassifier(true)
    try {
      await backend?.validateConfig(toEngineConfig({ ...settings, classifier }))
      onUpdateSettings({ classifier })
      setClassifierDraft(null)
    } catch (error) {
      setError(error instanceof Error ? error.message : String(error))
    } finally {
      setSavingClassifier(false)
    }
  }
  const ruleSets = settings.ruleSets ?? []
  const remote = useProviders(settings.providers)
  const allRuleSets = [...ruleSets, ...remote.ruleSets]
  const [preview, setPreviewSet] = useState<RuleSet | null>(null)
  const focusIndex = focusedSet === undefined ? -1 : ruleSets.findIndex((set) => set.name === focusedSet)
  const editingSet = setEdit ?? (view === 'ruleSets' && focusIndex >= 0 ? setDraft(focusIndex, ruleSets[focusIndex]) : null)
  const previewSet = preview ?? (view === 'ruleSets' && focusedSet !== undefined
    ? remote.ruleSets.find((set) => set.name === focusedSet) ?? null
    : null)
  const closeSet = () => {
    setEditingSet(null)
    setPreviewSet(null)
    if (focusedSet !== undefined) onCloseFocusedSet()
  }

  const openSet = (index: number | null) => {
    const set = index === null ? undefined : ruleSets[index]
    setRuleSetError(null)
    setEditingSet(setDraft(index, set))
  }

  const saveSet = () => {
    if (!editingSet || applying) return
    const name = editingSet.name.trim()
    const rules = ruleLines(editingSet.text)
    if (!name) {
      setRuleSetError(t('ruleSets.errors.nameRequired'))
      return
    }
    if (ruleSets.some((set, index) => index !== editingSet.index && set.name.toLowerCase() === name.toLowerCase())) {
      setRuleSetError(t('ruleSets.errors.nameDuplicate'))
      return
    }
    const identity = editingSet.index === null ? {} : { id: ruleSets[editingSet.index]?.id }
    if (rules.length === 0) {
      setRuleSetError(t('ruleSets.errors.conditionsRequired'))
      return
    }
    const next: RuleSet = { ...identity, name, icon: editingSet.icon, rules }
    onUpdateSettings({
      ruleSets: editingSet.index === null
        ? [...ruleSets, next]
        : ruleSets.map((set, index) => index === editingSet.index ? next : set),
    })
    closeSet()
    setError(null)
  }

  if (settings.rules !== prevRules) {
    setPrevRules(settings.rules)
    setTextRules(settings.rules.join('\n'))
  }

  const ruleCount = countRules(settings.rules)
  const totalRules = ruleEntries(settings.rules).length
  const currentSnapshot = ruleSnapshot(settings)
  const hasUnappliedChanges =
    appliedRules !== undefined ? currentSnapshot !== appliedRules : false
  const needsApply = isProxyRunning && (appliedRules === undefined || hasUnappliedChanges)

  const handleApply = async () => {
    if (applying) return
    setApplying(true)
    setError(null)
    setSuccessNotice(null)
    try {
      const err = await onApplyRules()
      if (err) {
        setError(err)
      } else {
        setSuccessNotice(t(isProxyRunning ? 'actions.applied' : 'actions.valid'))
        setTimeout(() => {
          setSuccessNotice(null)
        }, 3000)
      }
    } catch (e) {
      setError(typeof e === 'string' ? e : t('actions.applyFailed'))
    } finally {
      setApplying(false)
    }
  }

  const trimmedRuleSetQuery = ruleSetQuery.trim().toLowerCase()
  const filteredRuleSets = ruleSets
    .map((set, index) => ({ set, index }))
    .filter(({ set }) => !trimmedRuleSetQuery || set.name.toLowerCase().includes(trimmedRuleSetQuery))

  const navigation = (
    <PageTabs
      label={t('tabs.ariaLabel')}
      value={view}
      options={[
        { value: 'classifier', label: t('tabs.classifier') },
        { value: 'rules', label: t('tabs.rules') },
        { value: 'ruleSets', label: t('tabs.ruleSets') },
        { value: 'scripts', label: t('tabs.scripts') },
        { value: 'statistics', label: t('tabs.statistics') },
      ]}
      onChange={setView}
    />
  )
  if (view === 'statistics') return <>{navigation}<RuleUsage status={status ?? null} /></>
  if (view === 'scripts') {
    return (
      <>
        {navigation}
        <ScriptsView
          settings={settings}
          busy={busy}
          running={isProxyRunning}
          needsApply={appliedRules !== undefined && ruleSnapshot(settings) !== appliedRules}
          selected={selectedScript}
          onSelect={(script) => onSelectScript?.(script)}
          onUpdate={onUpdateSettings}
          onApply={onApplyRules}
        />
      </>
    )
  }

  const applyButton = (
    <Button
      size="sm"
      variant={needsApply ? 'default' : 'outline'}
      disabled={applying || savingClassifier || (view === 'classifier' && classifierDraft !== null)}
      onClick={handleApply}
    >
      {applying ? t('actions.applying') : isProxyRunning ? t('actions.applyRules') : t('actions.validateRules')}
    </Button>
  )

  return (
    <div className="space-y-5">
      {navigation}
      <PageActions>
        <div className="flex flex-wrap items-center justify-end gap-2">
          {needsApply && !applying && <span className="text-xs text-amber-700 dark:text-amber-400">{t('actions.unappliedChanges')}</span>}
          {successNotice && <span role="status" className="text-xs text-muted-foreground">{successNotice}</span>}
          {onNavigateTab && (
            <Button variant="outline" size="sm" onClick={() => onNavigateTab('config')}>
              <FileCode data-icon="inline-start" />{t('actions.editConfigFile')}
            </Button>
          )}
          {view === 'rules' ? (
            <>
              {backend?.detectRules && (
                <Button size="sm" variant="outline" onClick={() => setDetecting(true)}>
                  <ScanSearch data-icon="inline-start" />{t('actions.testRules')}
                </Button>
              )}
              <Segmented
                label={t('actions.editorMode')}
                value={mode}
                onChange={setMode}
                options={[
                  { value: 'list', label: t('actions.modeList') },
                  { value: 'text', label: t('actions.modeText') },
                ]}
              />
              {applyButton}
            </>
          ) : view === 'classifier' ? (
            <>
              {applyButton}
              <Button size="sm" disabled={applying || savingClassifier || classifierDraft === null} onClick={saveClassifier}>
                {savingClassifier ? t('common:actions.saving') : t('common:actions.save')}
              </Button>
            </>
          ) : (
            <>
              {applyButton}
              <Button size="sm" disabled={applying} onClick={() => openSet(null)}>
                <Plus data-icon="inline-start" />{t('actions.addRuleSet')}
              </Button>
            </>
          )}
        </div>
      </PageActions>

      {view === 'classifier' && (
        <section className="space-y-2">
          <label htmlFor="classifier-rules" className="text-[13px] font-semibold">{t('classifier.title')}</label>
          <p className="text-xs text-muted-foreground">{t('classifier.description')}</p>
          {error && <p role="alert" className="text-[13px] text-destructive">{error}</p>}
          <Textarea
            id="classifier-rules"
            value={classifierDraft ?? JSON.stringify(settings.classifier ?? [], null, 2)}
            onChange={(event) => {
              setClassifierDraft(event.target.value)
              setError(null)
            }}
            disabled={applying || savingClassifier}
            spellCheck={false}
            rows={18}
            className="resize-y font-mono text-xs leading-relaxed"
          />
        </section>
      )}

      {view === 'rules' && (
        <section className="space-y-2">
          <h3 className="text-[13px] font-semibold text-foreground">
            {t('tabs.rules')}
            <span className="ml-2 font-normal text-muted-foreground">{t('list.countSummary', { enabled: ruleCount, total: totalRules })}</span>
          </h3>
          <p className="text-xs text-muted-foreground">
            {t('list.description')}
            {mode === 'text' && t('list.textFormatHint')}
          </p>
          {error && (
            <div role="alert" className="rounded-lg bg-destructive/10 px-3 py-2 text-[13px] text-destructive">{error}</div>
          )}
          {mode === 'list' ? (
            <RuleListEditor
              rules={settings.rules}
              proxies={[...settings.proxies, ...remote.proxies]}
              endpoints={settings.endpoints ?? []}
              groups={settings.proxyGroups}
              ruleSets={allRuleSets}
              scripts={[...(settings.scripts ?? []), ...remote.scripts]}
              inbounds={(settings.inbounds ?? []).map((inbound) => inbound.name)}
              disabled={applying}
              onChange={(rules) => {
                onUpdateSettings({ rules })
                setTextRules(rules.join('\n'))
                if (error) setError(null)
              }}
            />
          ) : (
            <Textarea
              id="rules-list"
              value={textRules}
              onChange={(e) => {
                setTextRules(e.target.value)
                onUpdateSettings({ rules: storedRuleLines(e.target.value) })
                if (error) setError(null)
              }}
              disabled={applying}
              placeholder={t('list.textPlaceholder', { proxy: settings.proxies[0]?.name ?? t('list.proxyPlaceholder') })}
              rows={14}
              spellCheck={false}
              className="resize-y bg-card font-mono text-xs leading-relaxed"
            />
          )}
          <div className="space-y-1 pt-1 text-xs leading-relaxed text-muted-foreground">
            {mode === 'text' && (
              <>
                <p>
                  <span className="text-foreground">{t('list.typesLabel')}</span>
                  {t('list.typesList')}
                </p>
                <p>
                  <span className="text-foreground">{t('list.aliasesLabel')}</span>
                  {t('list.aliasesList')}
                </p>
              </>
            )}
            <p>
              <span className="text-foreground">{t('list.tagsLabel')}</span>
              {t('list.tagsHint')}
            </p>
            <p>
              <span className="text-foreground">{t('list.policiesLabel')}</span>
              {t('list.policiesHint')}
              {policyNames(settings).length > 0 && t('list.policiesAvailable', { names: policyNames(settings).join(t('list.listSeparator')) })}
            </p>
          </div>
        </section>
      )}

      {view === 'ruleSets' && (
        <section className="space-y-3">
          <div className="space-y-1">
            <h3 className="text-[13px] font-semibold text-foreground">
              {t('tabs.ruleSets')}
              <span className="ml-2 font-normal text-muted-foreground">{allRuleSets.length}</span>
            </h3>
            <p className="text-xs text-muted-foreground">{t('ruleSets.description')}</p>
          </div>
          {error && (
            <div role="alert" className="rounded-lg bg-destructive/10 px-3 py-2 text-[13px] text-destructive">{error}</div>
          )}
          <SourceFilterBar
            label={t('ruleSets.sourceFilterAria')}
            options={[
              { id: 'all', label: t('common:labels.all'), count: allRuleSets.length },
              { id: 'local', label: t('common:labels.local'), count: ruleSets.length },
              ...(settings.providers ?? []).flatMap((p) => { const count = remote.ruleSets.filter((r) => r.providerId === p.id).length; return count ? [{ id: p.id, label: p.name, count }] : [] }),
            ]}
            value={ruleSetSourceFilter}
            onChange={setRuleSetSourceFilter}
            trailing={onNavigateTab && (
              <button type="button" onClick={() => onNavigateTab('providers')} className="cursor-pointer px-2 py-1 text-xs text-muted-foreground transition-colors hover:text-foreground">
                {t('ruleSets.manageSources')}
              </button>
            )}
            search={{
              value: ruleSetQuery,
              onChange: setRuleSetQuery,
              placeholder: t('ruleSets.searchPlaceholder'),
            }}
          />
          {(ruleSetSourceFilter === 'all' || ruleSetSourceFilter === 'local') && <SourceSectionCard
            title={t('common:labels.local')}
            badge={t('common:labels.editable')}
          >
            {ruleSets.length === 0 ? (
              <div className="py-12 text-center text-[13px] text-muted-foreground">
                {t('ruleSets.empty')}
              </div>
            ) : filteredRuleSets.length === 0 ? (
              <div className="py-12 text-center text-[13px] text-muted-foreground">
                {t('ruleSets.noMatch')}
              </div>
            ) : (
              <ul className="divide-y divide-border">
                {filteredRuleSets.map(({ set, index }) => {
                  const displayName = set.name || t('ruleSets.untitled')
                  return (
                  <li key={`${set.name}-${index}`} className="group/row flex items-center gap-2 py-2.5 pr-2 pl-4 hover:bg-muted/30">
                    <button type="button" disabled={applying}
                      aria-label={t('ruleSets.editRuleSetAria', { name: displayName })}
                      className="flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 rounded-md text-left outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:opacity-50"
                      onClick={() => openSet(index)}>
                      <ResourceIcon kind="ruleSet" icon={set.icon} className="text-muted-foreground" />
                      <span className="min-w-0">
                        <span className="block truncate font-mono text-[13px] font-medium text-foreground">{displayName}</span>
                        <span className="block text-xs text-muted-foreground">{t('ruleSets.conditionCount', { count: countRules(set.rules) })}</span>
                      </span>
                    </button>
                    <span className="flex items-center gap-0.5">
                      <Button size="icon-sm" variant="ghost" aria-label={t('ruleSets.editAria', { name: displayName })} title={t('common:actions.edit')} disabled={applying}
                        onClick={() => openSet(index)}>
                        <Pencil />
                      </Button>
                      <Button size="icon-sm" variant="ghost" aria-label={t('ruleSets.deleteAria', { name: displayName })} title={t('common:actions.delete')} disabled={applying}
                        onClick={() => onUpdateSettings({ ruleSets: ruleSets.filter((_, position) => position !== index) })}>
                        <Trash2 />
                      </Button>
                    </span>
                  </li>
                  )
                })}
              </ul>
            )}
          </SourceSectionCard>}
          {remote.error && <p role="alert" className="text-sm text-destructive">{remote.error}</p>}
          {(settings.providers ?? []).filter((p) => (ruleSetSourceFilter === 'all' || ruleSetSourceFilter === p.id) && remote.ruleSets.some((r) => r.providerId === p.id)).map((provider) => {
            const snapshot = remote.snapshots.find((s) => s.id === provider.id)
            const sets = remote.ruleSets.filter((r) => r.providerId === provider.id && resourceName(r).toLowerCase().includes(ruleSetQuery.trim().toLowerCase()))
            return <SourceSectionCard key={provider.id} title={provider.name} badge={t('ruleSets.remoteReadOnly')} tone={snapshot?.error ? 'warning' : 'default'} status={snapshot?.error ? <span className="text-xs text-amber-600">{t('ruleSets.updateFailedStale')}</span> : undefined} action={<Button size="sm" variant="outline" disabled={!!remote.updating || applying} onClick={() => void remote.update(provider.id)}>{t('ruleSets.updateNow')}</Button>}>
              {sets.length ? <ul className="divide-y divide-border">{sets.map((set) => (
                <li key={set.name} className="group/row flex items-center gap-2 py-2.5 pr-2 pl-4 hover:bg-muted/30">
                  <button type="button"
                    aria-label={t('ruleSets.viewRuleSetAria', { name: resourceName(set) })}
                    className="min-w-0 flex-1 cursor-pointer rounded-md text-left outline-none focus-visible:ring-1 focus-visible:ring-brand"
                    onClick={() => setPreviewSet(set)}>
                    <span className="block truncate font-mono text-[13px] font-medium text-foreground">{resourceName(set)}</span>
                    <span className="block text-xs text-muted-foreground">{t('ruleSets.conditionCount', { count: countRules(set.rules) })}</span>
                  </button>
                  <span className="flex items-center gap-0.5">
                    <Button size="icon-sm" variant="ghost" aria-label={t('ruleSets.viewAria', { name: resourceName(set) })} title={t('ruleSets.viewRulesTitle')} onClick={() => setPreviewSet(set)}>
                      <Eye />
                    </Button>
                  </span>
                </li>
              ))}</ul> : <p className="py-12 text-center text-[13px] text-muted-foreground">{t('ruleSets.noMatch')}</p>}
            </SourceSectionCard>
          })}
        </section>
      )}

      <Sheet open={previewSet !== null} onOpenChange={(open) => { if (!open) closeSet() }}><SheetContent>{previewSet && <div className="space-y-4 p-5"><SheetTitle>{resourceName(previewSet)}</SheetTitle><SheetDescription>{t('ruleSets.remoteDescription')}</SheetDescription><pre className="overflow-auto whitespace-pre-wrap text-xs">{previewSet.rules.join('\n')}</pre></div>}</SheetContent></Sheet>
      <RuleDetector settings={settings} open={detecting} onOpenChange={setDetecting} />

      <Sheet open={editingSet !== null} onOpenChange={(open) => { if (!open) closeSet() }}>
        {editingSet && (
          <SheetContent>
            <div className="border-b border-border p-5 pr-12">
              <SheetTitle className="text-[15px] font-semibold">{editingSet.index === null ? t('ruleSets.addTitle') : t('ruleSets.editTitle')}</SheetTitle>
              <SheetDescription className="mt-1 text-[13px] text-muted-foreground">
                {t('ruleSets.sheetDescription')}
              </SheetDescription>
            </div>
            <form className="flex min-h-0 flex-1 flex-col" onSubmit={(event) => { event.preventDefault(); saveSet() }}>
              <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-5">
                <div className="grid grid-cols-[minmax(0,1fr)_8.5rem] items-start gap-3">
                  <Field id="rule-set-name" label={t('ruleSets.nameLabel')}>
                    <Input id="rule-set-name" value={editingSet.name} disabled={applying}
                      placeholder={t('ruleSets.namePlaceholder')}
                      onChange={(event) => { setEditingSet({ ...editingSet, name: event.target.value }); setRuleSetError(null) }} />
                  </Field>
                  <ResourceIconPicker
                    kind="ruleSet"
                    value={editingSet.icon}
                    disabled={applying}
                    onChange={(icon) => setEditingSet({ ...editingSet, icon })}
                  />
                </div>
                <div className="space-y-2">
                  <label htmlFor="rule-set-conditions" className="text-xs text-muted-foreground">{t('ruleSets.conditionsLabel')}</label>
                  <Textarea id="rule-set-conditions" value={editingSet.text} disabled={applying}
                    rows={16} spellCheck={false}
                    placeholder={'DOMAIN-SUFFIX,example.com\nAND,((NETWORK,UDP),(DST-PORT,443))'}
                    className="resize-y font-mono text-xs leading-relaxed"
                    onChange={(event) => { setEditingSet({ ...editingSet, text: event.target.value }); setRuleSetError(null) }} />
                </div>
                {ruleSetError && <p role="alert" className="text-[13px] text-destructive">{ruleSetError}</p>}
              </div>
              <div className="flex justify-end gap-2 border-t border-border p-5">
                <Button type="button" variant="outline" size="sm" onClick={closeSet}>{t('common:actions.cancel')}</Button>
                <Button type="submit" size="sm" disabled={applying}>{t('common:actions.save')}</Button>
              </div>
            </form>
          </SheetContent>
        )}
      </Sheet>

    </div>
  )
}
