import { resourceName, nodeName } from '@/lib/providers'
import { normalizeNodeLabel } from '@/lib/countries'
import { useEffect, useMemo, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { TFunction } from 'i18next'
import { ArrowDownToLine, ArrowUpToLine, Ellipsis, GripVertical, Plus, Trash2 } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Switch } from '@/components/ui/switch'
import { Input } from '@/components/ui/input'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'
import { CodeEditor } from '@/components/common/CodeEditor'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { cn } from '@/lib/utils'
import { countRules, type EndpointNode, type NamedScript, type ProxyGroup, type ProxyNode, type RuleSet } from '@/types'
import { PolicyIcon } from '@/components/common/PolicyIcon'
import { ResourceIcon } from '@/components/common/ResourceIcon'
import { InterfaceSelect } from '@/components/common/InterfaceSelect'
import { OptionCombobox } from '@/components/common/OptionCombobox'
import { GroupedPickerDialog, type PickerGroup } from '@/components/common/GroupedPickerDialog'
import { getCountryRuleOptions, loadSiteCategories } from '@/lib/geo'
import { currentRecord, loadMeasurements } from '@/lib/measurements'
import { moveItem, useDragSort } from '@/hooks/use-drag-sort'
import { resourceAliases } from '@/lib/scripts'
import {
  BUILTIN_POLICIES,
  fieldOf,
  formatRow,
  getRuleFieldGroups,
  getRuleFields,
  inlineScriptFields,
  isRule,
  parseRow,
  quoteInlineScript,
  setRuleEnabled,
  storedRuleLines,
  type InlineScriptField,
  type Option,
  type OptionSource,
  type RuleRow,
} from '@/lib/rules'

const builtinPolicyLabel = (t: TFunction<['rules', 'common']>, policy: string): string | undefined =>
  policy === 'PASS' || policy === 'DIRECT' || policy === 'REJECT' ? t(`editor.builtinPolicies.${policy}`) : undefined

interface Entry {
  /** Line index in the rule text. */
  line: number
  row: RuleRow
}

type ScriptDraft = {
  line: number
  original: string
  value: string
} & ({ field: InlineScriptField } | { row: Extract<RuleRow, { kind: 'simple' }> })

interface RuleListEditorProps {
  rules: string[] | string
  proxies: ProxyNode[]
  /** Endpoint names or configs available as policies. */
  endpoints?: (EndpointNode | string)[]
  groups?: Pick<ProxyGroup, 'name' | 'icon'>[]
  /** Configured rule sets. */
  ruleSets: (RuleSet | string)[]
  scripts?: NamedScript[]
  /** Configured inbound names. */
  inbounds: string[]
  disabled?: boolean
  onChange: (rules: string[]) => void
}

const toOptions = (names: string[]): Option[] => names.map((name) => ({ value: name, label: name }))

type ReferenceKind = 'ruleSet' | 'script'
type ReferenceOption = Option & { aliases?: string[]; icon?: string }

function referenceOptions(resources: (RuleSet | NamedScript)[], localLabel: string): ReferenceOption[] {
  return resources.map((resource) => {
    const name = resourceName(resource)
    const label = resources.some((other) => other !== resource && resourceName(other) === name)
      ? `${name} · ${resource.providerName ?? localLabel}` : name
    return { value: resource.name, label, aliases: resourceAliases(resource).map((alias) => alias.toLowerCase()), icon: 'rules' in resource ? resource.icon : undefined }
  })
}

const referenceOption = (items: ReferenceOption[], value: string) =>
  items.find((item) => item.aliases?.includes(value.toLowerCase()))

function latencyMeta(latencyMs?: number | null, error?: string | null): { text?: string; className?: string } {
  if (error) return { text: error, className: 'text-destructive' }
  if (latencyMs == null) return {}
  if (latencyMs < 300) return { text: `${latencyMs} ms`, className: 'text-success' }
  if (latencyMs < 600) return { text: `${latencyMs} ms`, className: 'text-amber-700 dark:text-amber-400' }
  return { text: `${latencyMs} ms`, className: 'text-destructive' }
}

function buildFieldPickerGroups(activeFieldKey: string): PickerGroup[] {
  const visibleFields = getRuleFields().filter((item) => item.selectable || item.key === activeFieldKey)
  return getRuleFieldGroups().map((group) => ({
    label: group.label,
    items: visibleFields
      .filter((item) => item.group === group.key)
      .map((item) => ({
        value: item.key,
        label: item.label,
        description: item.description,
        keywords: [item.key, ...item.aliases].join(' '),
      })),
  })).filter((group) => group.items.length > 0)
}

/** Edits rule text as a structured list; each change modifies only its corresponding line while preserving comments, blank lines, and unstructured rules verbatim. */
export function RuleListEditor({ rules, proxies, endpoints = [], groups = [], ruleSets, scripts = [], inbounds, disabled, onChange }: RuleListEditorProps) {
  const { t, i18n } = useTranslation(['rules', 'common'])
  const localLabel = t('common:labels.local')
  const [sites, setSites] = useState<string[]>([])
  const [picking, setPicking] = useState<{ line: number; kind: 'field' | ReferenceKind | 'policy' } | null>(null)
  const [scriptDraft, setScriptDraft] = useState<ScriptDraft | null>(null)
  useEffect(() => {
    let active = true
    void loadSiteCategories().then((list) => { if (active) setSites(list) })
    return () => { active = false }
  }, [])
  const normalizedRuleSets = useMemo<RuleSet[]>(
    () => ruleSets.map((item) => (typeof item === 'string' ? { name: item, rules: [] } : item)),
    [ruleSets],
  )
  const endpointNames = useMemo(
    () => endpoints.map((item) => (typeof item === 'string' ? item : item.name)),
    [endpoints],
  )
  const sources: Record<OptionSource, ReferenceOption[]> = {
    ruleSet: referenceOptions(normalizedRuleSets, localLabel),
    script: referenceOptions(scripts, localLabel),
    inbound: toOptions(inbounds),
    country: getCountryRuleOptions(),
    site: toOptions(sites),
  }
  const lines = storedRuleLines(rules)
  const entries: Entry[] = []
  lines.forEach((text, line) => {
    const row = parseRow(text)
    if (row) entries.push({ line, row })
  })

  const commit = (next: string[]) => onChange(next)

  const update = (line: number, row: RuleRow) => {
    const next = [...lines]
    next[line] = formatRow(row)
    commit(next)
  }

  const remove = (line: number) => commit(lines.filter((_, index) => index !== line))

  const openScript = (line: number, field: InlineScriptField) => {
    setScriptDraft({ line, original: lines[line], value: field.value, field })
  }

  const saveScript = () => {
    if (!scriptDraft || disabled || !scriptDraft.value.trim()) return
    const { line, original, value } = scriptDraft
    if (lines[line] !== original) return
    if ('field' in scriptDraft) {
      const { start, end } = scriptDraft.field
      const next = [...lines]
      next[line] = original.slice(0, start) + quoteInlineScript(value) + original.slice(end)
      commit(next)
    } else {
      update(line, { ...scriptDraft.row, value })
    }
    setScriptDraft(null)
  }

  // Reorder only visible rows while keeping blank lines in place; keep raw text unformatted to avoid rewriting compound rules or comments.
  const reorder = (from: number, to: number) => {
    if (disabled || from === to) return
    const reordered = moveItem(entries.map(({ line }) => lines[line]), from, to)
    const next = [...lines]
    entries.forEach(({ line }, index) => { next[line] = reordered[index] })
    commit(next)
  }

  const { listRef, handleProps, rowClass } = useDragSort<HTMLDivElement>({
    disabled,
    onMove: reorder,
  })

  const add = () => {
    const next = [...lines]
    const last = entries.at(-1)
    const isFallback =
      last?.row.kind === 'simple' && fieldOf(last.row.token)?.input === 'none'
    // Rules placed after a fallback rule never take effect, so insert new rules before it.
    const at = last ? (isFallback ? last.line : last.line + 1) : next.length
    next.splice(at, 0, 'domain.suffix,,PASS')
    commit(next)
  }

  const policies = useMemo(
    () => [...BUILTIN_POLICIES, ...[...proxies.map((proxy) => proxy.name), ...endpointNames, ...groups.map((group) => group.name)].filter((name) => !BUILTIN_POLICIES.includes(name as never))],
    [proxies, endpointNames, groups],
  )

  const referenceKind = picking?.kind === 'ruleSet' || picking?.kind === 'script' ? picking.kind : null
  const referencePickerGroups = useMemo<PickerGroup[]>(() => {
    if (!referenceKind) return []
    const groups = new Map<string, PickerGroup['items']>()
    for (const resource of referenceKind === 'script' ? scripts : normalizedRuleSets) {
      const source = resource.providerName ?? localLabel
      const items = groups.get(source) ?? []
      items.push({
        value: resource.name, label: resourceName(resource), labelClassName: 'font-mono',
        keywords: resourceAliases(resource).join(' '),
        meta: 'rules' in resource ? t('ruleSets.conditionCount', { count: countRules(resource.rules) }) : undefined,
        icon: 'rules' in resource ? <ResourceIcon kind="ruleSet" icon={resource.icon} /> : undefined,
      })
      groups.set(source, items)
    }
    return [...groups].map(([label, items]) => ({ label, items }))
  }, [referenceKind, normalizedRuleSets, scripts, localLabel, t])

  const policyPickerGroups = useMemo<PickerGroup[]>(() => {
    void i18n.language
    if (picking?.kind !== 'policy') return []
    const measurements = loadMeasurements()
    const outbounds = [...proxies, ...endpoints.filter((item): item is EndpointNode => typeof item !== 'string')]
    const actionItems = [
      ...groups.map(({ name, icon }) => ({
        value: name,
        label: normalizeNodeLabel(name).name,
        meta: t('editor.proxyGroupMeta'),
        icon: <ResourceIcon kind="group" icon={icon} />,
      })),
      ...BUILTIN_POLICIES.map((name) => ({
        value: name,
        label: builtinPolicyLabel(t, name) ?? name,
        icon: <PolicyIcon policy={name} />,
      })),
    ]
    const proxyItems = proxies.map((proxy) => {
      const record = currentRecord(measurements.latency, outbounds, proxy.name)
      const meta = latencyMeta(record?.result.latencyMs, record?.result.error)
      return {
        value: proxy.name,
        label: nodeName(proxy),
        icon: <PolicyIcon policy={resourceName(proxy)} country={proxy.country} />,
        meta: meta.text,
        metaClassName: meta.className,
      }
    })
    const endpointItems = endpointNames.map((name) => ({
      value: name,
      label: normalizeNodeLabel(name).name,
      meta: t('editor.endpointMeta'),
      icon: <PolicyIcon policy={name} />,
    }))
    return [
      { label: t('editor.groupsAndBuiltins'), items: actionItems },
      ...[...new Set(proxies.map((p) => p.providerName ?? localLabel))].map((source) => ({ label: t('editor.sourceNodes', { source }), items: proxyItems.filter((item) => (proxies.find((p) => p.name === item.value)?.providerName ?? localLabel) === source) })),
      { label: t('editor.endpointsGroup'), items: endpointItems },
    ].filter((group) => group.items.length > 0)
  }, [picking?.kind, groups, proxies, endpoints, endpointNames, localLabel, t, i18n.language])

  const activeEntry = picking ? entries.find((entry) => entry.line === picking.line) : undefined
  const activeRow = activeEntry?.row.kind === 'simple' ? activeEntry.row : null
  const activeField = activeRow ? fieldOf(activeRow.token) ?? null : null
  const activePolicy = activeRow
    ? (BUILTIN_POLICIES.find((name) => name === activeRow.policy.toUpperCase()) ?? activeRow.policy)
    : ''

  const pickerConfig = picking?.kind === 'field'
    ? {
        title: t('editor.pickFieldTitle'),
        value: activeField?.key ?? '',
        groups: buildFieldPickerGroups(activeField?.key ?? ''),
        searchPlaceholder: t('editor.pickFieldSearch'),
        emptyText: t('editor.pickFieldEmpty'),
      }
    : referenceKind
      ? {
          title: t(referenceKind === 'script' ? 'editor.pickScriptTitle' : 'editor.pickRuleSetTitle'),
          value: referenceOption(sources[referenceKind], activeRow?.value ?? '')?.value ?? activeRow?.value ?? '',
          groups: referencePickerGroups,
          searchPlaceholder: t(referenceKind === 'script' ? 'editor.pickScriptSearch' : 'editor.pickRuleSetSearch'),
          emptyText: t(`editor.emptyOptions.${referenceKind}`),
        }
      : {
          title: t('editor.pickPolicyTitle'),
          value: activePolicy,
          groups: policyPickerGroups,
          searchPlaceholder: t('editor.pickPolicySearch'),
          emptyText: t('editor.pickPolicyEmpty'),
        }

const RULE_ROW_COLS =
  'grid grid-cols-[1.25rem_1.5rem_8rem_minmax(0,1fr)_1rem_9.5rem_auto] items-center gap-2 px-2'

  let ordinal = 0
  return (
    <div className="space-y-3">
      {entries.length === 0 ? (
        <div className="border-y border-border py-10 text-center text-[13px] text-muted-foreground">
          {t('editor.emptyRules')}
        </div>
      ) : (
        <div>
          <div className={cn(RULE_ROW_COLS, 'border-b border-border py-1.5 text-xs text-muted-foreground')}>
            <span />
            <span className="text-right">#</span>
            <span>{t('editor.colType')}</span>
            <span className="px-2">{t('editor.colMatch')}</span>
            <span />
            <span className="px-1">{t('editor.colPolicy')}</span>
            <span className="pr-7 text-right">{t('editor.colEnabled')}</span>
          </div>
          <div ref={listRef} className="divide-y divide-border border-b border-border">
            {entries.map(({ line, row }, position) => {
              const number = isRule(row) ? ++ordinal : null
              const disabledRow = row.enabled === false
              const scripts = row.kind === 'comment' ? [] : inlineScriptFields(lines[line])
              return (
                <div
                  key={line}
                  data-sort-row
                  className={cn(
                    'group/row relative py-2 transition-colors',
                    RULE_ROW_COLS,
                    row.kind === 'comment' ? 'bg-foreground/[0.025]' : 'hover:bg-foreground/[0.03]',
                    rowClass(position),
                  )}
                >
                  <Button
                    size="icon-xs"
                    variant="ghost"
                    aria-label={t('editor.dragRowAria', { row: position + 1 })}
                    title={t('editor.dragTitle')}
                    disabled={disabled || entries.length < 2}
                    className={cn('h-7 w-5 touch-none cursor-grab active:cursor-grabbing', entries.length < 2 ? 'invisible' : 'opacity-0 group-hover/row:opacity-100 focus-visible:opacity-100 disabled:opacity-0')}
                    {...handleProps(position)}
                  >
                    <GripVertical />
                  </Button>
                  <span className={cn('text-right text-xs tabular-nums text-muted-foreground', disabledRow && 'opacity-50')}>
                    {number}
                  </span>
                  {row.kind === 'simple' ? (
                    <SimpleRow
                      row={row}
                      policies={policies}
                      proxies={proxies}
                      group={groups.find((group) => group.name === row.policy)}
                      sources={sources}
                      disabled={disabled}
                      dimmed={disabledRow}
                      onPickField={() => setPicking({ line, kind: 'field' })}
                      onPickReference={(kind) => setPicking({ line, kind })}
                      onPickPolicy={() => setPicking({ line, kind: 'policy' })}
                      onEditScript={() => { if (scripts[0]) openScript(line, scripts[0]) }}
                      onChange={(next) => update(line, { ...next, enabled: row.enabled })}
                    />
                  ) : (
                    <div
                      className={cn(
                        'col-span-4 flex min-w-0 items-center gap-2 font-mono text-xs',
                        row.kind === 'comment'
                          ? 'text-muted-foreground'
                          : 'rounded-md bg-muted/50 px-2 py-1 text-foreground',
                        disabledRow && 'opacity-50',
                      )}
                      title={row.kind === 'raw' && scripts.length === 0 ? t('editor.rawRuleTooltip') : undefined}
                    >
                      {scripts.length === 1 ? (
                        <button type="button" className="min-w-0 cursor-pointer truncate text-left hover:text-brand focus-visible:outline-brand disabled:cursor-default"
                          disabled={disabled} aria-label={t('editor.editExpression')} title={t('editor.editExpression')}
                          onClick={() => openScript(line, scripts[0])}>{row.text}</button>
                      ) : <span className="truncate">{row.text}</span>}
                    </div>
                  )}
                  <div className="flex items-center justify-end gap-1.5">
                    {isRule(row) && (
                      <Switch
                        size="sm"
                        checked={row.enabled !== false}
                        disabled={disabled}
                        aria-label={t('editor.enableRuleAria', { number })}
                        onCheckedChange={(enabled) => {
                          const next = [...lines]
                          next[line] = setRuleEnabled(lines[line], enabled)
                          commit(next)
                        }}
                      />
                    )}
                    <DropdownMenu>
                      <DropdownMenuTrigger
                        disabled={disabled}
                        render={
                          <Button
                            size="icon-xs"
                            variant="ghost"
                            aria-label={t('editor.moreActionsAria', { row: position + 1 })}
                            className="opacity-60 transition-opacity group-hover/row:opacity-100 group-focus-within/row:opacity-100"
                          />
                        }
                      >
                        <Ellipsis />
                      </DropdownMenuTrigger>
                      <DropdownMenuContent align="end" className="min-w-32">
                        {row.kind === 'raw' && scripts.length > 1 && <>
                          {scripts.map((script, index) => (
                            <DropdownMenuItem key={script.start} onClick={() => openScript(line, script)}>
                              {t('editor.editExpressionIndex', { index: index + 1 })}
                            </DropdownMenuItem>
                          ))}
                          <DropdownMenuSeparator />
                        </>}
                        <DropdownMenuItem disabled={disabled || position === 0} onClick={() => reorder(position, 0)}>
                          <ArrowUpToLine />{t('editor.moveTop')}
                        </DropdownMenuItem>
                        <DropdownMenuItem disabled={disabled || position === entries.length - 1} onClick={() => reorder(position, entries.length - 1)}>
                          <ArrowDownToLine />{t('editor.moveBottom')}
                        </DropdownMenuItem>
                        <DropdownMenuSeparator />
                        <DropdownMenuItem variant="destructive" disabled={disabled} onClick={() => remove(line)}>
                          <Trash2 />{t('common:actions.delete')}
                        </DropdownMenuItem>
                      </DropdownMenuContent>
                    </DropdownMenu>
                  </div>
                </div>
              )
            })}
          </div>
        </div>
      )}
      <Button size="sm" variant="outline" disabled={disabled} onClick={add}>
        <Plus data-icon="inline-start" />
        {t('actions.addRule')}
      </Button>
      <GroupedPickerDialog
        open={picking !== null && activeRow !== null}
        onOpenChange={(open) => { if (!open) setPicking(null) }}
        title={pickerConfig.title}
        value={pickerConfig.value}
        groups={pickerConfig.groups}
        searchPlaceholder={pickerConfig.searchPlaceholder}
        emptyText={pickerConfig.emptyText}
        caseInsensitive
        onSelect={(selected) => {
          if (!picking || !activeRow) return
          if (picking.kind === 'field') {
            const next = getRuleFields().find((item) => item.key === selected)
            if (!next) return
            if (next.input === 'script') {
              const line = picking.line
              const field = inlineScriptFields(lines[line])[0]
              if (field) openScript(line, field)
              else setScriptDraft({ line, original: lines[line], value: '', row: { ...activeRow, token: next.key } })
              return
            }
            const value = next.input === 'choice'
              ? next.choices![0].value
              : next.input === 'text' && activeField?.input === 'text'
                ? activeRow.value
                : ''
            update(picking.line, { ...activeRow, token: next.key, value })
          } else if (picking.kind === 'ruleSet' || picking.kind === 'script') {
            update(picking.line, { ...activeRow, value: selected })
          } else {
            update(picking.line, { ...activeRow, policy: selected })
          }
        }}
      />
      <Sheet open={scriptDraft !== null} onOpenChange={(open) => { if (!open) setScriptDraft(null) }}>
        {scriptDraft && <SheetContent>
          <div className="border-b border-border p-5 pr-12">
            <SheetTitle className="text-[15px] font-semibold">{t('editor.inlineSheetTitle')}</SheetTitle>
            <SheetDescription className="mt-1 text-[13px] text-muted-foreground">
              {t('editor.inlineSheetDescription')}
            </SheetDescription>
          </div>
          <div className="flex min-h-0 flex-1 flex-col p-5">
            <CodeEditor label={t('editor.matchExpressionAria')} language="javascript" scriptKind="flowExpression" className="flex-1"
              value={scriptDraft.value} readOnly={disabled}
              onChange={(value) => setScriptDraft((draft) => draft && { ...draft, value })} />
          </div>
          <div className="flex justify-end gap-2 border-t border-border p-5">
            <Button size="sm" variant="outline" onClick={() => setScriptDraft(null)}>{t('common:actions.cancel')}</Button>
            <Button size="sm" disabled={disabled || !scriptDraft.value.trim() || lines[scriptDraft.line] !== scriptDraft.original}
              onClick={saveScript}>{t('common:actions.save')}</Button>
          </div>
        </SheetContent>}
      </Sheet>
    </div>
  )
}

/** Fixed-choice rule value selector; preserves any existing value outside the predefined choices as an extra option. */
function ChoiceSelect({
  label,
  value,
  choices,
  disabled,
  onChange,
}: {
  label: string
  value: string
  choices: { value: string; label: string }[]
  disabled?: boolean
  onChange: (value: string) => void
}) {
  const current = value.toUpperCase()
  const items = [
    ...(current !== '' && !choices.some((choice) => choice.value === current) ? [{ value: current, label: value }] : []),
    ...choices,
  ]
  return (
    <Select value={current} items={items} disabled={disabled}
      onValueChange={(next) => { if (next !== null) onChange(next) }}>
      <SelectTrigger
        aria-label={label}
        className="h-7 w-fit max-w-full border-transparent bg-transparent px-2 text-xs shadow-none hover:bg-accent dark:bg-transparent dark:hover:bg-accent [&>svg]:hidden"
      >
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {items.map((item) => (
          <SelectItem key={item.value} value={item.value}>{item.label}</SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}

function policyPillClass(policy: string, known: boolean, dimmed: boolean) {
  if (dimmed) return 'border-border bg-transparent text-muted-foreground'
  if (!known) return 'border-destructive/50 bg-destructive/10 text-destructive hover:bg-destructive/15'
  if (policy === 'REJECT') return 'border-transparent bg-destructive/12 text-destructive hover:bg-destructive/20'
  if (policy === 'PASS') return 'border-transparent bg-success/12 text-success hover:bg-success/20'
  if (policy === 'DIRECT') return 'border-border/80 bg-card text-foreground hover:bg-muted'
  return 'border-brand/25 bg-brand/10 text-foreground hover:bg-brand/16'
}

function SimpleRow({
  row,
  policies,
  proxies,
  group,
  sources,
  disabled,
  dimmed,
  onPickField,
  onPickReference,
  onPickPolicy,
  onEditScript,
  onChange,
}: {
  row: Extract<RuleRow, { kind: 'simple' }>
  policies: string[]
  proxies: ProxyNode[]
  group?: Pick<ProxyGroup, 'icon'>
  sources: Record<OptionSource, ReferenceOption[]>
  disabled?: boolean
  dimmed?: boolean
  onPickField: () => void
  onPickReference: (kind: ReferenceKind) => void
  onPickPolicy: () => void
  onEditScript: () => void
  onChange: (row: RuleRow) => void
}) {
  const { t } = useTranslation(['rules', 'common'])
  const localLabel = t('common:labels.local')
  const field = fieldOf(row.token)!
  const builtin = BUILTIN_POLICIES.find((name) => name === row.policy.toUpperCase())
  const policy = builtin ?? row.policy
  const known = policies.includes(policy)
  const proxy = proxies.find((p) => p.name === policy)
  const nodeLabel = proxy ? nodeName(proxy) + (proxies.filter((p) => nodeName(p) === nodeName(proxy)).length > 1 ? ` · ${proxy.providerName ?? localLabel}` : '') : normalizeNodeLabel(policy).name
  const policyLabel = builtinPolicyLabel(t, policy) ?? (known ? nodeLabel : t('editor.notAdded', { name: policy }))
  const referenceKind = field.source === 'ruleSet' || field.source === 'script' ? field.source : null
  const reference = row.value && referenceKind ? referenceOption(sources[referenceKind], row.value) : undefined
  const referenceLabel = row.value && referenceKind
    ? reference?.label ?? t('editor.notAdded', { name: row.value })
    : field.placeholder
  const countryFor = (name: string) => proxies.find((proxy) => proxy.name.toLowerCase() === name.toLowerCase())?.country

  return (
    <>
      <div className={cn('min-w-0', dimmed && 'opacity-50')}>
        <button
          type="button"
          data-slot="select-trigger"
          aria-label={t('editor.ruleTypeAria')}
          disabled={disabled}
          onClick={onPickField}
          className="inline-flex h-7 max-w-full cursor-pointer items-center rounded-sm border-0 bg-transparent text-xs font-normal text-foreground outline-none hover:text-brand focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-not-allowed disabled:opacity-50"
        >
          <span className="truncate">{field.label}</span>
        </button>
      </div>
      <div className={cn('min-w-0', dimmed && 'opacity-50')}>
        {field.input === 'text' ? (
          <Input
            aria-label={t('editor.ruleValueAria')}
            aria-invalid={row.value === ''}
            className="h-7 border-transparent bg-transparent px-2 font-mono text-xs shadow-none hover:border-border focus-visible:border-brand focus-visible:bg-card dark:bg-transparent dark:focus-visible:bg-card"
            value={row.value}
            placeholder={field.placeholder}
            spellCheck={false}
            disabled={disabled}
            onChange={(event) => onChange({ ...row, value: event.target.value.replace(/[,()]/g, '') })}
          />
        ) : field.input === 'script' ? (
          <Button variant="ghost" size="xs" disabled={disabled} aria-label={t('editor.editExpression')}
            className="h-7 max-w-full justify-start" onClick={onEditScript}>
            <span className="truncate font-mono font-normal">{row.value || field.placeholder}</span>
          </Button>
        ) : referenceKind ? (
          <button
            type="button"
            data-slot="select-trigger"
            aria-label={field.label}
            aria-invalid={row.value === ''}
            disabled={disabled}
            onClick={() => onPickReference(referenceKind)}
            className={cn(
              'inline-flex h-7 max-w-full cursor-pointer items-center gap-1.5 rounded-md border border-transparent px-2 transition-colors outline-none hover:bg-accent focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-not-allowed disabled:opacity-50 aria-invalid:border-destructive',
              row.value === '' ? 'text-xs text-muted-foreground' : 'font-mono text-xs text-foreground',
            )}
          >
            {referenceKind === 'ruleSet' && reference && <ResourceIcon kind="ruleSet" icon={reference.icon} className="size-3.5" />}
            <span className="truncate">{referenceLabel}</span>
          </button>
        ) : field.input === 'options' ? (
          <OptionCombobox
            label={field.label}
            value={row.value}
            options={sources[field.source!]}
            placeholder={field.placeholder}
            disabled={disabled}
            empty={sources[field.source!].length === 0 ? t(`editor.emptyOptions.${field.source!}`) : undefined}
            hideChevron
            triggerClassName="h-7 w-fit max-w-full border-transparent bg-transparent px-2 text-xs font-normal hover:bg-accent dark:bg-transparent dark:hover:bg-accent"
            onChange={(value) => onChange({ ...row, value })}
          />
        ) : field.input === 'interface' ? (
          <InterfaceSelect
            value={row.value}
            invalid={row.value === ''}
            disabled={disabled}
            className="h-7 w-fit max-w-full border-transparent bg-transparent px-2 text-xs shadow-none hover:bg-accent dark:bg-transparent dark:hover:bg-accent [&>svg]:hidden"
            onChange={(value) => onChange({ ...row, value })}
          />
        ) : field.input === 'choice' ? (
          <ChoiceSelect
            label={field.label}
            value={row.value}
            choices={field.choices!}
            disabled={disabled}
            onChange={(value) => onChange({ ...row, value })}
          />
        ) : (
          <span className="inline-flex h-7 items-center px-2 text-xs text-muted-foreground">{t('editor.matchesAll')}</span>
        )}
      </div>
      <span aria-hidden className={cn('text-center text-xs text-muted-foreground select-none', dimmed && 'opacity-50')}>
        →
      </span>
      <div className={cn('min-w-0', dimmed && 'opacity-50')}>
        <button
          type="button"
          data-slot="select-trigger"
          aria-label={t('editor.policyAria')}
          disabled={disabled}
          onClick={onPickPolicy}
          className={cn(
            'inline-flex h-7 max-w-full cursor-pointer items-center gap-1.5 rounded-full border px-2.5 text-xs font-medium transition-colors outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-not-allowed disabled:opacity-50',
            policyPillClass(policy, known, Boolean(dimmed)),
          )}
        >
          {group ? <ResourceIcon kind="group" icon={group.icon} className="size-3.5" />
            : <PolicyIcon policy={proxy ? resourceName(proxy) : policy} country={countryFor(policy)} />}
          <span className="truncate">{policyLabel}</span>
        </button>
      </div>
    </>
  )
}
