import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, Ellipsis, GripVertical, Info, Pencil, Plus, Trash2 } from 'lucide-react'
import type { DnsConfig, DnsRoutingMode, DnsRoutingRule } from '@/types'
import type { DnsRuleHits } from '@/lib/dns-quality'
import { backend } from '@/lib/backend'
import { Button } from '@/components/ui/button'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { CodeEditor } from '@/components/common/CodeEditor'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuSeparator, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from '@/components/ui/tooltip'
import { Choice, Field, ListField } from '@/components/common/ConfigForm'
import { GroupedPickerDialog } from '@/components/common/GroupedPickerDialog'
import { OptionCombobox } from '@/components/common/OptionCombobox'
import { Sheet, SheetContent, SheetTitle, SheetDescription } from '@/components/ui/sheet'
import { dnsRoutingError } from '@/lib/config-form'
import { cleanDnsRule, DNS_QUERY_TYPES, dnsMatchEntry, getDnsMatchFields, makeDnsMatch, type DnsMatchKind } from '@/lib/dns-routing'
import { formatNumber } from '@/lib/format'
import { loadSiteCategories } from '@/lib/geo'
import { moveItem, useDragSort } from '@/hooks/use-drag-sort'
import { cn } from '@/lib/utils'

type Routing = NonNullable<DnsConfig['routing']>
type Editor = { kind: 'fallback'; upstream: string[] } | { kind: 'rule'; index: number | null; draft: DnsRoutingRule }
const MODE_VALUES: readonly (DnsRoutingMode | 'off')[] = ['off', 'dnsRules', 'trafficRules']

const ROW_COLS = 'grid grid-cols-[1.25rem_1.5rem_6rem_minmax(0,1fr)_minmax(7rem,0.7fr)_4rem_2rem] items-center gap-x-2'
const CELL_BUTTON = 'min-w-0 cursor-pointer rounded-md px-2 py-1 text-left text-xs outline-none transition-colors hover:bg-accent focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-not-allowed disabled:opacity-50'

function hitLabel(count?: number) {
  return count === undefined ? '—' : formatNumber(count)
}

function MatchOptions({ label, value, options, allowCustom = false, onChange }: { label: string; value: string[]; options: string[]; allowCustom?: boolean; onChange: (value: string[]) => void }) {
  const { t } = useTranslation('dns')
  return <Field label={label}>
    <div className="space-y-2">
      {!!value.length && <div className="flex flex-wrap gap-1.5">{value.map((item, index) => (
        <Button key={index} type="button" variant="outline" size="sm" className="h-7 font-mono text-xs" aria-label={t('routing.removeItemAria', { item })} onClick={() => onChange(value.filter((_, i) => i !== index))}>
          {item}<Trash2 className="size-3" />
        </Button>
      ))}</div>}
      <OptionCombobox label={label} value="" required={false} allowCustom={allowCustom} options={options.filter((option) => !value.some((item) => item.toLowerCase() === option.toLowerCase())).map((item) => ({ value: item, label: item }))} placeholder={t('routing.addFieldPlaceholder', { label })} onChange={(item) => { if (item && !value.some((selected) => selected.toLowerCase() === item.toLowerCase())) onChange([...value, item]) }} />
    </div>
  </Field>
}

export function DnsRouting({ dns, busy, hits, onChange }: { dns: DnsConfig; busy: boolean; hits?: DnsRuleHits | null; onChange: (routing: DnsConfig['routing']) => void }) {
  const { t } = useTranslation(['dns', 'common'])
  const modes = MODE_VALUES.map((value) => ({ value, label: t(`routing.modes.${value}`) }))
  const matchFields = getDnsMatchFields()
  const [editor, setEditor] = useState<Editor | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [validationContext, setValidationContext] = useState<{ routing: DnsConfig['routing']; upstream: DnsConfig['upstream'] } | null>(null)
  const validation = useRef({ active: true })
  const saving = useRef(false)
  const validating = validationContext !== null && validationContext.routing === dns.routing && validationContext.upstream === dns.upstream
  const locked = busy || validating
  const [picking, setPicking] = useState<number | null>(null)
  const [sites, setSites] = useState<string[]>([])
  useEffect(() => {
    let active = true
    void loadSiteCategories().then((items) => { if (active) setSites(items) })
    return () => { active = false }
  }, [])
  const routing = dns.routing
  const rules = routing?.rules ?? []
  const fallback = routing?.fallback ?? []
  const mode = routing ? (routing.mode ?? 'dnsRules') : 'off'
  useEffect(() => {
    const context = { active: true }
    validation.current = context
    saving.current = false
    return () => { context.active = false }
  }, [routing, dns.upstream])
  const open = (next: Editor) => { setError(null); setEditor(next) }
  const change = (next: Editor) => { setError(null); setEditor(next) }
  const editRule = (index: number) => open({ kind: 'rule', index, draft: structuredClone(rules[index]) })
  const reorder = (from: number, to: number) => { if (!locked && routing) onChange({ ...routing, rules: moveItem(rules, from, to) }) }
  const { listRef, handleProps, rowClass } = useDragSort<HTMLDivElement>({ disabled: locked, onMove: reorder })
  const save = async () => {
    if (!editor || !routing || locked || saving.current) return
    const next: Routing = editor.kind === 'fallback'
      ? { ...routing, fallback: editor.upstream }
      : { ...routing, rules: editor.index === null ? [...rules, cleanDnsRule(editor.draft)] : rules.map((item, i) => i === editor.index ? cleanDnsRule(editor.draft) : item) }
    const problem = dnsRoutingError(next, dns.upstream)
    if (problem) { setError(problem); return }
    if (editor.kind === 'rule' && 'inline_script' in editor.draft.match) {
      if (!backend) { setError(t('routing.errors.noBackend')); return }
      const request = validation.current
      saving.current = true
      setValidationContext({ routing, upstream: dns.upstream })
      setError(null)
      try {
        await backend.validateDnsRule(cleanDnsRule(editor.draft))
        if (!request.active) return
      } catch (reason) {
        if (request.active) setError(typeof reason === 'string' ? reason : reason instanceof Error ? reason.message : t('routing.errors.scriptValidationFailed'))
        return
      } finally {
        if (request.active) {
          saving.current = false
          setValidationContext(null)
        }
      }
    }
    onChange(next)
    setEditor(null)
    setError(null)
  }
  const entry = editor?.kind === 'rule' ? dnsMatchEntry(editor.draft.match) : null
  const field = matchFields.find((item) => item.key === entry?.[0])
  const changeKind = (kind: DnsMatchKind, draft: DnsRoutingRule): DnsRoutingRule => {
    const [previous, value] = dnsMatchEntry(draft.match)
    const keep = previous === kind || (['domain.name', 'domain.suffix'].includes(previous) && ['domain.name', 'domain.suffix'].includes(kind))
    return { match: makeDnsMatch(kind, keep ? value : []), upstream: draft.upstream, ...(kind === 'inline_script' && draft.geosite ? { geosite: draft.geosite } : {}) }
  }
  const changeMatch = (value: string | string[]) => {
    if (editor?.kind === 'rule' && entry) change({ ...editor, draft: { ...editor.draft, match: makeDnsMatch(entry[0], value) } })
  }
  return <section className="space-y-3">
    <div className="flex min-h-8 items-center justify-between gap-3">
      <div className="flex items-center gap-2">
        <h3 className="text-sm font-semibold">{t('routing.title')}</h3>
        <TooltipProvider><Tooltip>
          <TooltipTrigger render={<button type="button" aria-label={t('routing.infoAria')} className="inline-flex size-5 cursor-pointer items-center justify-center rounded text-muted-foreground outline-none transition-colors hover:text-foreground focus-visible:ring-1 focus-visible:ring-brand"><Info className="size-3.5" /></button>} />
          <TooltipContent side="top" className="max-w-72 leading-relaxed">{t('routing.infoTooltip')}</TooltipContent>
        </Tooltip></TooltipProvider>
        {mode === 'dnsRules' && <span className="text-xs text-muted-foreground">{t('routing.ruleCount', { count: rules.length })}</span>}
      </div>
      <Select value={mode} items={modes} disabled={locked} onValueChange={(next) => {
        if (!next) return
        setEditor(null)
        setPicking(null)
        if (next === 'off') {
          onChange(undefined)
        } else if (next === 'trafficRules') {
          onChange({ ...routing, mode: next })
        } else if (next === 'dnsRules') {
          onChange({
            mode: next,
            fallback: fallback.length ? fallback : dns.upstream.map(({ name }) => name),
            rules,
          })
        }
      }}>
        <SelectTrigger size="sm" aria-label={t('routing.modeAria')}><SelectValue /></SelectTrigger>
        <SelectContent>{modes.map(({ value, label }) => <SelectItem key={value} value={value}>{label}</SelectItem>)}</SelectContent>
      </Select>
    </div>
    {mode === 'trafficRules' ? <p className="py-4 text-xs text-muted-foreground">{t('routing.trafficRulesDescription')}</p> : !routing ? <p className="py-4 text-xs text-muted-foreground">{t('routing.offDescription')}</p> : <>
      <div className="overflow-x-auto"><div className="min-w-[36rem]">
        <div className={cn(ROW_COLS, 'border-b border-border py-1.5 text-xs text-muted-foreground')}>
          <span /><span className="text-right">#</span><span>{t('routing.colType')}</span><span className="px-2">{t('routing.colMatch')}</span><span className="px-2">{t('routing.colServers')}</span><span className="text-right">{t('routing.colHits')}</span><span />
        </div>
        <div ref={listRef} className="divide-y divide-border border-b border-border">
          {rules.map((rule, index) => {
            const [kind, value] = dnsMatchEntry(rule.match)
            const label = matchFields.find((item) => item.key === kind)?.label ?? kind
            const summary = Array.isArray(value) ? value.join(t('routing.listSeparator')) : value
            return <div key={index} data-sort-row className={cn(ROW_COLS, 'group/row relative py-2 transition-colors hover:bg-foreground/[0.03]', rowClass(index))}>
              <Button type="button" size="icon-xs" variant="ghost" aria-label={t('routing.dragRuleAria', { number: index + 1 })} disabled={locked || rules.length < 2} className="h-7 w-5 touch-none cursor-grab opacity-0 group-hover/row:opacity-100 focus-visible:opacity-100 active:cursor-grabbing" {...handleProps(index)}><GripVertical /></Button>
              <span className="text-right text-xs tabular-nums text-muted-foreground">{index + 1}</span>
              <button type="button" disabled={locked} aria-label={t('routing.ruleTypeAria', { number: index + 1 })} onClick={() => setPicking(index)} className={cn(CELL_BUTTON, 'truncate')}><span className="truncate">{label}</span></button>
              <button type="button" disabled={locked} aria-label={t('routing.editMatchAria', { number: index + 1 })} className={cn(CELL_BUTTON, 'truncate font-mono')} title={summary} onClick={() => editRule(index)}>{summary || t('routing.enterMatchPlaceholder')}</button>
              <button type="button" disabled={locked} aria-label={t('routing.editServersAria', { number: index + 1 })} className={cn(CELL_BUTTON, 'truncate')} title={rule.upstream.join(' → ')} onClick={() => editRule(index)}>{rule.upstream.join(' → ') || t('routing.selectServersPlaceholder')}</button>
              <span className="text-right text-xs tabular-nums text-muted-foreground" title={t('routing.hitsTooltip')}>{hitLabel(hits?.rules[index])}</span>
              <DropdownMenu>
                <DropdownMenuTrigger disabled={locked} render={<Button type="button" variant="ghost" size="icon-xs" aria-label={t('routing.moreActionsAria', { number: index + 1 })} className="opacity-60 group-hover/row:opacity-100" />}><Ellipsis /></DropdownMenuTrigger>
                <DropdownMenuContent align="end" className="min-w-32">
                  <DropdownMenuItem onClick={() => editRule(index)}><Pencil />{t('common:actions.edit')}</DropdownMenuItem>
                  <DropdownMenuItem disabled={index === 0} onClick={() => reorder(index, index - 1)}><ArrowUp />{t('routing.moveUp')}</DropdownMenuItem>
                  <DropdownMenuItem disabled={index === rules.length - 1} onClick={() => reorder(index, index + 1)}><ArrowDown />{t('routing.moveDown')}</DropdownMenuItem>
                  <DropdownMenuSeparator />
                  <DropdownMenuItem variant="destructive" onClick={() => { setPicking(null); onChange({ ...routing, rules: rules.filter((_, i) => i !== index) }) }}><Trash2 />{t('common:actions.delete')}</DropdownMenuItem>
                </DropdownMenuContent>
              </DropdownMenu>
            </div>
          })}
        </div>
        {!rules.length && <p className="py-8 text-center text-[13px] text-muted-foreground">{t('routing.emptyRules')}</p>}
        <div className={cn(ROW_COLS, 'border-b border-border py-2')}>
          <span /><span /><span className="text-xs text-muted-foreground">{t('routing.allOther')}</span><span className="px-2 text-xs text-muted-foreground">{t('routing.defaultServers')}</span>
          <button type="button" disabled={locked} className={cn(CELL_BUTTON, 'truncate')} aria-label={t('routing.editDefaultServersAria')} title={fallback.join(' → ')} onClick={() => open({ kind: 'fallback', upstream: [...fallback] })}>{fallback.join(' → ') || t('routing.selectServersPlaceholder')}</button><span className="text-right text-xs tabular-nums text-muted-foreground" title={t('routing.hitsTooltip')}>{hitLabel(hits?.fallback)}</span><span />
        </div>
      </div></div>
      <Button type="button" variant="outline" size="sm" disabled={locked} onClick={() => open({ kind: 'rule', index: null, draft: { match: { 'domain.suffix': [] }, upstream: [] } })}><Plus data-icon="inline-start" />{t('routing.addRule')}</Button>
    </>}
    <GroupedPickerDialog open={picking !== null && !!rules[picking]} onOpenChange={(next) => { if (!next) setPicking(null) }} title={t('routing.pickTypeTitle')} value={picking !== null && rules[picking] ? dnsMatchEntry(rules[picking].match)[0] : ''} groups={[{ label: t('routing.pickTypeGroup'), items: matchFields.map((item) => ({ value: item.key, label: item.label, description: item.description, keywords: item.key })) }]} searchPlaceholder={t('routing.pickTypeSearch')} onSelect={(selected) => {
      if (picking !== null && rules[picking]) open({ kind: 'rule', index: picking, draft: changeKind(selected as DnsMatchKind, structuredClone(rules[picking])) })
    }} />
    <Sheet open={editor !== null} onOpenChange={(next) => { if (!next && !locked) { setEditor(null); setError(null) } }}>
      {editor && <SheetContent>
        <div className="border-b border-border p-5 pr-12">
          <SheetTitle className="text-[15px] font-semibold">{t(editor.kind === 'fallback' ? 'routing.defaultServers' : editor.index === null ? 'routing.addRuleTitle' : 'routing.editRuleTitle')}</SheetTitle>
          <SheetDescription className="mt-1 text-[13px] text-muted-foreground">{t(editor.kind === 'fallback' ? 'routing.fallbackDescription' : 'routing.ruleDescription')}</SheetDescription>
        </div>
        <form className="flex min-h-0 flex-1 flex-col" onSubmit={(event) => { event.preventDefault(); event.stopPropagation(); void save() }}>
          <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain p-5">
            <fieldset disabled={locked} className="space-y-4 disabled:opacity-60">
              {editor.kind === 'rule' && entry && field && <>
                <Choice label={t('routing.matchTypeLabel')} value={entry[0]} options={matchFields.map((item) => ({ value: item.key, label: item.label }))} onChange={(kind) => change({ ...editor, draft: changeKind(kind as DnsMatchKind, editor.draft) })} />
                {entry[0] === 'inline_script' ? <>
                  <Field label={t('routing.matchExpressionLabel')} hint={t('routing.matchExpressionHint')}>
                    <CodeEditor label={t('routing.matchExpressionLabel')} language="javascript" scriptKind="dns" lineNumbers={false} className="h-56" readOnly={locked} value={typeof entry[1] === 'string' ? entry[1] : ''} onChange={changeMatch} />
                  </Field>
                  <MatchOptions label={t('routing.domainCategoriesLabel')} allowCustom value={editor.draft.geosite ?? []} options={sites} onChange={(geosite) => change({ ...editor, draft: { ...editor.draft, geosite } })} />
                  <p className="text-xs text-muted-foreground">{t('routing.scriptGeositeHint')}</p>
                </> : entry[0] === 'domain.geo' || entry[0] === 'query.type'
                  ? <MatchOptions label={t(entry[0] === 'domain.geo' ? 'routing.domainCategoriesLabel' : 'routing.queryTypesLabel')} allowCustom={entry[0] === 'domain.geo'} value={Array.isArray(entry[1]) ? entry[1] : []} options={entry[0] === 'domain.geo' ? sites : [...DNS_QUERY_TYPES]} onChange={changeMatch} />
                  : <ListField label={t('routing.matchValuesLabel')} value={Array.isArray(entry[1]) ? entry[1] : []} onChange={changeMatch} placeholder={field.placeholder} hint={t(entry[0] === 'domain.suffix' ? 'routing.suffixHint' : 'routing.exactHint')} />}
              </>}
              <ServerOrder label={t('routing.serversLabel')} servers={dns.upstream} value={editor.kind === 'fallback' ? editor.upstream : editor.draft.upstream} onChange={(upstream) => change(editor.kind === 'fallback' ? { ...editor, upstream } : { ...editor, draft: { ...editor.draft, upstream } })} />
            </fieldset>
            {error && <p role="alert" className="rounded-lg bg-destructive/10 px-3 py-2 text-[13px] text-destructive">{error}</p>}
          </div>
          <div className="flex justify-end gap-2 border-t border-border p-5">
            <Button type="button" variant="outline" size="sm" disabled={locked} onClick={() => { setEditor(null); setError(null) }}>{t('common:actions.cancel')}</Button>
            <Button type="submit" size="sm" disabled={locked}>{validating ? t('routing.validating') : t('common:actions.save')}</Button>
          </div>
        </form>
      </SheetContent>}
    </Sheet>
  </section>
}
function ServerOrder({ label, servers, value, onChange }: {
  label: string
  servers: DnsConfig['upstream']
  value: string[]
  onChange: (value: string[]) => void
}) {
  const { t } = useTranslation('dns')
  const available = servers.filter((server) => !value.some((name) => name.toLowerCase() === server.name.toLowerCase()))
  return (
    <div className="space-y-2 py-2.5">
      <p className="text-[13px]">{label}</p>
      {value.map((name, index) => (
        <div key={index} className="flex items-center gap-2 text-[13px]">
          <span className="min-w-0 flex-1 break-all">{index + 1}. {name}</span>
          <Button type="button" variant="ghost" size="icon-sm" aria-label={t('routing.moveServerUpAria', { name })} disabled={index === 0} onClick={() => {
            const next = [...value]
            ;[next[index - 1], next[index]] = [next[index], next[index - 1]]
            onChange(next)
          }}><ArrowUp /></Button>
          <Button type="button" variant="ghost" size="icon-sm" aria-label={t('routing.moveServerDownAria', { name })} disabled={index === value.length - 1} onClick={() => {
            const next = [...value]
            ;[next[index], next[index + 1]] = [next[index + 1], next[index]]
            onChange(next)
          }}><ArrowDown /></Button>
          <Button type="button" variant="ghost" size="icon-sm" aria-label={t('routing.removeServerAria', { name })} onClick={() => onChange(value.filter((_, i) => i !== index))}><Trash2 /></Button>
        </div>
      ))}
      {!!available.length && <Choice label={t('routing.addServerLabel')} value="" options={[{ value: '', label: t('routing.selectServerPlaceholder') }, ...available.map(({ name }) => ({ value: name, label: name }))]} onChange={(name) => { if (name) onChange([...value, name]) }} />}
    </div>
  )
}
