import { nodeName } from '@/lib/providers'
import { BandwidthSummary } from '@/components/common/BandwidthSummary'
import { deletionReason, renamedOutbound } from '@/lib/outbound-edit'
import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { GripVertical, Pencil, Plus, Trash2 } from 'lucide-react'
import type { BalanceStrategy, GroupCheck, GroupStatus, GroupType, ProxyGroup, ProxyNode, Settings } from '@/types'
import i18n from '@/lib/i18n'
import { groupMembers, isAutoGroup, policyNames, selectedMember } from '@/lib/proxy-groups'
import { backend } from '@/lib/backend'
import { RESERVED_NAMES } from '@/lib/proxies'
import { countryFromCode } from '@/lib/countries'
import { Button } from '@/components/ui/button'
import { PageActions } from '@/components/layout/PageActions'
import { Input } from '@/components/ui/input'
import { Segmented } from '@/components/ui/segmented'
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { RadioGroup, RadioGroupItem } from '@/components/ui/radio-group'
import { Checkbox } from '@/components/ui/checkbox'
import { Badge } from '@/components/ui/badge'
import { Field } from '@/components/common/Field'
import { CountryFlag } from '@/components/common/CountryFlag'
import { CountrySelect } from '@/components/common/CountrySelect'
import { ResourceIcon } from '@/components/common/ResourceIcon'
import { ResourceIconPicker } from '@/components/common/ResourceIconPicker'
import { moveItem, useDragSort } from '@/hooks/use-drag-sort'
import { cn } from '@/lib/utils'

const DEFAULT_CHECK_URL = 'https://www.gstatic.com/generate_204'
const MEMBER_COLLAPSE_LIMIT = 8
const same = (a: string, b: string) => a.toLowerCase() === b.toLowerCase()

type MemberRuntime = GroupStatus['members'][number]

function memberDotClass(state?: MemberRuntime['state'], active?: boolean) {
  if (state === 'healthy') return 'bg-success'
  if (state === 'unhealthy') return 'bg-destructive'
  if (active) return 'bg-brand'
  return 'bg-muted-foreground/40'
}

function memberLatencyDisplay(member?: MemberRuntime): { text: string; className: string } | null {
  if (!member) return null
  if (member.state === 'unhealthy') return { text: i18n.t('proxies:groups.states.unhealthy'), className: 'text-destructive' }
  if (member.state === 'healthy' && member.latencyMs != null && member.latencyMs > 0) {
    const className = member.latencyMs < 300
      ? 'text-success'
      : member.latencyMs < 1000
        ? 'text-amber-600 dark:text-amber-400'
        : 'text-orange-600 dark:text-orange-400'
    return { text: `${member.latencyMs} ms`, className }
  }
  return { text: i18n.t(`proxies:groups.states.${member.state}`), className: 'text-muted-foreground' }
}

/** Strip unset health-check fields; omit the object when all fields are empty. */
function cleanCheck(check?: GroupCheck): GroupCheck | undefined {
  const url = check?.url?.trim()
  const intervalSeconds = check?.intervalSeconds || undefined
  const expectedStatus = check?.expectedStatus || undefined
  if (!url && !intervalSeconds && !expectedStatus) return undefined
  return { ...(url ? { url } : {}), ...(intervalSeconds ? { intervalSeconds } : {}), ...(expectedStatus ? { expectedStatus } : {}) }
}

/** Periodically poll health-check status for auto-select groups. */
function useGroupStatus(enabled: boolean): GroupStatus[] | null {
  const [groups, setGroups] = useState<GroupStatus[] | null>(null)
  useEffect(() => {
    if (!enabled || !backend) return
    let active = true
    const load = () => backend?.status().then((status) => { if (active) setGroups(status.groups ?? []) }).catch(() => {})
    void load()
    const timer = setInterval(load, 5000)
    return () => { active = false; clearInterval(timer) }
  }, [enabled])
  return groups
}
const toggle = (items: string[], value: string) => items.some((item) => same(item, value))
  ? items.filter((item) => !same(item, value)) : [...items, value]

function settingsProviderLabel(proxy: ProxyNode) { return proxy.providerName ?? proxy.providerId }

function MemberIdentity({ proxy }: { proxy: ProxyNode }) {
  return (
    <>
      <CountryFlag name={proxy.displayName ?? proxy.name} code={proxy.country} decorative />
      <span className="min-w-0 flex-1 truncate">{nodeName(proxy)}</span>{proxy.providerId && <Badge variant="outline">{settingsProviderLabel(proxy)}</Badge>}
      {proxy.tags.length > 0 && (
        <span className="flex shrink-0 gap-1">
          {proxy.tags.slice(0, 2).map((tag) => (
            <Badge key={tag} variant="outline" className="px-1.5 py-0 text-[10px] font-normal text-muted-foreground">
              {tag}
            </Badge>
          ))}
        </span>
      )}
    </>
  )
}

function MemberDragHandle({
  name,
  disabled,
  className,
  handleProps,
}: {
  name: string
  disabled: boolean
  className?: string
  handleProps: ReturnType<ReturnType<typeof useDragSort<HTMLDivElement>>['handleProps']>
}) {
  const { t } = useTranslation('proxies')
  return (
    <Button
      size="icon-sm"
      variant="ghost"
      aria-label={t('view.dragToSortAria', { name })}
      title={t('view.dragToSort')}
      disabled={disabled}
      className={cn(
        'h-7 w-5 shrink-0 touch-none cursor-grab active:cursor-grabbing',
        disabled ? 'invisible' : 'opacity-45 group-hover/row:opacity-100 focus-visible:opacity-100',
        className,
      )}
      {...handleProps}
    >
      <GripVertical />
    </Button>
  )
}

export function ProxyGroupsSection({ settings, busy, onUpdate }: {
  settings: Settings
  busy: boolean
  onUpdate: (patch: Partial<Settings>) => Promise<string | null>
}) {
  const { t } = useTranslation(['proxies', 'common'])
  const sources = [
    { value: 'all', label: t('groups.sources.all') },
    { value: 'manual', label: t('groups.sources.manual') },
    { value: 'filter', label: t('groups.sources.filter') },
  ] as const
  const types = [
    { value: 'select', label: t('groups.types.select') },
    { value: 'fallback', label: t('groups.types.fallback') },
    { value: 'latency', label: t('groups.types.latency') },
    { value: 'load-balance', label: t('groups.types.load-balance') },
  ] as const
  const strategies = [
    { value: 'consistent-hash', label: t('groups.strategies.consistent-hash') },
    { value: 'round-robin', label: t('groups.strategies.round-robin') },
    { value: 'least-load', label: t('groups.strategies.least-load') },
  ] as const
  const groups = settings.proxyGroups ?? []
  const statuses = useGroupStatus(groups.some(isAutoGroup))
  const [editing, setEditing] = useState<{ original: ProxyGroup | null; draft: ProxyGroup } | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [confirming, setConfirming] = useState<string | null>(null)
  const [expandedGroups, setExpandedGroups] = useState<Record<string, boolean>>({})
  const locked = busy || saving
  const sortDisabled = locked || editing !== null || groups.length < 2
  const { listRef, handleProps, rowClass } = useDragSort<HTMLDivElement>({
    disabled: sortDisabled,
    onMove: async (from, to) => {
      if (sortDisabled) return
      setSaving(true)
      setError('')
      setConfirming(null)
      try {
        const problem = await onUpdate({ proxyGroups: moveItem(groups, from, to) })
        if (problem) setError(problem)
      } catch {
        setError(t('groups.errors.saveOrderFailed'))
      } finally {
        setSaving(false)
      }
    },
  })
  const draft = editing?.draft
  const preview = draft ? groupMembers(draft, settings.proxies) : []
  const selected = draft ? selectedMember(draft, settings.proxies) : undefined
  const canSortMembers = !locked && draft?.source === 'manual' && preview.length > 1
  const { listRef: memberListRef, handleProps: memberHandleProps, rowClass: memberRowClass } = useDragSort<HTMLDivElement>({
    disabled: !canSortMembers,
    onMove: (from, to) => {
      if (!draft || draft.source !== 'manual' || !canSortMembers) return
      patch({ ...draft, members: moveItem(preview, from, to).map((proxy) => proxy.name) })
    },
  })
  const tags = [...new Map([
    ...settings.proxies.flatMap((proxy) => proxy.tags),
    ...(draft?.source === 'filter' ? draft.filter.tags ?? [] : []),
  ].map((tag) => [tag.toLowerCase(), tag])).values()]

  const open = (index: number | null) => {
    setError('')
    setConfirming(null)
    const original = index === null ? null : groups[index]
    setEditing({ original, draft: original ?? { name: '', type: 'select', source: 'all' } })
  }
  const patch = (draft: ProxyGroup) => setEditing((current) => current && { ...current, draft })
  const changeType = (type: GroupType) => {
    if (!draft) return
    const strategy = type === 'load-balance' ? draft.strategy ?? 'consistent-hash' : undefined
    patch(type === 'select' ? { ...draft, type, strategy, check: undefined } : { ...draft, type, strategy, selected: undefined })
  }
  const changeSource = (source: ProxyGroup['source']) => {
    if (!draft) return
    const common = { name: draft.name, icon: draft.icon, type: draft.type, selected: draft.selected, check: draft.check, strategy: draft.strategy }
    patch(source === 'all' ? { ...common, source }
      : source === 'manual' ? { ...common, source, members: [] }
        : { ...common, source, filter: {} })
  }

  const save = async () => {
    if (!editing || locked) return
    const before = editing.original
    const index = before === null ? -1 : groups.findIndex((group) => group.name === before.name)
    if (before !== null && JSON.stringify(groups[index]) !== JSON.stringify(before)) {
      setError(t('groups.errors.groupChanged'))
      return
    }
    const name = editing.draft.name.trim()
    // oxlint-disable-next-line no-control-regex -- Group names must not contain rule delimiters or control characters.
    if (!name || name.length > 64 || /[,()\x00-\x1f\x7f-\x9f]/.test(name)) {
      setError(t('groups.errors.invalidName'))
      return
    }
    if (RESERVED_NAMES.includes(name.toUpperCase())
      || policyNames({ ...settings, proxyGroups: groups.filter((_, i) => i !== index) }).some((item) => same(item, name))) {
      setError(t('groups.errors.nameInUse'))
      return
    }
    const auto = isAutoGroup(editing.draft)
    const interval = editing.draft.check?.intervalSeconds
    if (auto && interval !== undefined && !(interval >= 30 && interval <= 3600)) {
      setError(t('groups.errors.invalidInterval'))
      return
    }
    const group: ProxyGroup = auto
      ? { ...editing.draft, name, selected: undefined, check: cleanCheck(editing.draft.check) }
      : { ...editing.draft, name, selected: selected?.name, check: undefined }
    setSaving(true)
    setError('')
    try {
      const patch = before && before.name !== name
        ? await renamedOutbound(settings, 'group', before.name, group)
        : { proxyGroups: before === null ? [...groups, group] : groups.map((item, i) => i === index ? group : item) }
      const problem = await onUpdate(patch)
      if (problem) setError(problem)
      else setEditing(null)
    } catch {
      setError(t('groups.errors.saveFailed'))
    } finally {
      setSaving(false)
    }
  }

  const select = async (index: number, selected: string) => {
    if (locked) return
    setSaving(true)
    setError('')
    try {
      const problem = await onUpdate({ proxyGroups: groups.map((group, i) => i === index ? { ...group, selected } : group) })
      if (problem) setError(problem)
    } catch {
      setError(t('groups.errors.switchNodeFailed'))
    } finally {
      setSaving(false)
    }
  }

  const remove = async (index: number) => {
    if (locked) return
    const group = groups[index]
    try {
      const reason = await deletionReason(settings, 'group', group.name)
      if (reason) { setError(reason); return }
    } catch (error) {
      setError(String(error))
      return
    }
    if (confirming !== group.name) {
      setConfirming(group.name)
      return
    }
    setSaving(true)
    setError('')
    try {
      const problem = await onUpdate({ proxyGroups: groups.filter((_, i) => i !== index) })
      if (problem) setError(problem)
      else setConfirming(null)
    } catch {
      setError(t('groups.errors.deleteFailed'))
    } finally {
      setSaving(false)
    }
  }

  return (
    <section className="space-y-3">
      <PageActions>
        <Button size="sm" variant="outline" disabled={locked || editing !== null} onClick={() => open(null)}>
          <Plus data-icon="inline-start" />{t('groups.add')}
        </Button>
      </PageActions>
      {error && !editing && <p role="alert" className="text-[13px] text-destructive">{error}</p>}
      {groups.length === 0 && <p className="rounded-xl border border-border py-8 text-center text-[13px] text-muted-foreground">{t('groups.empty')}</p>}
      <div ref={listRef} className="space-y-3">
      {groups.map((group, index) => {
        const members = groupMembers(group, settings.proxies)
        const current = selectedMember(group, settings.proxies)
        const options = members.map((proxy) => ({ value: proxy.name, label: nodeName(proxy) }))
        const auto = isAutoGroup(group)
        const status = auto ? statuses?.find((item) => same(item.name, group.name)) : undefined
        const automatic = auto ? members.find((proxy) => same(proxy.name, status?.current ?? '')) ?? members[0] : undefined
        const activeProxy = auto ? automatic : current
        const statusByName = new Map(status?.members.map((member) => [member.name.toLowerCase(), member]))
        const activeStatus = activeProxy ? statusByName.get(activeProxy.name.toLowerCase()) : undefined
        const activeLatency = memberLatencyDisplay(activeStatus)
        const typeLabel = types.find((type) => type.value === (group.type ?? 'select'))?.label ?? t('groups.types.select')
        const sourceLabel = sources.find((source) => source.value === group.source)?.label
        const expanded = !!expandedGroups[group.name]
        const visibleMembers = !expanded && members.length > MEMBER_COLLAPSE_LIMIT
          ? members.slice(0, MEMBER_COLLAPSE_LIMIT)
          : members
        const hiddenCount = members.length - visibleMembers.length
        const healthyCount = status?.members.filter((member) => member.state === 'healthy').length ?? 0
        const allUnhealthy = Boolean(status?.members.length && status.members.every((member) => member.state === 'unhealthy'))
        return (
          <div
            key={group.name}
            data-sort-row
            className={cn('group/row relative overflow-hidden rounded-xl border border-border bg-card', rowClass(index))}
          >
            <div className="flex flex-wrap items-center justify-between gap-3 px-3.5 py-2.5">
              <div className="flex min-w-0 flex-1 items-center gap-2">
                {!sortDisabled && (
                  <Button
                    size="icon-sm"
                    variant="ghost"
                    aria-label={t('view.dragToSortAria', { name: group.name })}
                    title={t('view.dragToSort')}
                    className="-ml-1.5 h-7 w-4 shrink-0 touch-none cursor-grab opacity-35 transition-opacity group-hover/row:opacity-100 focus-visible:opacity-100 active:cursor-grabbing"
                    {...handleProps(index)}
                  >
                    <GripVertical className="size-3.5" />
                  </Button>
                )}
                <ResourceIcon kind="group" icon={group.icon} className="text-muted-foreground" />
                <span className="truncate text-sm font-semibold text-foreground">{group.name}</span>
                <Badge variant="outline" className="shrink-0 bg-background/60 font-medium text-foreground">
                  {typeLabel}
                </Badge>
                <span className="hidden truncate text-xs text-muted-foreground sm:inline">
                  {sourceLabel} · {t('groups.nodeCount', { count: members.length })}
                </span>
              </div>

              <div className="flex max-w-full flex-wrap items-center justify-end gap-y-2">
                {group.type === 'load-balance' ? (
                  members.length > 0 ? (
                    <span
                      aria-label={t('groups.loadStatusAria', { name: group.name })}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-border bg-background/60 px-2.5 py-1 text-xs"
                    >
                      <span
                        aria-hidden
                        className={cn(
                          'size-1.5 shrink-0 rounded-full',
                          allUnhealthy ? 'bg-destructive' : healthyCount > 0 ? 'bg-success' : 'bg-muted-foreground/40',
                        )}
                      />
                      <span className="font-medium text-foreground">
                        {strategies.find((item) => item.value === (group.strategy ?? 'consistent-hash'))?.label}
                      </span>
                      <span className={cn('tabular-nums', allUnhealthy ? 'text-destructive' : 'text-muted-foreground')}>
                        {status ? t('groups.healthySummary', { healthy: healthyCount, total: members.length }) : t('groups.notCheckedYet')}
                        {allUnhealthy ? t('groups.allUnhealthySuffix') : ''}
                      </span>
                    </span>
                  ) : (
                    <span className="text-xs text-muted-foreground">{t('groups.noMembers')}</span>
                  )
                ) : auto ? (
                  automatic ? (
                    <span
                      aria-label={t('groups.currentNodeAria', { name: group.name })}
                      className="inline-flex max-w-64 items-center gap-1.5 rounded-lg border border-border bg-background/60 px-2.5 py-1 text-xs"
                    >
                      <span aria-hidden className={cn('size-1.5 shrink-0 rounded-full', memberDotClass(activeStatus?.state, true))} />
                      <CountryFlag name={automatic.displayName ?? automatic.name} code={automatic.country} decorative />
                      <span className="truncate font-medium text-foreground">{nodeName(automatic)}</span>
                      <span className={cn('shrink-0 tabular-nums font-medium', activeLatency?.className ?? 'text-muted-foreground')}>
                        {activeLatency ? activeLatency.text : t('groups.notCheckedYet')}
                      </span>
                    </span>
                  ) : (
                    <span className="text-xs text-muted-foreground">{t('groups.noMembers')}</span>
                  )
                ) : current ? (
                  <Select value={current.name} items={options} disabled={locked} onValueChange={(value) => { if (value) void select(index, value) }}>
                    <SelectTrigger
                      aria-label={t('groups.currentNodeAria', { name: group.name })}
                      className="h-7 max-w-64 rounded-lg border-border bg-background/60 px-2.5 text-xs hover:bg-accent dark:bg-background/60 dark:hover:bg-accent"
                    >
                      <SelectValue>
                        <span aria-hidden className="size-1.5 shrink-0 rounded-full bg-brand" />
                        <CountryFlag name={current.displayName ?? current.name} code={current.country} decorative />
                        <span className="truncate font-medium">{nodeName(current)}</span>
                      </SelectValue>
                    </SelectTrigger>
                    <SelectContent className="w-max min-w-64 max-w-[calc(100vw-2rem)]">
                      {members.map((proxy) => (
                        <SelectItem key={proxy.name} value={proxy.name}>
                          <CountryFlag name={proxy.displayName ?? proxy.name} code={proxy.country} decorative />
                          {nodeName(proxy)}
                        </SelectItem>
                      ))}
                    </SelectContent>
                  </Select>
                ) : (
                  <span className="text-xs text-muted-foreground">{t('groups.noMembers')}</span>
                )}

                <div
                  className={cn(
                    'grid shrink-0 transition-[grid-template-columns,opacity,margin] duration-150 ease-out',
                    confirming === group.name
                      ? 'ml-2 grid-cols-[1fr] opacity-100'
                      : 'pointer-events-none ml-0 grid-cols-[0fr] opacity-0 group-hover/row:pointer-events-auto group-hover/row:ml-2 group-hover/row:grid-cols-[1fr] group-hover/row:opacity-100 group-focus-within/row:pointer-events-auto group-focus-within/row:ml-2 group-focus-within/row:grid-cols-[1fr] group-focus-within/row:opacity-100',
                  )}
                >
                  <div className="min-w-0 overflow-hidden">
                    {confirming === group.name ? (
                      <div className="flex items-center gap-1 rounded-lg border border-destructive/35 bg-destructive/10 px-1.5 py-0.5 whitespace-nowrap">
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={locked}
                          aria-label={t('groups.confirmDeleteAria', { name: group.name })}
                          className="h-6 px-2 text-xs font-medium text-destructive hover:bg-destructive/15 hover:text-destructive"
                          onClick={() => void remove(index)}
                        >
                          {t('groups.confirmDelete')}
                        </Button>
                        <Button
                          size="xs"
                          variant="ghost"
                          disabled={locked}
                          className="h-6 px-1.5 text-xs text-muted-foreground hover:text-foreground"
                          onClick={() => setConfirming(null)}
                        >
                          {t('common:actions.cancel')}
                        </Button>
                      </div>
                    ) : (
                      <div className="flex items-center gap-0.5 whitespace-nowrap">
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          disabled={locked}
                          aria-label={t('groups.editAria', { name: group.name })}
                          title={t('common:actions.edit')}
                          onClick={() => open(index)}
                        >
                          <Pencil className="size-3.5" />
                        </Button>
                        <Button
                          size="icon-xs"
                          variant="ghost"
                          disabled={locked}
                          aria-label={t('groups.deleteAria', { name: group.name })}
                          title={t('common:actions.delete')}
                          className="text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
                          onClick={() => void remove(index)}
                        >
                          <Trash2 className="size-3.5" />
                        </Button>
                      </div>
                    )}
                  </div>
                </div>
              </div>
            </div>

            <div className="border-t border-border/70 bg-muted/20 px-3.5 py-2.5">
              {members.length === 0 ? (
                <p className="py-1 text-xs text-muted-foreground">{t('groups.emptyMembersHint')}</p>
              ) : (
                <>
                  <ul
                    aria-label={t('groups.memberStatusAria', { name: group.name })}
                    className="grid grid-cols-1 gap-1.5 sm:grid-cols-2 lg:grid-cols-4"
                  >
                    {visibleMembers.map((proxy, memberIndex) => {
                      const memberStatus = statusByName.get(proxy.name.toLowerCase())
                      const isCurrent = group.type !== 'load-balance' && same(proxy.name, activeProxy?.name ?? '')
                      const latencyInfo = memberLatencyDisplay(memberStatus)
                      const isSelect = !auto
                      const itemBody = (
                        <>
                          <span className="flex min-w-0 items-center gap-1.5">
                            <span
                              aria-hidden
                              className={cn('size-1.5 shrink-0 rounded-full', memberDotClass(memberStatus?.state, isCurrent))}
                            />
                            {group.type === 'fallback' && (
                              <span className="w-4 shrink-0 text-center text-xs tabular-nums text-muted-foreground">
                                {memberIndex + 1}
                              </span>
                            )}
                            <CountryFlag name={proxy.displayName ?? proxy.name} code={proxy.country} decorative />
                            <span
                              title={proxy.name}
                              className={cn('truncate', isCurrent && 'font-medium text-foreground')}
                            >
                              {nodeName(proxy)}
                            </span>
                          </span>
                          {latencyInfo ? (
                            <span className={cn('shrink-0 tabular-nums font-medium', latencyInfo.className)}>
                              {latencyInfo.text}
                            </span>
                          ) : isSelect && isCurrent ? (
                            <span className="shrink-0 text-xs font-medium text-brand">{t('groups.currentTag')}</span>
                          ) : null}
                        </>
                      )
                      return (
                        <li key={proxy.name} className="min-w-0">
                          {isSelect ? (
                            <button
                              type="button"
                              disabled={locked}
                              aria-pressed={isCurrent}
                              onClick={() => void select(index, proxy.name)}
                              className={cn(
                                'flex w-full min-w-0 cursor-pointer items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-left text-xs transition-colors disabled:cursor-not-allowed disabled:opacity-60',
                                isCurrent
                                  ? 'border-brand/50 bg-brand/10 text-foreground'
                                  : 'border-border/70 bg-card/70 text-muted-foreground hover:bg-accent hover:text-foreground',
                              )}
                            >
                              {itemBody}
                            </button>
                          ) : (
                            <div
                              className={cn(
                                'flex min-w-0 items-center justify-between gap-2 rounded-lg border px-2.5 py-1.5 text-xs',
                                isCurrent
                                  ? 'border-brand/50 bg-brand/10 text-foreground'
                                  : 'border-border/70 bg-card/70 text-muted-foreground',
                              )}
                            >
                              {itemBody}
                            </div>
                          )}
                          {group.type === 'load-balance' && group.strategy === 'least-load' && memberStatus?.bandwidth && <span className="mt-1 block px-2.5"><BandwidthSummary compact snapshot={memberStatus.bandwidth} proxy={proxy} /></span>}
                        </li>
                      )
                    })}
                  </ul>
                  {members.length > MEMBER_COLLAPSE_LIMIT && (
                    <div className="mt-2 flex justify-center">
                      <Button
                        type="button"
                        size="xs"
                        variant="ghost"
                        className="text-xs text-muted-foreground hover:text-foreground"
                        onClick={() => setExpandedGroups((prev) => ({ ...prev, [group.name]: !expanded }))}
                      >
                        {expanded ? t('groups.collapseNodes') : t('groups.expandMoreNodes', { count: hiddenCount })}
                      </Button>
                    </div>
                  )}
                </>
              )}
            </div>
          </div>
        )
      })}
      </div>
      <Sheet open={editing !== null} onOpenChange={(open) => { if (!open && !saving) { setEditing(null); setError('') } }}>
        <SheetContent className="max-w-[32rem]">
          <div className="border-b border-border p-5 pr-12">
            <SheetTitle className="text-[15px] font-semibold">
              {t(editing?.original === null ? 'groups.add' : 'groups.editTitle')}
            </SheetTitle>
          </div>
          {draft && (
            <div className="min-h-0 flex-1 space-y-5 overflow-y-auto p-5">
              <div className="grid grid-cols-[minmax(0,1fr)_8.5rem] items-start gap-3">
                <Field id="group-name" label={t('editor.fields.name')}>
                  <Input
                    id="group-name"
                    value={draft.name}
                    disabled={locked}
                    onChange={(event) => patch({ ...draft, name: event.target.value })}
                  />
                </Field>
                <ResourceIconPicker
                  kind="group"
                  value={draft.icon}
                  disabled={locked}
                  onChange={(icon) => patch({ ...draft, icon })}
                />
              </div>
              <Field label={t('groups.selectionMode')} hint={draft.type === 'select' ? undefined : t(`groups.typeHints.${draft.type}`)}>
                <Segmented label={t('groups.selectionMode')} value={draft.type} options={[...types]} disabled={locked} onChange={changeType} />
              </Field>
              {draft.type === 'load-balance' && <Field label={t('groups.strategyLabel')} hint={t(`groups.strategyHints.${draft.strategy ?? 'consistent-hash'}`)}>
                <Segmented label={t('groups.strategyLabel')} value={draft.strategy ?? 'consistent-hash'} options={[...strategies]} disabled={locked} onChange={(strategy: BalanceStrategy) => patch({ ...draft, strategy })} />
              </Field>}
              <Field label={t('groups.memberSource')}>
                <Segmented label={t('groups.memberSource')} value={draft.source} options={[...sources]} disabled={locked} onChange={changeSource} />
              </Field>
              {draft.source === 'manual' && (
                <div className="space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[13px] font-medium">{t('groups.selectNodes')}</span>
                    <span className="text-xs text-muted-foreground">
                      {t('groups.selectedCount', { selected: draft.members.length, total: settings.proxies.length })}
                    </span>
                  </div>
                  {settings.proxies.length === 0 && (
                    <p className="text-xs text-muted-foreground">{t('groups.addProxiesFirst')}</p>
                  )}
                  {settings.proxies.length > 0 && (
                    <div className="max-h-64 space-y-1 overflow-y-auto rounded-lg border border-border/80 bg-card/40 p-1.5">
                      {settings.proxies.map((proxy) => {
                        const checked = draft.members.some((name) => same(name, proxy.name))
                        return (
                          <label
                            key={proxy.name}
                            className={cn(
                              'flex cursor-pointer items-center gap-2.5 rounded-md px-2.5 py-2 text-[13px] transition-colors select-none',
                              checked
                                ? 'bg-foreground/[0.08] font-medium text-foreground'
                                : 'text-foreground/80 hover:bg-foreground/[0.04] hover:text-foreground',
                              locked && 'cursor-not-allowed opacity-60',
                            )}
                          >
                            <Checkbox
                              checked={checked}
                              disabled={locked}
                              onCheckedChange={() => patch({ ...draft, members: toggle(draft.members, proxy.name) })}
                            />
                            <MemberIdentity proxy={proxy} />
                          </label>
                        )
                      })}
                    </div>
                  )}
                </div>
              )}
              {draft.source === 'filter' && (
                <>
                  <Field label={t('groups.filterSources')} hint={t('groups.filterMultiHint')}><div className="flex flex-wrap gap-2">{[{ id: 'local', name: t('common:labels.local') }, ...(settings.providers ?? [])].map((provider) => <label key={provider.id} className="flex items-center gap-2 text-xs"><Checkbox disabled={locked} checked={(draft.filter.providers ?? []).includes(provider.id)} onCheckedChange={() => patch({ ...draft, filter: { ...draft.filter, providers: toggle(draft.filter.providers ?? [], provider.id) } })} />{provider.name}</label>)}</div></Field>
                  <Field label={t('groups.filterNodeName')} hint={t('groups.filterRegexHint')}><Input disabled={locked} value={draft.filter.name ?? ''} onChange={(event) => patch({ ...draft, filter: { ...draft.filter, name: event.target.value || undefined } })} /></Field>
                  <Field label={t('editor.fields.country')} hint={t('groups.filterMultiHint')}>
                    <CountrySelect
                      id="group-country"
                      value=""
                      placeholder={t('groups.filterCountryPlaceholder')}
                      disabled={locked}
                      onChange={(country) => {
                        if (country && !(draft.filter.countries ?? []).some((item) => same(item, country))) {
                          patch({ ...draft, filter: { ...draft.filter, countries: [...(draft.filter.countries ?? []), country] } })
                        }
                      }}
                    />
                    <div className="flex flex-wrap gap-2">
                      {(draft.filter.countries ?? []).map((country) => (
                        <Button
                          key={country}
                          size="sm"
                          variant="outline"
                          disabled={locked}
                          aria-label={t('groups.removeCountryAria', { name: countryFromCode(country)?.name ?? country })}
                          onClick={() => patch({ ...draft, filter: { ...draft.filter, countries: toggle(draft.filter.countries ?? [], country) } })}
                        >
                          <CountryFlag code={country} decorative />{countryFromCode(country)?.name ?? country} ×
                        </Button>
                      ))}
                    </div>
                  </Field>
                  <Field label={t('editor.fields.tags')} hint={t('groups.filterTagsHint')}>
                    <div className="flex flex-wrap gap-2">
                      {tags.length === 0 && <span className="text-xs text-muted-foreground">{t('groups.addTagsFirst')}</span>}
                      {tags.map((tag) => {
                        const checked = (draft.filter.tags ?? []).some((item) => same(item, tag))
                        return (
                          <label
                            key={tag.toLowerCase()}
                            className={cn(
                              'flex cursor-pointer items-center gap-2 rounded-md border border-border/80 px-2.5 py-1.5 text-[13px] transition-colors select-none',
                              checked ? 'border-brand/50 bg-brand/10 font-medium text-foreground' : 'text-foreground/80 hover:bg-muted',
                              locked && 'cursor-not-allowed opacity-60',
                            )}
                          >
                            <Checkbox
                              disabled={locked}
                              checked={checked}
                              onCheckedChange={() => patch({ ...draft, filter: { ...draft.filter, tags: toggle(draft.filter.tags ?? [], tag) } })}
                            />
                            <span>{tag}</span>
                          </label>
                        )
                      })}
                    </div>
                  </Field>
                  <p className="text-xs text-muted-foreground">{t('groups.filterSummaryHint')}</p>
                </>
              )}
              {isAutoGroup(draft) && (
                <>
                  <Field id="group-check-url" label={t('groups.checkUrl')} hint={t('groups.checkUrlHint')}>
                    <Input
                      id="group-check-url"
                      type="url"
                      value={draft.check?.url ?? ''}
                      placeholder={DEFAULT_CHECK_URL}
                      disabled={locked}
                      onChange={(event) => patch({ ...draft, check: { ...draft.check, url: event.target.value } })}
                    />
                  </Field>
                  <Field id="group-check-interval" label={t('groups.checkInterval')} hint={t('groups.checkIntervalHint')}>
                    <Input
                      id="group-check-interval"
                      type="number"
                      min={30}
                      max={3600}
                      value={draft.check?.intervalSeconds ?? ''}
                      placeholder="300"
                      disabled={locked}
                      onChange={(event) => patch({ ...draft, check: { ...draft.check, intervalSeconds: event.target.value ? Number(event.target.value) : undefined } })}
                    />
                  </Field>
                </>
              )}
              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <p className="text-[13px] font-medium">{t('groups.groupMembersTitle', { count: preview.length })}</p>
                  {draft.source === 'manual' && preview.length > 1 && (
                    <span className="text-xs text-muted-foreground">{t('groups.dragOrderHint')}</span>
                  )}
                </div>
                {!preview.length && <p className="text-xs text-muted-foreground">{t('groups.noMatchingMembersWarning')}</p>}
                {preview.length > 0 && (
                  <div className="max-h-64 overflow-y-auto rounded-lg border border-border/80 bg-card/40 p-1.5">
                    <div ref={memberListRef}>
                      {isAutoGroup(draft) ? (
                        <ol className="space-y-1">
                          {preview.map((proxy, index) => (
                            <li
                              key={proxy.name}
                              data-sort-row
                              className={cn(
                                'group/row relative flex items-center gap-2 rounded-md py-2 pr-2.5 text-[13px] text-foreground/85',
                                draft.source === 'manual' ? 'pl-1' : 'pl-2.5',
                                memberRowClass(index),
                              )}
                            >
                              {draft.source === 'manual' && (
                                <MemberDragHandle
                                  name={proxy.name}
                                  disabled={!canSortMembers}
                                  handleProps={memberHandleProps(index)}
                                />
                              )}
                              <span className="w-5 shrink-0 text-center text-xs tabular-nums text-muted-foreground">{index + 1}</span>
                              <MemberIdentity proxy={proxy} />
                            </li>
                          ))}
                        </ol>
                      ) : (
                        <RadioGroup
                          aria-label={t('groups.currentNodeLabel')}
                          disabled={locked}
                          value={selected?.name ?? ''}
                          onValueChange={(val) => patch({ ...draft, selected: val })}
                          className="gap-1"
                        >
                          {preview.map((proxy, index) => {
                            const isChosen = proxy.name === selected?.name
                            return (
                              <div
                                key={proxy.name}
                                data-sort-row
                                className={cn(
                                  'group/row relative flex items-center gap-1 rounded-md transition-colors select-none',
                                  isChosen
                                    ? 'bg-foreground/[0.08] font-medium text-foreground'
                                    : 'text-foreground/80 hover:bg-foreground/[0.04] hover:text-foreground',
                                  locked && 'opacity-60',
                                  memberRowClass(index),
                                )}
                              >
                                {draft.source === 'manual' && (
                                  <MemberDragHandle
                                    name={proxy.name}
                                    disabled={!canSortMembers}
                                    className="ml-1"
                                    handleProps={memberHandleProps(index)}
                                  />
                                )}
                                <label
                                  className={cn(
                                    'flex min-w-0 flex-1 cursor-pointer items-center gap-2.5 py-2 pr-2.5 text-[13px]',
                                    draft.source === 'manual' ? 'pl-0.5' : 'pl-2.5',
                                    locked && 'cursor-not-allowed',
                                  )}
                                >
                                  <RadioGroupItem value={proxy.name} />
                                  <MemberIdentity proxy={proxy} />
                                </label>
                              </div>
                            )
                          })}
                        </RadioGroup>
                      )}
                    </div>
                  </div>
                )}
                {isAutoGroup(draft) && draft.type === 'fallback' && preview.length > 1 && (
                  <p className="text-xs text-muted-foreground">
                    {t(draft.source === 'manual' ? 'groups.fallbackPriorityManual' : 'groups.fallbackPriorityAuto')}
                  </p>
                )}
                {!isAutoGroup(draft) && draft.selected && draft.selected !== selected?.name && (
                  <p role="status" className="text-xs text-muted-foreground">
                    {t('groups.selectedRemovedNotice', { next: selected?.name ?? t('groups.emptyGroupPlaceholder') })}
                  </p>
                )}
              </div>
              {error && <p role="alert" className="text-[13px] text-destructive">{error}</p>}
              <Button disabled={locked} onClick={() => void save()}>{t(saving ? 'common:actions.saving' : 'common:actions.save')}</Button>
              <p className="text-xs text-muted-foreground">{t('groups.switchAffectsNewOnly')}</p>
            </div>
          )}
        </SheetContent>
      </Sheet>
    </section>
  )
}
