import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Pencil, Plus, Trash2 } from 'lucide-react'
import type { InboundConfig, InboundKind, Settings } from '@/types'
import { Button } from '@/components/ui/button'
import { PageActions } from '@/components/layout/PageActions'
import { Sheet, SheetContent, SheetTitle } from '@/components/ui/sheet'
import { TextField, NumberField, ListField, Choice, Toggle } from '@/components/common/ConfigForm'
import { RemoteInboundFields } from './RemoteInboundFields'
import { changeInboundType, cleanInbounds, inboundsError } from '@/lib/config-form'

type Props = {
  settings: Settings
  busy: boolean
  isProxyRunning: boolean
  onUpdate: (patch: Partial<Settings>) => Promise<string | null>
}
const INBOUND_KINDS: readonly InboundKind[] = [
  'mixed',
  'vless',
  'trojan',
  'anytls',
  'tuic',
  'cage-cable',
  'cage-wire',
  'transparent',
  'tun',
]

type Editor = { index: number | null; draft: InboundConfig }

export function InboundsView({ settings, busy, isProxyRunning, onUpdate }: Props) {
  const { t } = useTranslation(['settings', 'common'])
  const types = INBOUND_KINDS.map((value) => ({ value, label: t(`inbounds.types.${value}`) }))
  const inbounds = settings.inbounds ?? []
  const [editing, setEditing] = useState<Editor | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const disabled = busy || saving

  const open = (index: number | null) => {
    setError('')
    setNotice('')
    if (index !== null) {
      setEditing({ index, draft: structuredClone(inbounds[index]) })
      return
    }
    let number = 1
    while (inbounds.some((item) => item.name.toLowerCase() === `inbound-${number}`)) number++
    const occupied = new Set(inbounds.flatMap((item) =>
      item.type === 'tun' ? [] : Array.isArray(item.listen) ? item.listen : [item.listen],
    ))
    let port = 1080
    while (occupied.has(`127.0.0.1:${port}`)) port++
    setEditing({ index: null, draft: { name: `inbound-${number}`, type: 'mixed', listen: `127.0.0.1:${port}` } })
  }

  const persist = async (next: InboundConfig[]) => {
    const cleaned = cleanInbounds(next)
    const problem = inboundsError(cleaned)
    setNotice('')
    if (problem) {
      setError(problem)
      return
    }
    setSaving(true)
    setError('')
    try {
      const failure = await onUpdate({ inbounds: cleaned })
      if (failure) {
        setError(failure)
        return
      }
      setEditing(null)
      setNotice(isProxyRunning ? t('common:form.applied') : t('common:form.saved'))
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : t('common:form.saveFailed'))
    } finally {
      setSaving(false)
    }
  }

  const save = () => {
    if (!editing || disabled) return
    void persist(editing.index === null
      ? [...inbounds, editing.draft]
      : inbounds.map((item, index) => index === editing.index ? editing.draft : item))
  }

  const inbound = editing?.draft
  const replace = (draft: InboundConfig) => {
    if (!editing) return
    setEditing({ ...editing, draft })
    setError('')
  }

  return (
    <div className="space-y-5">
      <PageActions>
        <Button type="button" variant="outline" size="sm" disabled={disabled} onClick={() => open(null)}>
          <Plus data-icon="inline-start" />{t('inbounds.add')}
        </Button>
      </PageActions>
      <h3 className="text-[13px] font-semibold">
        {t('inbounds.title')}<span className="ml-2 font-normal text-muted-foreground">{inbounds.length}</span>
      </h3>
      <p className="text-xs text-muted-foreground">
        {t('inbounds.description')}
      </p>
      {error && !editing && <p role="alert" className="rounded-lg bg-destructive/10 px-3 py-2 text-[13px] text-destructive">{error}</p>}
      {notice && <p role="status" className="text-[13px] text-muted-foreground">{notice}</p>}
      {!inbounds.length ? (
        <div className="rounded-xl border border-border bg-card py-10 text-center text-[13px] text-muted-foreground">{t('inbounds.empty')}</div>
      ) : (
        <ul className="divide-y divide-border rounded-xl border border-border bg-card">
          {inbounds.map((item, index) => {
            const name = item.name || t('inbounds.fallbackName', { index: index + 1 })
            const summary = item.type === 'tun' ? item.interfaceName
              : Array.isArray(item.listen) ? item.listen.join(t('inbounds.listSeparator')) : item.listen
            return (
              <li key={index} className="flex items-center gap-2 py-2 pr-2 pl-4">
                <button type="button" disabled={disabled} aria-label={t('inbounds.editInboundAria', { name })}
                  className="min-w-0 flex-1 cursor-pointer rounded-md text-left outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:opacity-50"
                  onClick={() => open(index)}>
                  <span className="block truncate text-[13px] font-medium">{name}</span>
                  <span className="block truncate text-xs text-muted-foreground" title={summary}>
                    {types.find((type) => type.value === item.type)?.label} · {summary}
                  </span>
                </button>
                <Button type="button" size="icon-sm" variant="ghost" aria-label={t('inbounds.editItemAria', { name })} title={t('common:actions.edit')} disabled={disabled} onClick={() => open(index)}>
                  <Pencil />
                </Button>
                <Button type="button" size="icon-sm" variant="ghost" aria-label={t('inbounds.deleteItemAria', { name })} title={t('common:actions.delete')} disabled={disabled}
                  onClick={() => void persist(inbounds.filter((_, position) => position !== index))}>
                  <Trash2 />
                </Button>
              </li>
            )
          })}
        </ul>
      )}
      <Sheet open={editing !== null} onOpenChange={(next) => { if (!next && !disabled) { setEditing(null); setError('') } }}>
        {editing && inbound && (
          <SheetContent>
            <div className="border-b border-border p-5 pr-12">
              <SheetTitle className="text-[15px] font-semibold">{editing.index === null ? t('inbounds.add') : t('inbounds.edit')}</SheetTitle>
            </div>
            <form className="flex min-h-0 flex-1 flex-col" onSubmit={(event) => { event.preventDefault(); save() }}>
              <div className="min-h-0 flex-1 space-y-4 overflow-y-auto overscroll-contain p-5">
                <fieldset disabled={disabled} className="space-y-4 disabled:opacity-60">
                  <TextField
                    label={t('inbounds.fields.name')}
                    value={inbound.name}
                    onChange={(name) => replace({ ...inbound, name })}
                    required
                  />
                  <Choice
                    label={t('inbounds.fields.type')}
                    value={inbound.type}
                    options={types}
                    onChange={(type) => replace(changeInboundType(inbound, type))}
                  />
                  {(inbound.type === 'vless' || inbound.type === 'tuic' || inbound.type === 'trojan' || inbound.type === 'cage-cable' || inbound.type === 'cage-wire' || inbound.type === 'anytls') && <RemoteInboundFields inbound={inbound} onChange={replace} />}
                  {inbound.type !== 'tun' ? (
                    <>
                      <ListField
                        label={t('inbounds.fields.listen')}
                        value={inbound.listen}
                        onChange={(listen) => replace({ ...inbound, listen })}
                        placeholder={'127.0.0.1:1080\n[::1]:1080'}
                        hint={t('inbounds.fields.listenHint')}
                        required
                      />
                      {inbound.type === 'mixed' && (
                        <div className="space-y-1.5">
                          <Toggle
                            label={t('inbounds.fields.optimisticConnect')}
                            checked={!!inbound.optimisticConnect}
                            onChange={(optimisticConnect) =>
                              replace({
                                ...inbound,
                                optimisticConnect: optimisticConnect ? true : undefined,
                              })
                            }
                          />
                          <p className="text-xs text-muted-foreground">
                            {t('inbounds.fields.optimisticConnectHint')}
                          </p>
                        </div>
                      )}
                      {inbound.type === 'transparent' && (
                        <NumberField
                          label={t('inbounds.fields.bypassMark')}
                          value={inbound.bypassMark}
                          onChange={(bypassMark) => replace({ ...inbound, bypassMark })}
                          max={4294967295}
                        />
                      )}
                    </>
                  ) : (
                    <>
                      <TextField
                        label={t('inbounds.fields.tunInterfaceName')}
                        value={inbound.interfaceName}
                        onChange={(interfaceName) => replace({ ...inbound, interfaceName })}
                        required
                      />
                      <Choice
                        label={t('inbounds.fields.tunBypassMode')}
                        value={inbound.bypassMark !== undefined ? 'mark' : 'interface'}
                        options={[
                          { value: 'interface', label: t('inbounds.fields.tunBypassInterface') },
                          { value: 'mark', label: t('inbounds.fields.tunBypassMarkOption') },
                        ]}
                        onChange={(value) =>
                          replace(
                            value === 'mark'
                              ? {
                                  name: inbound.name,
                                  type: 'tun',
                                  interfaceName: inbound.interfaceName,
                                  bypassMark: 255,
                                }
                              : {
                                  name: inbound.name,
                                  type: 'tun',
                                  interfaceName: inbound.interfaceName,
                                  bypassInterface: '',
                                },
                          )
                        }
                      />
                      {inbound.bypassInterface !== undefined ? (
                        <TextField
                          label={t('inbounds.fields.egressInterface')}
                          value={inbound.bypassInterface}
                          onChange={(bypassInterface) =>
                            replace({
                              name: inbound.name,
                              type: 'tun',
                              interfaceName: inbound.interfaceName,
                              bypassInterface,
                            })
                          }
                          hint={t('inbounds.fields.egressInterfaceHint')}
                          required
                        />
                      ) : (
                        <NumberField
                          label={t('inbounds.fields.tunBypassMark')}
                          value={inbound.bypassMark}
                          onChange={(value) =>
                            replace({
                              name: inbound.name,
                              type: 'tun',
                              interfaceName: inbound.interfaceName,
                              bypassMark: value ?? 255,
                            })
                          }
                          max={4294967295}
                        />
                      )}
                    </>
                  )}
                </fieldset>
                {error && <p role="alert" className="rounded-lg bg-destructive/10 px-3 py-2 text-[13px] text-destructive">{error}</p>}
              </div>
              <div className="flex justify-end gap-2 border-t border-border p-5">
                <Button type="button" variant="outline" size="sm" disabled={disabled} onClick={() => { setEditing(null); setError('') }}>{t('common:actions.cancel')}</Button>
                <Button type="submit" size="sm" disabled={disabled}>{saving ? t('common:actions.saving') : isProxyRunning ? t('common:actions.applyChanges') : t('common:actions.save')}</Button>
              </div>
            </form>
          </SheetContent>
        )}
      </Sheet>
    </div>
  )
}
