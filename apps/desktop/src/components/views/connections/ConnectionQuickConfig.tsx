import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { policyNames } from '@/lib/proxy-groups'
import type { Settings, ProxyStatus } from '@/types'
import { Button } from '@/components/ui/button'
import { Choice, TextField } from '@/components/common/ConfigForm'
import { Dialog, DialogContent, DialogTitle, DialogDescription } from '@/components/ui/dialog'
import { bypassPatch, applicationFilterPatch, quickCondition, quickRule, rulePatch, ruleSetPatch, ruleSetReferenced, nativeProcessPrefix, type ConnectionCondition, type QuickOperation } from '@/lib/connection-config'

export type QuickConfigProps = {
  settings: Settings
  status: ProxyStatus | null
  busy?: boolean
  pendingChanges: boolean
  onUpdate: (patch: Partial<Settings>) => Promise<string | null>
}

// List parent domains from nearest to farthest, keeping at least two labels (e.g., play.googleapis.com → googleapis.com).
const parentDomains = (domain: string) => {
  const labels = domain.split('.')
  return labels.slice(1, -1).map((_, index) => labels.slice(index + 1).join('.'))
}

export function ConnectionQuickConfig({ condition, operation, settings, status, busy, pendingChanges, onUpdate, onCancel, onSaved }: QuickConfigProps & {
  condition: ConnectionCondition
  operation: QuickOperation
  onCancel: () => void
  onSaved: (message: string) => void
}) {
  const { t } = useTranslation(['connections', 'common'])
  const [value, setValue] = useState(condition.value)
  const [policy, setPolicy] = useState('DIRECT')
  const [suffix, setSuffix] = useState('exact')
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const netfilter = status?.backend === 'netfilter'
  const patchFor = (line: string) => operation.kind === 'rule' ? rulePatch(settings, line, netfilter)
    : operation.kind === 'ruleSet' ? ruleSetPatch(settings, operation.name, line)
      : operation.kind === 'applicationFilter' ? applicationFilterPatch(settings, value, operation.mode, status?.backend === 'netfilter')
      : bypassPatch(settings, condition, value, status?.backend !== 'macos')
  const ruleOperation = operation.kind === 'rule' || operation.kind === 'ruleSet'
  let preview = ''
  let previewError: string | null = null
  try {
    preview = operation.kind === 'rule' ? quickRule(condition, value, policy, suffix === 'suffix')
      : operation.kind === 'ruleSet' ? quickCondition(condition, value, suffix === 'suffix') : value.trim()
    patchFor(preview)
  } catch (reason) { previewError = reason instanceof Error ? reason.message : t('quickConfig.invalidConfig') }
  const disabled = busy || saving
  const save = async () => {
    if (disabled) return
    setError(null)
    setSaving(true)
    try {
      if (previewError) throw new Error(previewError)
      const result = await onUpdate(patchFor(preview))
      if (result) setError(result)
      else onSaved(t(status?.enabled ? 'quickConfig.savedApplied' : 'common:form.saved'))
    } catch (reason) { setError(reason instanceof Error ? reason.message : typeof reason === 'string' ? reason : t('common:form.saveFailed')) }
    finally { setSaving(false) }
  }
  const labelKey = condition.kind === 'process' || condition.kind === 'domain' || condition.kind === 'ip' || condition.kind === 'path'
    ? condition.kind
    : 'identifier'
  const label = t(`quickConfig.conditionLabels.${labelKey}`)
  const title = operation.kind === 'applicationFilter'
    ? t(operation.mode === 'include' ? 'quickConfig.titles.include' : 'quickConfig.titles.exclude')
    : t(`quickConfig.titles.${operation.kind}`)
  return (
    <Dialog open onOpenChange={(open) => { if (!open && !saving) onCancel() }}>
    <DialogContent className="space-y-4 text-[13px]">
      <div>
        <DialogTitle className="text-[15px] font-semibold">{title}</DialogTitle>
        <DialogDescription className="mt-1 break-all text-muted-foreground">
          {operation.kind === 'ruleSet' && <>{t('quickConfig.ruleSetLine', { name: operation.name })}<br /></>}
          {t('quickConfig.conditionLine', { label, value: condition.value })}
        </DialogDescription>
      </div>
      <fieldset disabled={busy || saving} className="space-y-3 disabled:opacity-60">
        {/* CIDR prefix length is adjustable; domains are editable, with parent domains listed on the right of the label for quick selection. */}
        {(condition.kind === 'ip' || condition.kind === 'domain' && ruleOperation) && (
          <TextField
            label={label}
            value={value}
            onChange={(next) => { setValue(next); setError(null) }}
            action={condition.kind === 'domain' && parentDomains(condition.value).length > 0 && (
              <div className="flex min-w-0 flex-wrap items-center justify-end gap-1 text-xs">
                {parentDomains(condition.value).map((parent) => (
                  <button
                    key={parent}
                    type="button"
                    title={t('quickConfig.useParentDomain')}
                    onClick={() => { setValue(parent); setSuffix('suffix'); setError(null) }}
                    className={`rounded px-1.5 py-0.5 focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand ${value.trim() === parent ? 'bg-brand/15 text-brand' : 'text-foreground hover:bg-muted'}`}
                  >
                    {parent}
                  </button>
                ))}
              </div>
            )}
          />
        )}
        {ruleOperation && condition.kind === 'domain' && <Choice label={t('quickConfig.matchScope')} value={suffix} options={[{ value: 'exact', label: t('quickConfig.exactDomain') }, { value: 'suffix', label: t('quickConfig.domainAndSubdomains') }]} onChange={(next) => { setSuffix(next); setError(null) }} />}
        {operation.kind === 'rule' && <Choice label={t('quickConfig.policy')} value={policy} options={[{ value: 'DIRECT', label: t('common:route.direct') }, { value: 'REJECT', label: t('common:route.reject') }, ...policyNames(settings).map((name) => ({ value: name, label: name }))]} onChange={(next) => { setPolicy(next); setError(null) }} />}
        {ruleOperation && <div className="rounded bg-muted p-2 font-mono text-xs break-all">{preview || t('quickConfig.rulePreview')}</div>}
        {operation.kind === 'rule' && <>
          <p className="text-xs text-muted-foreground">{t('quickConfig.hints.rulePriority')}</p>
          {netfilter && condition.kind !== 'process' && nativeProcessPrefix(settings.rules) > 0 && <p className="text-xs text-muted-foreground">{t('quickConfig.hints.netfilterProcessPriority')}</p>}
        </>}
        {operation.kind === 'ruleSet' && <p className="text-xs text-muted-foreground">{t(ruleSetReferenced(settings, operation.name) ? 'quickConfig.hints.ruleSetReferenced' : 'quickConfig.hints.ruleSetUnreferenced')}</p>}
        {operation.kind === 'bypass' && <p className="text-xs text-muted-foreground">{t(condition.kind === 'process' ? (settings.applicationFilter?.mode === 'include' ? 'quickConfig.hints.bypassRemoveInclude' : 'quickConfig.hints.bypassAddExclude') : 'quickConfig.hints.bypassCidr')}</p>}
        {operation.kind === 'applicationFilter' && <p className="text-xs text-muted-foreground">{t(operation.mode === 'include' ? 'quickConfig.hints.filterInclude' : 'quickConfig.hints.filterExclude')}</p>}
        {pendingChanges && <p className="text-xs text-muted-foreground">{t('quickConfig.hints.pendingChanges')}</p>}
        {(error || previewError) && <p role="alert" className="text-destructive">{error || previewError}</p>}
        <div className="flex justify-end gap-2">
          <Button size="sm" variant="ghost" onClick={onCancel}>{t('common:actions.cancel')}</Button>
          <Button size="sm" disabled={disabled || !!previewError} onClick={() => void save()}>{saving ? t('common:actions.saving') : t(status?.enabled ? 'quickConfig.addAndApply' : 'quickConfig.addAndSave')}</Button>
        </div>
      </fieldset>
    </DialogContent>
    </Dialog>
  )
}
