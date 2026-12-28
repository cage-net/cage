import { useId, useState, type ReactNode, type FormEvent } from 'react'
import { useTranslation } from 'react-i18next'
import { PageActions } from '@/components/layout/PageActions'
import { Field } from '@/components/common/Field'
import { FieldRowLayoutContext, useFieldRowLayout } from '@/lib/field-layout'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Label } from '@/components/ui/label'
import { Textarea } from '@/components/ui/textarea'
import { Switch } from '@/components/ui/switch'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'

export { Field }

export function TextField({
  label,
  value,
  onChange,
  hint,
  action,
  placeholder,
  required,
}: {
  label: string
  action?: ReactNode
  value: string
  onChange: (value: string) => void
  hint?: string
  placeholder?: string
  required?: boolean
}) {
  return (
    <Field label={label} hint={hint} action={action}>
      <Input
        aria-label={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        placeholder={placeholder}
        required={required}
      />
    </Field>
  )
}

export function NumberField({
  label,
  value,
  onChange,
  min = 1,
  max,
  placeholder,
  hint,
}: {
  label: string
  value?: number
  onChange: (value: number | undefined) => void
  min?: number
  max: number
  placeholder?: string
  hint?: string
}) {
  return (
    <Field label={label} hint={hint}>
      <Input
        aria-label={label}
        type="number"
        min={min}
        max={max}
        step={1}
        value={value ?? ''}
        placeholder={placeholder}
        onChange={(e) => onChange(e.target.value === '' ? undefined : Number(e.target.value))}
      />
    </Field>
  )
}

export function ListField({
  label,
  value,
  onChange,
  hint,
  placeholder,
  required,
}: {
  label: string
  value?: string | string[]
  onChange: (value: string[]) => void
  hint?: string
  placeholder?: string
  required?: boolean
}) {
  // Preserve blank lines while editing and normalize on save so pressing Enter does not jump the cursor back to the previous line.
  const text = Array.isArray(value) ? value.join('\n') : (value ?? '')
  return (
    <Field label={label} hint={hint}>
      <Textarea
        aria-label={label}
        className="font-mono text-xs"
        rows={3}
        value={text}
        placeholder={placeholder}
        required={required}
        onChange={(e) => onChange(e.target.value.split('\n'))}
      />
    </Field>
  )
}

export function Choice<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string
  value: T
  options: { value: T; label: string }[]
  onChange: (value: T) => void
}) {
  return (
    <Field label={label}>
      <Select
        value={value}
        items={options}
        onValueChange={(next) => {
          if (next !== null) onChange(next)
        }}
      >
        <SelectTrigger aria-label={label} className="w-full">
          <SelectValue />
        </SelectTrigger>
        <SelectContent alignItemWithTrigger={false}>
          {options.map((option) => (
            <SelectItem key={option.value} value={option.value}>
              {option.label}
            </SelectItem>
          ))}
        </SelectContent>
      </Select>
    </Field>
  )
}

export function Toggle({
  label,
  hint,
  checked,
  disabled,
  onChange,
}: {
  label: string
  hint?: string
  checked: boolean
  disabled?: boolean
  onChange: (value: boolean) => void
}) {
  if (useFieldRowLayout()) {
    return (
      <Label className="flex items-center justify-between gap-8 py-2.5 font-normal">
        <span className="min-w-0 flex-1">
          <span className="block text-[13px]">{label}</span>
          {hint && <span className="mt-1 block text-xs leading-relaxed text-muted-foreground">{hint}</span>}
        </span>
        <Switch aria-label={label} checked={checked} disabled={disabled} onCheckedChange={onChange} />
      </Label>
    )
  }
  return (
    <Label className="flex items-center justify-between gap-3 font-normal">
      <span>{label}</span>
      <Switch aria-label={label} checked={checked} disabled={disabled} onCheckedChange={onChange} />
    </Label>
  )
}

export function Section({
  title,
  children,
  action,
}: {
  title: string
  children: ReactNode
  action?: ReactNode
}) {
  return (
    <section className="space-y-1.5">
      <div className="flex min-h-8 items-center justify-between gap-3">
        <h3 className="text-sm font-semibold">{title}</h3>
        {action}
      </div>
      {children ? (
        <FieldRowLayoutContext value={true}>
          <div className="space-y-1">{children}</div>
        </FieldRowLayoutContext>
      ) : null}
    </section>
  )
}

export function ConfigForm<T>({
  saved,
  busy,
  isProxyRunning,
  showActions = true,
  onSave,
  children,
}: {
  saved: T
  busy: boolean
  isProxyRunning: boolean
  showActions?: boolean
  onSave: (draft: T) => Promise<string | null>
  children: (draft: T, update: (next: T) => void, disabled: boolean) => ReactNode
}) {
  const { t } = useTranslation('common')
  const [draft, setDraft] = useState(saved)
  const [previous, setPrevious] = useState(JSON.stringify(saved))
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')
  const [followSaved, setFollowSaved] = useState(false)
  const formId = useId()
  const canonical = JSON.stringify(saved)
  if (followSaved) {
    setFollowSaved(false)
    setDraft(saved)
  }
  if (previous !== canonical) {
    setPrevious(canonical)
    if (JSON.stringify(draft) === previous) setDraft(saved)
  }
  const dirty = JSON.stringify(draft) !== canonical
  const submit = async (event: FormEvent) => {
    event.preventDefault()
    setSaving(true)
    setError('')
    setNotice('')
    try {
      const problem = await onSave(draft)
      if (problem) setError(problem)
      else {
        setFollowSaved(true)
        setNotice(isProxyRunning ? t('form.applied') : t('form.saved'))
      }
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : t('form.saveFailed'))
    } finally {
      setSaving(false)
    }
  }
  return (
    <form id={formId} onSubmit={(event) => void submit(event)} className="space-y-8">
      {error && (
        <p
          role="alert"
          className="rounded-lg bg-destructive/10 px-3 py-2 text-[13px] text-destructive"
        >
          {error}
        </p>
      )}
      {notice && (
        <p role="status" className="text-[13px] text-muted-foreground">
          {notice}
        </p>
      )}
      <fieldset disabled={busy || saving} className="space-y-8 disabled:opacity-60">
        {children(draft, (next) => {
          setDraft(next)
          setError('')
          setNotice('')
        }, busy || saving)}
      </fieldset>
      {/* Action buttons live in the page header and link to this form via the form attribute. */}
      {(dirty || saving) && showActions && <PageActions>
        <Button
          type="button"
          variant="ghost"
          size="sm"
          disabled={busy || saving}
          onClick={() => {
            setDraft(saved)
            setError('')
            setNotice('')
          }}
        >
          {t('actions.reset')}
        </Button>
        <Button type="submit" form={formId} size="sm" disabled={busy || saving}>
          {saving ? t('actions.saving') : isProxyRunning ? t('actions.applyChanges') : t('actions.saveChanges')}
        </Button>
      </PageActions>}
    </form>
  )
}
