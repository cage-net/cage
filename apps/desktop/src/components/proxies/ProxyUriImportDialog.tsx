import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { LoaderCircle } from 'lucide-react'
import type { ProxyNode } from '@/types'
import { backend } from '@/lib/backend'
import { TYPE_LABELS } from '@/lib/proxies'
import { prepareImportedProxies, type UriImportItem } from '@/lib/proxy-share'
import { Badge } from '@/components/ui/badge'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { Textarea } from '@/components/ui/textarea'

const EMPTY_ITEMS: UriImportItem[] = []

interface ProxyUriImportDialogProps {
  open: boolean
  initialText?: string
  existingNames: string[]
  busy: boolean
  onClose: () => void
  onImport: (proxies: ProxyNode[]) => Promise<string | null>
}

export function ProxyUriImportDialog({
  open,
  initialText = '',
  existingNames,
  busy,
  onClose,
  onImport,
}: ProxyUriImportDialogProps) {
  if (!open) return null
  return (
    <DialogBody
      key={initialText}
      initialText={initialText}
      existingNames={existingNames}
      busy={busy}
      onClose={onClose}
      onImport={onImport}
    />
  )
}

function DialogBody({
  initialText,
  existingNames,
  busy,
  onClose,
  onImport,
}: Omit<ProxyUriImportDialogProps, 'open'> & { initialText: string }) {
  const { t, i18n } = useTranslation(['proxies', 'common'])
  const language = i18n.language
  const [text, setText] = useState(initialText)
  const [parsed, setParsed] = useState<{ query: string; items: UriImportItem[]; error?: string } | null>(null)
  const [saving, setSaving] = useState(false)
  const [submitError, setSubmitError] = useState('')
  const seqRef = useRef(0)

  const trimmed = text.trim()

  useEffect(() => {
    if (!trimmed || !backend) return
    const seq = ++seqRef.current
    const timer = setTimeout(() => {
      backend!.parseProxyUris(trimmed).then(
        (items) => {
          if (seqRef.current === seq) setParsed({ query: trimmed, items })
        },
        (reason) => {
          if (seqRef.current === seq) {
            setParsed({
              query: trimmed,
              items: [],
              error: typeof reason === 'string' ? reason : t('share.importDialog.errors.parseFailed'),
            })
          }
        },
      )
    }, 120)
    return () => {
      clearTimeout(timer)
    }
  }, [trimmed, t])

  const parsing = Boolean(trimmed && backend && parsed?.query !== trimmed)
  const items = trimmed && parsed?.query === trimmed ? parsed.items : EMPTY_ITEMS
  const parseError = !trimmed
    ? ''
    : !backend
      ? t('share.importDialog.errors.backendDisconnectedParse')
      : parsed?.query === trimmed
        ? parsed.error ?? ''
        : ''

  const prepared = useMemo(() => {
    void language
    return prepareImportedProxies(items, existingNames)
  }, [items, existingNames, language])

  const handleImport = async () => {
    if (saving || busy) return
    if (!trimmed) {
      setSubmitError(t('share.importDialog.errors.pasteAtLeastOne'))
      return
    }
    if (!backend) {
      setSubmitError(t('share.importDialog.errors.backendDisconnectedImport'))
      return
    }
    setSaving(true)
    setSubmitError('')
    try {
      const latestItems = await backend.parseProxyUris(trimmed)
      setParsed({ query: trimmed, items: latestItems })
      const latest = prepareImportedProxies(latestItems, existingNames)
      if (latest.proxies.length === 0) {
        setSubmitError(latest.errors[0]?.message ?? t('share.importDialog.errors.noneValid'))
        setSaving(false)
        return
      }
      const problem = await onImport(latest.proxies)
      setSaving(false)
      if (problem) {
        setSubmitError(problem)
        return
      }
      onClose()
    } catch (reason) {
      setSaving(false)
      setSubmitError(typeof reason === 'string' ? reason : t('share.importDialog.errors.importFailed'))
    }
  }

  const shownError = submitError || parseError

  return (
    <Dialog open onOpenChange={(next) => { if (!next && !saving) onClose() }}>
      <DialogContent className="max-w-lg">
      <DialogTitle className="text-[15px] font-semibold">{t('share.importDialog.title')}</DialogTitle>
      <DialogDescription className="mt-1 text-[13px] text-muted-foreground">
        {t('share.importDialog.description')}
      </DialogDescription>
      <div className="mt-4 space-y-3">
        <Textarea
          aria-label={t('share.importDialog.textareaAria')}
          rows={5}
          spellCheck={false}
          className="max-h-48 font-mono text-xs"
          placeholder={'vless://...\ntuic://...\nhysteria2://...'}
          value={text}
          onChange={(event) => {
            setText(event.target.value)
            if (submitError) setSubmitError('')
          }}
          disabled={saving}
        />
        {parsing && (
          <p className="flex items-center gap-1.5 text-xs text-muted-foreground">
            <LoaderCircle className="size-3.5 animate-spin" />
            {t('share.importDialog.parsing')}
          </p>
        )}
        {!parsing && prepared.proxies.length > 0 && (
          <div className="space-y-1.5 rounded-lg border border-border bg-muted/30 p-3">
            <div className="flex items-center justify-between text-xs text-muted-foreground">
              <span>{t('share.importDialog.found', { count: prepared.proxies.length })}</span>
              {prepared.renamedCount > 0 && <span>{t('share.importDialog.renamed', { count: prepared.renamedCount })}</span>}
            </div>
            <ul className="max-h-36 space-y-1 overflow-y-auto text-xs">
              {prepared.proxies.map((proxy) => (
                <li key={proxy.id} className="flex items-center justify-between gap-2">
                  <span className="flex min-w-0 items-center gap-1.5">
                    <Badge variant="secondary" className="shrink-0 font-normal">
                      {TYPE_LABELS[proxy.type] ?? proxy.type}
                    </Badge>
                    <span className="truncate font-medium text-foreground">{proxy.name}</span>
                  </span>
                  <span className="shrink-0 font-mono text-muted-foreground">
                    {proxy.server}:{proxy.port}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
        {!parsing && prepared.errors.length > 0 && (
          <ul role="status" className="max-h-24 space-y-0.5 overflow-y-auto text-xs text-destructive">
            {prepared.errors.map((item) => (
              <li key={item.line}>{t('share.importDialog.lineError', { line: item.line, message: item.message })}</li>
            ))}
          </ul>
        )}
        {shownError && (
          <p role="alert" className="text-[13px] text-destructive">
            {shownError}
          </p>
        )}
      </div>
      <div className="mt-4 flex justify-end gap-2">
        <Button type="button" variant="outline" size="sm" onClick={onClose} disabled={saving}>
          {t('common:actions.cancel')}
        </Button>
        <Button
          type="button"
          size="sm"
          disabled={saving || busy || parsing || prepared.proxies.length === 0}
          onClick={() => void handleImport()}
        >
          {saving ? t('common:actions.importing') : prepared.proxies.length > 0 ? t('share.importDialog.importCount', { count: prepared.proxies.length }) : t('common:actions.import')}
        </Button>
      </div>
    </DialogContent>
    </Dialog>
  )
}
