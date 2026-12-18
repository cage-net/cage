import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'

interface ProfileShareDialogProps {
  dirty: boolean
  onClose: () => void
  onPreview: () => Promise<void>
  onImportProfile?: () => Promise<void>
}

export function ProfileShareDialog({ dirty, onClose, onPreview, onImportProfile }: ProfileShareDialogProps) {
  const { t } = useTranslation(['profiles', 'common'])
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState('')

  async function run(action: () => Promise<void>) {
    setBusy(true)
    setError('')
    try {
      await action()
      onClose()
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : t('errors.openPackageFailed'))
    } finally {
      setBusy(false)
    }
  }

  return (
    <Dialog open onOpenChange={(open) => { if (!open && !busy) onClose() }}>
      <DialogContent className="space-y-4 text-[13px]">
        <div>
          <DialogTitle className="text-[15px] font-semibold">{t('share.title')}</DialogTitle>
          <DialogDescription className="mt-1 text-muted-foreground">
            {onImportProfile
              ? t('share.descriptionWithImport')
              : dirty
                ? t('share.descriptionDirty')
                : t('share.descriptionDefault')}
          </DialogDescription>
        </div>
        {error && <p role="alert" className="text-destructive">{error}</p>}
        <div className="flex flex-wrap justify-end gap-2">
          <Button size="sm" variant="ghost" disabled={busy} onClick={onClose}>{t('common:actions.cancel')}</Button>
          <Button size="sm" variant={onImportProfile ? 'outline' : 'default'} disabled={busy} onClick={() => void run(onPreview)}>
            {t('share.preview')}
          </Button>
          {onImportProfile && (
            <Button size="sm" disabled={busy} onClick={() => void run(onImportProfile)}>
              {t('share.importAsNew')}
            </Button>
          )}
        </div>
      </DialogContent>
    </Dialog>
  )
}
