import { useTranslation } from 'react-i18next'
import { QRCodeSVG } from 'qrcode.react'
import { isQrTooLong } from '@/lib/proxy-share'
import { Button } from '@/components/ui/button'
import { Copyable } from '@/components/common/Copyable'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'

export interface QrCodeDialogProps {
  open: boolean
  onClose: () => void
  title: string
  description?: string
  value?: string | null
  qrTitle?: string
  note?: string
  tooLongMessage?: string
  loading?: boolean
  loadingMessage?: string
  error?: string
}

/** Dialog displaying a scannable, copyable QR code with unified loading, length-limit, and error states. */
export function QrCodeDialog({
  open,
  onClose,
  title,
  description,
  value,
  qrTitle,
  note,
  tooLongMessage,
  loading = false,
  loadingMessage,
  error,
}: QrCodeDialogProps) {
  const { t } = useTranslation('common')
  const tooLong = value ? isQrTooLong(value) : false

  return (
    <Dialog open={open} onOpenChange={(next) => { if (!next) onClose() }}>
      <DialogContent>
        <DialogTitle className="text-[15px] font-semibold">{title}</DialogTitle>
        {description && (
          <DialogDescription className="mt-1 break-all text-[13px] text-muted-foreground">
            {description}
          </DialogDescription>
        )}
        {loading ? (
          <p role="status" className="my-5 text-[13px] text-muted-foreground">{loadingMessage ?? t('qr.generating')}</p>
        ) : value ? (
          <>
            {!tooLong ? (
              <>
                <div className="mx-auto my-4 w-fit max-w-full rounded-lg bg-white p-3">
                  <QRCodeSVG
                    value={value}
                    size={320}
                    level="M"
                    marginSize={4}
                    bgColor="#ffffff"
                    fgColor="#000000"
                    title={qrTitle ?? title}
                    className="h-auto max-w-full"
                  />
                </div>
                {note && <p className="text-center text-[13px] text-muted-foreground">{note}</p>}
              </>
            ) : (
              <p role="status" className="my-4 text-[13px] text-muted-foreground">{tooLongMessage ?? t('qr.tooLong')}</p>
            )}
            <div className="mt-3 rounded-lg border border-border bg-muted/40 px-3 py-2">
              <Copyable value={value} persistent truncate className="w-full font-mono text-xs text-foreground" />
            </div>
          </>
        ) : (
          <p role="status" className="my-5 text-[13px] text-muted-foreground">{error ?? t('qr.unavailable')}</p>
        )}
        <div className="mt-4 flex justify-end">
          <Button variant="outline" size="sm" onClick={onClose}>{t('actions.close')}</Button>
        </div>
      </DialogContent>
    </Dialog>
  )
}
