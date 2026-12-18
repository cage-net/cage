import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { ProxyNode } from '@/types'
import { backend } from '@/lib/backend'
import type { ProxyShare } from '@/lib/proxy-share'
import { QrCodeDialog } from '@/components/common/QrCodeDialog'

export function ProxyQrCode({ proxy, onClose }: { proxy: ProxyNode | null; onClose: () => void }) {
  const { t } = useTranslation('proxies')
  const [resolved, setResolved] = useState<{ proxy: ProxyNode; share: ProxyShare } | null>(null)

  useEffect(() => {
    if (!proxy || !backend) return
    let cancelled = false
    backend.shareProxyUri(proxy).then(
      (share) => {
        if (!cancelled) setResolved({ proxy, share })
      },
      (reason) => {
        if (!cancelled) {
          setResolved({
            proxy,
            share: { error: typeof reason === 'string' ? reason : t('share.qr.generateFailed') },
          })
        }
      },
    )
    return () => {
      cancelled = true
    }
  }, [proxy, t])

  const loading = Boolean(proxy && backend && resolved?.proxy !== proxy)
  const share: ProxyShare | null = !proxy
    ? null
    : !backend
      ? { error: t('share.qr.backendDisconnected') }
      : resolved?.proxy === proxy
        ? resolved.share
        : null

  return (
    <QrCodeDialog
      open={proxy !== null}
      onClose={onClose}
      title={t('share.qr.title')}
      description={proxy?.name}
      value={share?.uri}
      qrTitle={proxy ? t('share.qr.qrTitle', { name: proxy.name }) : ''}
      note={share?.note ?? t('share.qr.note')}
      tooLongMessage={t('share.qr.tooLong')}
      loading={loading}
      loadingMessage={t('share.qr.generating')}
      error={share?.error}
    />
  )
}
