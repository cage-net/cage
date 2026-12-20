import { useCallback, useEffect, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { getCurrentWebview } from '@tauri-apps/api/webview'
import { Archive, CheckCircle2, FolderOpen, Loader2, ShieldCheck, Trash2, Upload } from 'lucide-react'
import { Button } from '@/components/ui/button'
import { Badge } from '@/components/ui/badge'
import { cn } from '@/lib/utils'
import {
  clearNetFilterStage,
  installNetFilterComponent,
  pickNetFilterSource,
  removeNetFilterComponent,
  scanNetFilterComponent,
  type NetFilterComponentStatus,
  type ScannedNetFilterComponent,
} from '@/lib/netfilter-component'

interface NetFilterComponentPanelProps {
  status: NetFilterComponentStatus
  onStatusChange: (next: NetFilterComponentStatus) => void
  allowManageInstalled?: boolean
}

function shortHash(hex: string): string {
  return hex.length > 16 ? `${hex.slice(0, 8)}…${hex.slice(-8)}` : hex
}

export function NetFilterComponentPanel({
  status,
  onStatusChange,
  allowManageInstalled = false,
}: NetFilterComponentPanelProps) {
  const { t } = useTranslation('common')
  const [replacing, setReplacing] = useState(false)
  const [dragging, setDragging] = useState(false)
  const [scanning, setScanning] = useState(false)
  const [installing, setInstalling] = useState(false)
  const [removing, setRemoving] = useState(false)
  const [candidate, setCandidate] = useState<ScannedNetFilterComponent | null>(null)
  const [error, setError] = useState('')
  const [notice, setNotice] = useState('')

  const showPicker = !status.installed || replacing

  const runScan = useCallback(async (sourcePath: string) => {
    setScanning(true)
    setError('')
    setNotice('')
    setCandidate(null)
    try {
      const scanned = await scanNetFilterComponent(sourcePath)
      setCandidate(scanned)
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : reason instanceof Error ? reason.message : t('netfilter.scanFailed'))
    } finally {
      setScanning(false)
    }
  }, [t])

  useEffect(() => {
    if (!showPicker || candidate || installing || removing) return
    let active = true
    let unlisten: (() => void) | undefined
    void getCurrentWebview()
      .onDragDropEvent((event) => {
        if (!active) return
        if (event.payload.type === 'enter') {
          setDragging(true)
        } else if (event.payload.type === 'leave') {
          setDragging(false)
        } else if (event.payload.type === 'drop') {
          setDragging(false)
          const first = event.payload.paths[0]
          if (first) void runScan(first)
        }
      })
      .then((fn) => {
        if (!active) fn()
        else unlisten = fn
      })
      .catch(() => {})
    return () => {
      active = false
      setDragging(false)
      unlisten?.()
    }
  }, [showPicker, candidate, installing, removing, runScan])

  useEffect(() => {
    return () => {
      void clearNetFilterStage()
    }
  }, [])

  const handlePick = async (pickFolder: boolean) => {
    if (scanning || installing || removing) return
    setError('')
    setNotice('')
    try {
      const selected = await pickNetFilterSource(pickFolder)
      if (selected) {
        await runScan(selected)
      }
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : reason instanceof Error ? reason.message : t('netfilter.pickFailed'))
    }
  }

  const handleReset = () => {
    setCandidate(null)
    setError('')
    void clearNetFilterStage()
  }

  const handleInstall = async () => {
    if (!candidate || installing) return
    setInstalling(true)
    setError('')
    setNotice('')
    try {
      const reply = await installNetFilterComponent(candidate)
      onStatusChange(reply.status)
      if (reply.ok) {
        setCandidate(null)
        setReplacing(false)
        setNotice(
          reply.needsRestart
            ? t('netfilter.installNeedsRestart')
            : t('netfilter.installReady', { version: reply.status.version ?? candidate.version, driverName: reply.status.driverName }),
        )
      } else {
        setError(reply.error || t('netfilter.installFailed'))
      }
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : reason instanceof Error ? reason.message : t('netfilter.installFailed'))
    } finally {
      setInstalling(false)
    }
  }

  const handleRemove = async () => {
    if (removing || installing) return
    setRemoving(true)
    setError('')
    setNotice('')
    try {
      const reply = await removeNetFilterComponent()
      onStatusChange(reply.status)
      if (reply.ok) {
        setCandidate(null)
        setReplacing(false)
        setNotice(
          reply.needsRestart
            ? t('netfilter.removeNeedsRestart')
            : t('netfilter.removeSuccess'),
        )
      } else {
        setError(reply.error || t('netfilter.removeFailed'))
      }
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : reason instanceof Error ? reason.message : t('netfilter.removeFailed'))
    } finally {
      setRemoving(false)
    }
  }

  if (status.installed && !replacing) {
    if (!allowManageInstalled) return null
    return (
      <div className="space-y-2.5 border-t border-border pt-3 text-left text-xs">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex flex-wrap items-center gap-2 text-foreground">
            <CheckCircle2 className="size-3.5 text-emerald-600 dark:text-emerald-400" />
            <span className="font-medium">{t('netfilter.titleInstalled')}</span>
            {status.version && (
              <Badge variant="secondary" className="h-5 px-1.5 font-mono text-[11px] font-normal">
                DLL v{status.version}
              </Badge>
            )}
            <span className="text-muted-foreground">{t('netfilter.service', { name: status.driverName })}</span>
            {status.signerCn && (
              <span className="text-muted-foreground">{t('netfilter.signer', { signer: status.signerCn })}</span>
            )}
          </div>
          <div className="flex items-center gap-2">
            <Button
              type="button"
              variant="outline"
              size="xs"
              disabled={removing}
              onClick={() => {
                setReplacing(true)
                setError('')
                setNotice('')
              }}
            >
              {t('netfilter.replace')}
            </Button>
            <Button
              type="button"
              variant="ghost"
              size="xs"
              disabled={removing}
              onClick={() => void handleRemove()}
              className="text-destructive hover:text-destructive"
            >
              {removing ? <Loader2 className="size-3 animate-spin" /> : <Trash2 className="size-3" />}
              {t('actions.remove')}
            </Button>
          </div>
        </div>
        {status.needsRestart && (
          <p className="text-amber-600 dark:text-amber-400">{t('netfilter.needsRestartWarning')}</p>
        )}
        {notice && <p className="text-muted-foreground">{notice}</p>}
        {error && <p role="alert" className="text-destructive">{error}</p>}
      </div>
    )
  }

  return (
    <div className="mt-4 w-full space-y-3 rounded-xl border border-border bg-muted/35 p-4 text-left text-xs">
      <div className="flex items-start justify-between gap-3">
        <div className="space-y-1">
          <div className="font-medium text-foreground">
            {replacing ? t('netfilter.titleReplace') : t('netfilter.titleImport')}
          </div>
          <p className="leading-relaxed text-muted-foreground">
            <Trans
              ns="common"
              i18nKey="netfilter.intro"
              values={{ driverName: status.driverName }}
              components={{
                code1: <code className="font-mono" />,
                code2: <code className="font-mono" />,
                code3: <code className="font-mono" />,
                code4: <code className="font-mono" />,
              }}
            />
          </p>
        </div>
        {replacing && (
          <Button
            type="button"
            variant="ghost"
            size="xs"
            disabled={installing || scanning}
            onClick={() => {
              handleReset()
              setReplacing(false)
            }}
          >
            {t('actions.cancel')}
          </Button>
        )}
      </div>

      {!candidate ? (
        <div
          className={cn(
            'flex flex-col items-center justify-center gap-3 rounded-lg border border-dashed px-4 py-5 text-center transition-colors',
            dragging
              ? 'border-brand bg-brand/8 text-foreground'
              : 'border-border bg-background/70 text-muted-foreground',
          )}
        >
          {scanning ? (
            <div className="flex items-center gap-2 text-foreground">
              <Loader2 className="size-4 animate-spin text-brand" />
              <span>{t('netfilter.scanning')}</span>
            </div>
          ) : (
            <>
              <Upload className="size-5 text-muted-foreground/80" strokeWidth={1.75} />
              <div className="space-y-0.5">
                <div className="text-foreground">
                  {dragging ? t('netfilter.dropPrompt') : t('netfilter.dragPrompt')}
                </div>
                <div className="text-[11px] text-muted-foreground">
                  {t('netfilter.dragHint')}
                </div>
              </div>
              <div className="flex flex-wrap items-center justify-center gap-2 pt-1">
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={scanning || installing}
                  onClick={() => void handlePick(false)}
                >
                  <Archive className="size-3.5" />
                  {t('netfilter.pickZip')}
                </Button>
                <Button
                  type="button"
                  variant="outline"
                  size="sm"
                  disabled={scanning || installing}
                  onClick={() => void handlePick(true)}
                >
                  <FolderOpen className="size-3.5" />
                  {t('netfilter.pickFolder')}
                </Button>
              </div>
            </>
          )}
        </div>
      ) : (
        <div className="space-y-3 rounded-lg border border-brand/30 bg-background p-3.5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-medium text-foreground">
              <ShieldCheck className="size-4 text-brand" />
              <span>{t('netfilter.precheckPassed')}</span>
              <Badge variant="secondary" className="h-5 px-1.5 font-mono text-[11px] font-normal">
                DLL v{candidate.version}
              </Badge>
            </div>
            <span className="text-[11px] text-muted-foreground">
              {candidate.sourceKind === 'zipArchive' ? t('netfilter.sourceZip') : t('netfilter.sourceFolder')}
            </span>
          </div>

          <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-[11px]">
            <dt className="text-muted-foreground">{t('netfilter.driverSignature')}</dt>
            <dd className="truncate text-foreground">{candidate.signerCn || t('netfilter.authenticodePassed')}</dd>
            <dt className="text-muted-foreground">{t('netfilter.cApiDll')}</dt>
            <dd className="truncate font-mono text-muted-foreground" title={`${candidate.apiDisplay} (${candidate.apiSha256})`}>
              {candidate.apiDisplay} · {shortHash(candidate.apiSha256)}
            </dd>
            <dt className="text-muted-foreground">{t('netfilter.kernelDriver')}</dt>
            <dd className="truncate font-mono text-muted-foreground" title={`${candidate.driverDisplay} (${candidate.driverSha256})`}>
              {candidate.driverDisplay} · {shortHash(candidate.driverSha256)}
            </dd>
          </dl>

          <p className="text-[11px] leading-relaxed text-muted-foreground">
            <Trans
              ns="common"
              i18nKey="netfilter.uacNotice"
              values={{ driverName: status.driverName }}
              components={{
                code1: <code className="font-mono" />,
                code2: <code className="font-mono" />,
              }}
            />
          </p>

          <div className="flex flex-wrap items-center justify-end gap-2">
            <Button type="button" variant="ghost" size="sm" disabled={installing} onClick={handleReset}>
              {t('netfilter.reselect')}
            </Button>
            <Button type="button" size="sm" disabled={installing} onClick={() => void handleInstall()}>
              {installing && <Loader2 className="size-3.5 animate-spin" />}
              {installing ? t('netfilter.installing') : t('netfilter.confirmInstall')}
            </Button>
          </div>
        </div>
      )}

      {notice && <p className="text-muted-foreground">{notice}</p>}
      {error && (
        <p role="alert" className="text-destructive">
          {error}
        </p>
      )}
    </div>
  )
}
