import { useCallback, useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useNavigate, useSearch } from '@tanstack/react-router'
import { ArrowLeft, ArrowRight } from 'lucide-react'
import { WindowControls } from '@/components/layout/WindowControls'
import { Button } from '@/components/ui/button'
import { backend } from '@/lib/backend'
import { activeCaptureMode, type CaptureStatus } from '@/lib/capture-settings'
import { getNetFilterComponentStatus, type NetFilterComponentStatus } from '@/lib/netfilter-component'
import { useDesktopApp } from '@/lib/desktop-context'
import { isMacDesktop, isWindowsDesktop } from '@/lib/platform'
import { activeProfile, isReadOnlyProfile } from '@/lib/profiles'
import { remoteAddress } from '@/lib/remote-backends'
import { changeRouting, routingView } from '@/lib/routing'
import { toEngineConfig } from '@/lib/settings'
import { cn } from '@/lib/utils'
import type { Settings } from '@/types'
import './welcome.css'
import { AppearanceStep } from './steps/AppearanceStep'
import { CaptureStep } from './steps/CaptureStep'
import { ImportStep } from './steps/ImportStep'
import { ReadyStep } from './steps/ReadyStep'
import {
  getWelcomeSteps,
  INITIAL_WELCOME_DRAFT,
  WELCOME_STEP_IDS,
  type WelcomeDraft,
  type WelcomeStepId,
} from './steps'

type TransitionDirection = 'initial' | 'forward' | 'back' | null

interface StepNavState {
  stepId: WelcomeStepId
  seq: number
  direction: TransitionDirection
  leaving: {
    stepId: WelcomeStepId
    seq: number
    direction: 'forward' | 'back'
    draft: WelcomeDraft
  } | null
}

function stepIndexOf(id: WelcomeStepId): number {
  return WELCOME_STEP_IDS.indexOf(id)
}

function prefersReducedMotion(): boolean {
  return (
    typeof window !== 'undefined' &&
    window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
  )
}

export function WelcomeView() {
  const { t } = useTranslation(['settings', 'common'])
  const welcomeSteps = getWelcomeSteps()
  const navigate = useNavigate()
  const { step: initialStep } = useSearch({ from: '/_workspace/welcome' })
  const app = useDesktopApp()
  const { settings } = app
  const [capture, setCapture] = useState<CaptureStatus | null>(null)
  const [captureError, setCaptureError] = useState('')
  const [netfilterStatus, setNetfilterStatus] = useState<NetFilterComponentStatus | null>(null)
  const [saving, setSaving] = useState(false)
  const [error, setError] = useState('')
  const [prevInitialStep, setPrevInitialStep] = useState(initialStep)
  const [draft, setDraft] = useState<WelcomeDraft>(INITIAL_WELCOME_DRAFT)
  const [nav, setNav] = useState<StepNavState>(() => ({
    stepId: initialStep ?? WELCOME_STEP_IDS[0],
    seq: 0,
    direction: 'initial',
    leaving: null,
  }))

  useEffect(() => {
    if (!backend?.captureSettings || app.unavailable) return
    let current = true
    void backend.captureSettings(toEngineConfig(settings)).then((status) => {
      if (current) { setCapture(status); setCaptureError('') }
    }).catch(() => {
      if (current) setCaptureError(t('welcome.errors.readCaptureFailed'))
    })
    return () => { current = false }
  }, [app.unavailable, settings, t])

  useEffect(() => {
    if (!isWindowsDesktop || remoteAddress) return
    let current = true
    void getNetFilterComponentStatus().then((status) => {
      if (current) setNetfilterStatus(status)
    }).catch(() => {})
    return () => { current = false }
  }, [])

  const transitionTo = useCallback(
    (next: WelcomeStepId, currentDraft: WelcomeDraft) => {
      setNav((current) => {
        if (current.stepId === next) return current
        const nextIndex = stepIndexOf(next)
        const currentIndex = stepIndexOf(current.stepId)
        const direction: 'forward' | 'back' = nextIndex >= currentIndex ? 'forward' : 'back'
        const reduced = prefersReducedMotion()
        const nextSeq = current.seq + 1
        return {
          stepId: next,
          seq: nextSeq,
          direction: reduced ? null : direction,
          leaving: reduced
            ? null
            : {
                stepId: current.stepId,
                seq: current.seq,
                direction,
                draft: currentDraft,
              },
        }
      })
    },
    [],
  )

  if (prevInitialStep !== initialStep) {
    setPrevInitialStep(initialStep)
    if (initialStep && initialStep !== nav.stepId) {
      const nextIndex = stepIndexOf(initialStep)
      const currentIndex = stepIndexOf(nav.stepId)
      const direction: 'forward' | 'back' = nextIndex >= currentIndex ? 'forward' : 'back'
      const reduced = prefersReducedMotion()
      setNav({
        stepId: initialStep,
        seq: nav.seq + 1,
        direction: reduced ? null : direction,
        leaving: reduced
          ? null
          : {
              stepId: nav.stepId,
              seq: nav.seq,
              direction,
              draft,
            },
      })
    }
  }

  const currentIndex = stepIndexOf(nav.stepId)
  const isFirst = currentIndex <= 0
  const isLast = currentIndex >= WELCOME_STEP_IDS.length - 1

  const goTo = useCallback(
    (next: WelcomeStepId) => {
      transitionTo(next, draft)
    },
    [draft, transitionTo],
  )

  const goBack = useCallback(() => {
    if (currentIndex > 0) {
      transitionTo(WELCOME_STEP_IDS[currentIndex - 1], draft)
    }
  }, [currentIndex, draft, transitionTo])

  const goNext = useCallback(() => {
    if (currentIndex < WELCOME_STEP_IDS.length - 1) {
      transitionTo(WELCOME_STEP_IDS[currentIndex + 1], draft)
    }
  }, [currentIndex, draft, transitionTo])

  const leave = useCallback(() => {
    void navigate({ to: '/', replace: true })
  }, [navigate])

  const updateDraft = useCallback((patch: Partial<WelcomeDraft>) => {
    setDraft((current) => ({ ...current, ...patch }))
    setError('')
  }, [])

  const actualMode = capture?.settings.mode ?? activeCaptureMode(app.status?.backend)
  const selectedCaptureMode = draft.captureMode ?? actualMode
  const captureMissingComponent = Boolean(
    isWindowsDesktop && !remoteAddress && selectedCaptureMode === 'transparent'
      && netfilterStatus && !netfilterStatus.installed,
  )
  const routing = routingView(settings)
  const hasConfig = Boolean(settings.proxies.length || settings.providers?.length || settings.proxyGroups?.length
    || settings.endpoints?.length || settings.inbounds?.length || settings.rules.length)
  const defaultNodeRouting = hasConfig ? routing.mode : 'global'
  const nodeRouting = (current: WelcomeDraft) => current.nodeRoutingMode ?? defaultNodeRouting
  const readOnly = isReadOnlyProfile(activeProfile(app.profiles))
  const canEnable = Boolean(app.status?.canToggle && !app.status.enabled && (
    draft.providerConnected || draft.imported || hasConfig
  ))

  const finish = async (enable: boolean) => {
    if (saving || app.busy || app.dnsBusy) return
    setSaving(true)
    setError('')
    try {
      const patch: Partial<Settings> = {}
      if (draft.blockStun !== undefined && draft.blockStun !== (settings.privacy?.blockStun ?? false)) {
        patch.privacy = { ...settings.privacy, blockStun: draft.blockStun }
      }
      const imported = draft.imported
      if (imported && draft.importMethod === imported.method && (imported.method === 'uri' || imported.method === 'subscription')) {
        const mode = draft.nodeRoutingMode ?? routing.mode
        const outbound = mode === 'global' ? imported.outbound : undefined
        if (mode === 'global' && !outbound && !routing.globalOutbound && !routing.globalOptions.length) {
          throw new Error(t('welcome.errors.noGlobalProxy'))
        }
        if (mode !== routing.mode || (outbound && outbound !== routing.globalOutbound)) {
          patch.routing = changeRouting(settings, { mode, outbound })
        }
      }
      const nextSettings = { ...settings, ...patch }
      if (patch.privacy || patch.routing) {
        const problem = await app.handleUpdateProxies(patch)
        if (problem) throw new Error(problem)
      }
      if (draft.captureMode && draft.captureMode !== actualMode) {
        if (captureMissingComponent) {
          throw new Error(t('welcome.errors.missingNetfilter'))
        }
        if (!capture || !await app.changeCaptureSettings?.({ ...capture.settings, mode: draft.captureMode }, nextSettings)) {
          throw new Error(t('welcome.errors.saveCaptureFailed'))
        }
      }
      if (isMacDesktop && !remoteAddress && draft.dnsLogs !== undefined && draft.dnsLogs !== app.dnsEnabled) {
        if (!await app.toggleDns(draft.dnsLogs)) throw new Error(t('welcome.errors.saveDnsLogFailed'))
      }
      if (enable && !await app.toggleProxy(true, nextSettings)) throw new Error(t('welcome.errors.enableProxyFailed'))
      leave()
    } catch (reason) {
      setError(typeof reason === 'string' ? reason : reason instanceof Error ? reason.message : t('welcome.errors.finishFailed'))
    } finally {
      setSaving(false)
    }
  }

  useEffect(() => {
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.defaultPrevented || saving || document.querySelector('[role="dialog"]')) return
      if (event.metaKey || event.ctrlKey || event.altKey || event.shiftKey) return
      const active = document.activeElement
      if (
        active instanceof HTMLInputElement ||
        active instanceof HTMLTextAreaElement ||
        (active as HTMLElement)?.isContentEditable
      ) {
        return
      }
      if (event.key === 'Escape') {
        leave()
      }
    }
    window.addEventListener('keydown', onKeyDown)
    return () => window.removeEventListener('keydown', onKeyDown)
  }, [leave, saving])

  const renderStep = (id: WelcomeStepId, stepDraft: WelcomeDraft) => {
    switch (id) {
      case 'appearance':
        return <AppearanceStep />
      case 'capture':
        return (
          <CaptureStep
            value={stepDraft.captureMode ?? actualMode}
            supported={capture?.supported ?? []}
            message={captureError || (capture ? undefined : backend?.captureSettings ? t('welcome.captureLoading') : t('welcome.captureUnsupported'))}
            netfilterStatus={netfilterStatus}
            onNetfilterChange={(next) => {
              setNetfilterStatus(next)
              setError('')
            }}
            onChange={(captureMode) => updateDraft({ captureMode })}
          />
        )
      case 'import':
        return (
          <ImportStep
            selectedMethod={stepDraft.importMethod}
            providerHost={stepDraft.providerHost}
            providerConnected={stepDraft.providerConnected}
            imported={!!stepDraft.imported && stepDraft.imported.method === stepDraft.importMethod}
            nodeRoutingMode={nodeRouting(stepDraft)}
            onSelectMethod={(importMethod) => updateDraft({ importMethod })}
            onChangeProvider={updateDraft}
            onChangeNodeRoutingMode={(nodeRoutingMode) => updateDraft({ nodeRoutingMode })}
            onImported={(method, outbound) => setDraft((current) => ({
              ...current,
              imported: { method, outbound },
              nodeRoutingMode: current.nodeRoutingMode ?? (outbound ? defaultNodeRouting : undefined),
            }))}
          />
        )
      case 'ready':
        return (
          <ReadyStep
            draft={{
              ...stepDraft,
              captureMode: stepDraft.captureMode ?? actualMode,
              nodeRoutingMode: nodeRouting(stepDraft),
              blockStun: stepDraft.blockStun ?? settings.privacy?.blockStun ?? false,
              dnsLogs: stepDraft.dnsLogs ?? app.dnsEnabled,
            }}
            readOnly={readOnly}
            onChangeDraft={updateDraft}
            onJumpToStep={goTo}
          />
        )
    }
  }

  return (
    <div className="flex h-screen w-screen flex-col overflow-hidden bg-background text-foreground font-sans antialiased in-data-vibrancy:bg-background/85">
      {/* Top drag region and native window controls */}
      {isWindowsDesktop && !remoteAddress ? (
        <div data-tauri-drag-region="deep" className="flex h-9 shrink-0 items-center justify-end">
          {!isLast && (
            <Button
              variant="ghost"
              size="xs"
              data-tauri-drag-region="false"
              onClick={leave}
              className="mr-2 text-muted-foreground"
            >
              {t('common:actions.skip')}
            </Button>
          )}
          <WindowControls />
        </div>
      ) : (
        <header
          data-tauri-drag-region="deep"
          className="flex h-12 shrink-0 items-center justify-end px-4 select-none"
        >
          {!isLast && (
            <Button
              variant="ghost"
              size="sm"
              data-tauri-drag-region="false"
              onClick={leave}
              className="text-muted-foreground"
            >
              {t('common:actions.skip')}
            </Button>
          )}
        </header>
      )}

      {/* Centered single-column step stage (bidirectional slide-in/out without relying on ViewTransition) */}
      <main className="relative min-h-0 flex-1 overflow-hidden">
        {nav.leaving && (
          <div
            key={`leaving-${nav.leaving.seq}`}
            aria-hidden="true"
            inert
            onAnimationEnd={(event) => {
              if (event.target !== event.currentTarget) return
              const finishedSeq = nav.leaving?.seq
              setNav((current) =>
                current.leaving?.seq === finishedSeq ? { ...current, leaving: null } : current,
              )
            }}
            className={cn(
              'welcome-step-leaving pointer-events-none absolute inset-0 overflow-y-auto px-6',
              nav.leaving.direction === 'forward'
                ? 'welcome-step-exit-forward'
                : 'welcome-step-exit-back',
            )}
          >
            <div className="mx-auto flex min-h-full w-full max-w-[680px] flex-col justify-center py-6">
              {renderStep(nav.leaving.stepId, nav.leaving.draft)}
            </div>
          </div>
        )}

        <div
          key={`active-${nav.seq}`}
          className={cn(
            'relative h-full overflow-y-auto px-6',
            nav.direction === 'initial' && 'welcome-step-enter-initial',
            nav.direction === 'forward' && 'welcome-step-enter-forward',
            nav.direction === 'back' && 'welcome-step-enter-back',
          )}
        >
          <div className="mx-auto flex min-h-full w-full max-w-[680px] flex-col justify-center py-6">
            {renderStep(nav.stepId, draft)}
          </div>
        </div>
      </main>

      {/* Bottom step indicator dots and navigation actions */}
      <footer className="shrink-0 px-6 pt-3 pb-7">
        {error && <p role="alert" className="mx-auto mb-2 max-w-[680px] text-center text-xs text-destructive">{error}{app.error ? ` ${app.error}` : ''}</p>}
        <fieldset disabled={saving} className="mx-auto grid w-full max-w-[680px] grid-cols-[1fr_auto_1fr] items-center gap-4">
          <div className="flex justify-start">
            {!isFirst && (
              <Button variant="ghost" size="sm" onClick={goBack} className="text-muted-foreground">
                <ArrowLeft data-icon="inline-start" />
                {t('common:actions.back')}
              </Button>
            )}
          </div>

          <nav aria-label={t('welcome.stepsAria')} className="flex items-center justify-center gap-2">
            {welcomeSteps.map((step, index) => {
              const active = index === currentIndex
              const passed = index < currentIndex
              return (
                <button
                  key={step.id}
                  type="button"
                  title={step.label}
                  aria-label={t('welcome.stepButtonAria', { step: index + 1, label: step.label })}
                  aria-current={active ? 'step' : undefined}
                  onClick={() => goTo(step.id)}
                  className="group flex h-5 cursor-pointer items-center justify-center rounded-full px-0.5 outline-none focus-visible:ring-1 focus-visible:ring-brand"
                >
                  <span
                    className={cn(
                      'h-1.5 rounded-full transition-all duration-200',
                      active
                        ? 'w-5 bg-brand'
                        : passed
                          ? 'w-1.5 bg-brand/45 group-hover:bg-brand/75'
                          : 'w-1.5 bg-foreground/20 group-hover:bg-foreground/40',
                    )}
                  />
                </button>
              )
            })}
          </nav>

          <div className="flex items-center justify-end gap-2">
            {isLast ? (
              <>
                {canEnable && (
                  <Button variant="ghost" size="sm" disabled={app.busy || app.dnsBusy} onClick={() => void finish(false)} className="text-muted-foreground">
                    {t('welcome.skipEnable')}
                  </Button>
                )}
                <Button size="sm" disabled={app.busy || app.dnsBusy} onClick={() => void finish(canEnable)}>
                  {saving ? t('common:actions.saving') : canEnable ? t('welcome.enableAndEnter') : t('welcome.enterCage')}
                  <ArrowRight data-icon="inline-end" />
                </Button>
              </>
            ) : (
              <Button
                size="sm"
                disabled={nav.stepId === 'capture' && captureMissingComponent}
                title={nav.stepId === 'capture' && captureMissingComponent ? t('welcome.netfilterNextTooltip') : undefined}
                onClick={goNext}
              >
                {t('common:actions.next')}
                <ArrowRight data-icon="inline-end" />
              </Button>
            )}
          </div>
        </fieldset>
      </footer>
    </div>
  )
}
