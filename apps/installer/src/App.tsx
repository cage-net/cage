import { useEffect, useReducer, useRef, useState } from 'react'
import type { ReactNode } from 'react'
import { invoke, isTauri } from '@tauri-apps/api/core'
import { listen } from '@tauri-apps/api/event'
import { getCurrentWindow } from '@tauri-apps/api/window'
import {
  ArrowDownToLine, ArrowRight, Check, ChevronRight, Folder, Minus,
  Moon, RotateCcw, Settings2, ShieldCheck, Sun, TriangleAlert, X,
} from 'lucide-react'
import appIcon from '../../desktop/src-tauri/icons/128x128.png'
import {
  copyFor, formatNativeMessage, isMessageCode, parseExplicitLocale, resolveInitialLocale,
} from './i18n'
import type { Locale } from './i18n'
import {
  defaultDirectories, initialInstallation, installationReducer, stageFor, validDirectory,
} from './mock'
import type { Installation, Mode, Platform } from './mock'

interface MaintenanceContext {
  preview: boolean
  available: boolean
  version: string
  currentVersion: string | null
  directory: string
  mode: Mode
  autoStart: boolean
  applyImmediately: boolean
  locale?: string
  unavailableCode?: string
  unavailableMessage?: string
}

interface MaintenanceProgress {
  phase: Installation['phase']
  progress: number
  canCancel: boolean
  code?: string
  version?: string
  message: string
}

type WindowErrorState =
  | { kind: 'none' }
  | { kind: 'prepare' | 'control' | 'close' | 'minimize' }
  | { kind: 'native'; code?: string; fallback?: string }

const native = isTauri()
// macOS uses native window controls; other platforms render custom buttons.
const nativeMac = native && /Mac/.test(navigator.userAgent)
const params = new URLSearchParams(location.search)
const hasLangParam = parseExplicitLocale(params.get('lang')) !== null
const initialPlatform: Platform = params.get('platform') === 'macos' || params.get('platform') === 'linux'
  ? params.get('platform') as Platform
  : /Mac/.test(navigator.userAgent) ? 'macos' : /Linux/.test(navigator.userAgent) ? 'linux' : 'windows'

function Dialog({
  title, closeLabel, children, onClose,
}: { title: string; closeLabel: string; children: ReactNode; onClose: () => void }) {
  const ref = useRef<HTMLDialogElement>(null)
  useEffect(() => {
    const dialog = ref.current!
    if (!dialog.open) dialog.showModal()
  }, [])
  return (
    <dialog ref={ref} className="dialog" aria-label={title} onCancel={onClose} onClose={onClose}>
      <div className="dialog-heading">
        <h2>{title}</h2>
        <button className="icon-button" aria-label={closeLabel} onClick={onClose}><X size={16} /></button>
      </div>
      {children}
    </dialog>
  )
}

export default function App() {
  const [locale, setLocale] = useState<Locale>(() => resolveInitialLocale(location.search))
  const [preview, setPreview] = useState(!native)
  const [context, setContext] = useState<MaintenanceContext | null>(null)
  const [mode, setMode] = useState<Mode>(params.get('mode') === 'update' ? 'update' : 'install')
  const [platform, setPlatform] = useState<Platform>(initialPlatform)
  const [scenario, setScenario] = useState(params.get('scenario') === 'error' ? 'error' : 'success')
  const [dark, setDark] = useState(params.get('theme') === 'dark' || (!params.has('theme') && matchMedia('(prefers-color-scheme: dark)').matches))
  const [state, dispatch] = useReducer(installationReducer, initialInstallation)
  const [directory, setDirectory] = useState(defaultDirectories[platform])
  const [draftDirectory, setDraftDirectory] = useState(directory)
  const [shortcut, setShortcut] = useState(true)
  const [autoStart, setAutoStart] = useState(false)
  const [draftShortcut, setDraftShortcut] = useState(shortcut)
  const [draftAutoStart, setDraftAutoStart] = useState(autoStart)
  const [optionsOpen, setOptionsOpen] = useState(false)
  const [cancelOpen, setCancelOpen] = useState(false)
  const [closed, setClosed] = useState(false)
  const [windowError, setWindowError] = useState<WindowErrorState>({ kind: 'none' })
  const rollbackStart = useRef(0)
  const actionRef = useRef<HTMLButtonElement>(null)
  const autoApplied = useRef(false)

  const t = copyFor(locale)
  const busy = state.phase === 'running' || state.phase === 'rolling-back'
  const updating = mode === 'update'
  const removing = mode === 'uninstall'
  const finished = state.phase === 'done' || state.phase === 'restart-required' || state.phase === 'approval-required'
  const stage = stageFor(state.progress)
  const stageLabels = t.stages[mode]
  const titleText = t.windowTitle[mode]

  const windowErrorText = windowError.kind === 'none'
    ? ''
    : windowError.kind === 'native'
      ? formatNativeMessage(t, mode, windowError.code, undefined, windowError.fallback)
      : windowError.kind === 'prepare'
        ? t.windowErrors.prepareFailed[mode]
        : windowError.kind === 'control'
          ? t.windowErrors.controlFailed
          : windowError.kind === 'close'
            ? t.windowErrors.closeFailed
            : t.windowErrors.minimizeFailed

  useEffect(() => {
    if (!native) return
    let disposed = false
    let unlisten: (() => void) | undefined
    function progress(event: MaintenanceProgress) {
      if (disposed) return
      dispatch({
        type: 'native',
        state: {
          phase: event.phase,
          progress: event.progress,
          cancelled: event.phase === 'ready',
          failedOnce: false,
          canCancel: event.canCancel,
          code: event.code,
          version: event.version,
          message: event.message,
        },
      })
    }
    void (async () => {
      const stop = await listen<MaintenanceProgress>('maintenance-progress', (event) => progress(event.payload))
      if (disposed) { stop(); return }
      unlisten = stop
      const current = await invoke<MaintenanceContext>('maintenance_context')
      if (disposed) return
      const desktopLocale = !hasLangParam ? parseExplicitLocale(current.locale) : null
      if (desktopLocale) setLocale(desktopLocale)
      setContext(current); setPreview(current.preview)
      if (!current.preview) {
        setMode(current.mode); setDirectory(current.directory)
        setAutoStart(current.autoStart); setDraftAutoStart(current.autoStart)
        if (current.mode === 'update') setShortcut(false)
        if (!current.available) {
          setWindowError(
            current.unavailableCode
              ? { kind: 'native', code: current.unavailableCode, fallback: current.unavailableMessage }
              : current.unavailableMessage
                ? { kind: 'native', fallback: current.unavailableMessage }
                : { kind: 'native', code: 'missing_payload' },
          )
        }
        const pending = await invoke<MaintenanceProgress | null>('maintenance_progress')
        if (pending) progress(pending)
        if (!disposed && current.available && current.applyImmediately && !pending && !autoApplied.current) {
          autoApplied.current = true
          await invoke('maintenance_start', { directory: current.directory, shortcut: false, autoStart: current.autoStart })
        }
      }
    })().catch(() => { if (!disposed) setWindowError({ kind: 'prepare' }) })
    return () => { disposed = true; unlisten?.() }
  }, [])

  function start() {
    if (preview) { dispatch({ type: 'start' }); return }
    dispatch({
      type: 'native',
      state: { ...initialInstallation, phase: 'running', canCancel: true, message: t.windowErrors.preparingStart[mode] },
    })
    void invoke('maintenance_start', { directory, shortcut, autoStart }).catch((error: unknown) => {
      const raw = typeof error === 'string' ? error : undefined
      dispatch({
        type: 'native',
        state: {
          ...initialInstallation,
          phase: 'error',
          code: isMessageCode(raw) ? raw : undefined,
          message: raw && !isMessageCode(raw) ? raw : t.windowErrors.startFailed[mode],
        },
      })
    })
  }

  useEffect(() => {
    document.documentElement.dataset.theme = dark ? 'dark' : 'light'
    document.documentElement.dataset.native = String(native)
    document.documentElement.dataset.systemControls = String(nativeMac)
  }, [dark])

  useEffect(() => {
    document.documentElement.lang = locale
    document.title = titleText
    if (native) void getCurrentWindow().setTitle(titleText).catch(() => {})
  }, [locale, titleText])

  // Once auto-update finishes, the app has reopened; close the installer window.
  useEffect(() => {
    if (native && context?.applyImmediately && state.phase === 'done') close()
  }, [context, state.phase])

  useEffect(() => {
    if (!preview) return
    if (state.phase !== 'running' && state.phase !== 'rolling-back') return
    if (state.phase === 'running' && cancelOpen) return
    const started = performance.now()
    const startProgress = state.progress
    const phase = state.phase
    const timer = window.setInterval(() => {
      const elapsed = performance.now() - started
      if (phase === 'running') {
        dispatch({ type: 'advance', progress: startProgress + Math.floor(elapsed / 110), fail: scenario === 'error' })
      } else {
        dispatch({ type: 'rollback', progress: Math.round(rollbackStart.current * (1 - elapsed / 1600)) })
      }
    }, 100)
    return () => window.clearInterval(timer)
  }, [state.phase, scenario, cancelOpen, preview])

  // Both preview and native windows intercept close while busy, using the same cancel confirmation flow.
  useEffect(() => {
    if (!native) return
    let disposed = false
    let unlisten: (() => void) | undefined
    void getCurrentWindow().onCloseRequested((event) => {
      if (!busy) return
      event.preventDefault()
      if (state.phase === 'running' && (preview || state.canCancel)) setCancelOpen(true)
    }).then((stop) => {
      if (disposed) stop()
      else unlisten = stop
    }).catch(() => setWindowError({ kind: 'control' }))
    return () => { disposed = true; unlisten?.() }
  }, [busy, state.phase, state.canCancel, preview])

  function reset() {
    dispatch({ type: 'reset' })
    setClosed(false)
    setCancelOpen(false)
    setOptionsOpen(false)
    setWindowError({ kind: 'none' })
  }

  function close() {
    if (state.phase === 'running') { if (preview || state.canCancel) setCancelOpen(true); return }
    if (state.phase === 'rolling-back') return
    if (native) void getCurrentWindow().close().catch(() => setWindowError({ kind: 'close' }))
    else setClosed(true)
  }

  const nativeDescription = !preview ? formatNativeMessage(t, mode, state.code, state.version, state.message) : ''
  const heading = state.phase === 'restart-required'
    ? t.headings.restartRequired[mode]
    : state.phase === 'approval-required'
      ? t.headings.approvalRequired
      : state.phase === 'done'
        ? t.headings.done[mode]
        : state.phase === 'error'
          ? t.headings.error[mode]
          : state.phase === 'rolling-back'
            ? t.headings.rollingBack
            : state.phase === 'running'
              ? t.runningHeadings[mode][stage]
              : t.headings.ready[mode]

  const description = nativeDescription
    || (state.phase === 'done'
      ? t.descriptions.done[mode]
      : state.phase === 'error'
        ? t.descriptions.error
        : state.phase === 'rolling-back'
          ? t.descriptions.rollingBack
          : state.phase === 'running'
            ? t.descriptions.running[mode][stage]
            : state.cancelled
              ? t.descriptions.cancelled[mode]
              : t.descriptions.ready[mode])

  const showOptions = (state.phase === 'ready' || state.phase === 'error') && !removing && (preview || platform !== 'macos')
  const versionText = !preview && context
    ? context.currentVersion ? `${context.currentVersion} → ${context.version}` : t.versionLabel(context.version)
    : updating ? '0.1.0 → 0.2.0' : t.versionLabel('0.1.0')
  const footerText = updating || removing
    ? t.footer.keepSettings
    : finished
      ? t.footer.done
      : t.footer.install
  const directoryValid = validDirectory(draftDirectory, platform)

  return (
    <main className="preview-shell">
      <section className={`installer-window phase-${state.phase}`} aria-label={titleText}>
        <header className="titlebar" data-tauri-drag-region>
          <span className="titlebar-brand" data-tauri-drag-region>
            <img src={appIcon} alt="" /> Cage <span>{t.brandSubtitle[mode]}</span>
          </span>
          {!nativeMac && (
            <div className="window-controls">
              {native && (
                <button
                  aria-label={t.minimizeWindow}
                  className="window-control"
                  onClick={() => {
                    void getCurrentWindow().minimize().catch(() => setWindowError({ kind: 'minimize' }))
                  }}
                >
                  <Minus size={14} />
                </button>
              )}
              <button
                aria-label={t.closeWindow}
                className="window-control close-control"
                disabled={state.phase === 'rolling-back'}
                onClick={close}
              >
                <X size={15} />
              </button>
            </div>
          )}
        </header>

        {closed ? (
          <div className="closed-preview">
            <img src={appIcon} width="56" height="56" alt="Cage" />
            <h1>{t.preview.closedTitle}</h1>
            <p>{t.preview.closedBody}</p>
            <button className="solid-button" onClick={reset}>{t.preview.restart}</button>
          </div>
        ) : (
          <>
            <div className="installer-content">
              <div className="brand">
                <img className="brand-icon" src={appIcon} width="60" height="60" alt="" />
                <h1>Cage</h1>
                <span className="version">
                  {versionText}
                  <span className="version-separator">·</span>
                  {t.platformLabels[platform]}
                </span>
              </div>

              <div className="action-area">
                <div className="action-orbit">
                  <svg
                    className="progress-ring"
                    viewBox="0 0 176 176"
                    role={busy ? 'progressbar' : 'img'}
                    aria-label={busy ? t.progressAria[mode] : t.actionAria[mode]}
                    aria-valuemin={busy ? 0 : undefined}
                    aria-valuemax={busy ? 100 : undefined}
                    aria-valuenow={busy ? state.progress : undefined}
                  >
                    <circle className="ring-track" cx="88" cy="88" r="82" />
                    <circle
                      className="ring-value"
                      cx="88"
                      cy="88"
                      r="82"
                      pathLength="100"
                      strokeDasharray="100"
                      strokeDashoffset={100 - state.progress}
                    />
                  </svg>
                  <button
                    ref={actionRef}
                    className="install-button"
                    disabled={busy || (native && !preview && (!context || !context.available))}
                    aria-label={finished ? t.actions.done : state.phase === 'error' ? t.actions.retry[mode] : t.actions.start[mode]}
                    onClick={() => finished ? close() : start()}
                  >
                    {busy ? (
                      <>
                        <span className="progress-number">{state.progress}<span>%</span></span>
                        <span className="button-caption">
                          {state.phase === 'rolling-back' ? t.actions.rollingBack : t.actions.running[mode]}
                        </span>
                      </>
                    ) : finished ? (
                      <><Check size={34} strokeWidth={1.7} /><span>{t.actions.done}</span></>
                    ) : state.phase === 'error' ? (
                      <><RotateCcw size={28} strokeWidth={1.6} /><span>{t.actions.retry[mode]}</span></>
                    ) : (
                      <>
                        {removing ? <X size={30} strokeWidth={1.6} /> : updating ? <ArrowRight size={30} strokeWidth={1.6} /> : <ArrowDownToLine size={30} strokeWidth={1.6} />}
                        <span>{t.actions.start[mode]}</span>
                      </>
                    )}
                  </button>
                </div>
              </div>

              <div className="status" role="status" aria-live="polite" aria-atomic="true">
                <h2>{state.phase === 'error' && <TriangleAlert size={15} />}{heading}</h2>
                <p>{description}</p>
              </div>

              <div className="steps" aria-label={t.stepsAria[mode]}>
                {stageLabels.map((label, index) => {
                  const complete = state.phase === 'done' || (state.phase === 'running' && index < stage)
                  const active = state.phase === 'running' && index === stage
                  return (
                    <div key={index} className={`step ${complete ? 'complete' : ''} ${active ? 'active' : ''}`} aria-current={active ? 'step' : undefined}>
                      <span className="step-dot">{complete ? <Check size={9} strokeWidth={2.5} /> : null}</span>
                      <span>{label}</span>
                    </div>
                  )
                })}
              </div>

              <div className="installation-details">
                <div className="directory-line"><Folder size={14} /><span title={directory}>{directory}</span></div>
                {showOptions ? (
                  <button
                    className="text-button options-button"
                    onClick={() => {
                      setDraftDirectory(directory); setDraftShortcut(shortcut); setDraftAutoStart(autoStart); setOptionsOpen(true)
                    }}
                  >
                    <Settings2 size={13} />{t.actions.options[mode]}<ChevronRight size={13} />
                  </button>
                ) : state.phase === 'running' ? (
                  (preview || state.canCancel)
                    ? <button className="text-button cancel-button" onClick={() => setCancelOpen(true)}>{t.actions.cancel[mode]}</button>
                    : <span className="details-note">{t.details.finishing}</span>
                ) : state.phase === 'rolling-back' ? (
                  <span className="details-note">{t.details.restoring}</span>
                ) : null}
              </div>
            </div>

            <footer className="installer-footer"><ShieldCheck size={13} /><span>{footerText}</span></footer>
            {windowErrorText && <p className="window-error" role="alert">{windowErrorText}</p>}
          </>
        )}
      </section>

      {!native && (
        <aside className="preview-controls" aria-label={t.preview.aria}>
          <div className="preview-control-row">
            <span className="preview-label"><span />{t.preview.label}</span>
            <div className="mode-switch" aria-label={t.preview.modeAria}>
              {(['install', 'update'] as const).map((value) => (
                <button key={value} disabled={busy} aria-pressed={mode === value} onClick={() => { setMode(value); reset() }}>
                  {value === 'install' ? t.preview.install : t.preview.update}
                </button>
              ))}
            </div>
            <select
              aria-label={t.preview.platformAria}
              value={platform}
              disabled={busy}
              onChange={(event) => {
                const value = event.target.value as Platform
                setPlatform(value); setDirectory(defaultDirectories[value]); reset()
              }}
            >
              <option value="windows">Windows</option>
              <option value="macos">macOS</option>
              <option value="linux">Linux</option>
            </select>
            <select
              aria-label={t.preview.languageAria}
              value={locale}
              onChange={(event) => setLocale(event.target.value as Locale)}
            >
              <option value="en">EN</option>
              <option value="zh-CN">中文</option>
            </select>
            <button className="icon-button" aria-label={dark ? t.preview.switchLight : t.preview.switchDark} onClick={() => setDark(!dark)}>
              {dark ? <Sun size={15} /> : <Moon size={15} />}
            </button>
            <button className="icon-button" aria-label={t.preview.restart} onClick={reset}><RotateCcw size={14} /></button>
          </div>
          <div className="preview-caption">
            <span>{t.preview.caption}</span>
            <label>
              <input
                type="checkbox"
                checked={scenario === 'error'}
                disabled={busy}
                onChange={(event) => { setScenario(event.target.checked ? 'error' : 'success'); reset() }}
              />
              {t.preview.simulateError}
            </label>
          </div>
        </aside>
      )}

      {optionsOpen && (
        <Dialog title={t.options.title[mode]} closeLabel={t.closeDialog} onClose={() => setOptionsOpen(false)}>
          <form onSubmit={(event) => {
            event.preventDefault()
            if (!directoryValid) return
            setDirectory(draftDirectory.trim()); setShortcut(draftShortcut); setAutoStart(draftAutoStart); setOptionsOpen(false)
          }}>
            <label className="field-label" htmlFor="directory">{t.options.locationLabel}</label>
            <input
              autoFocus
              id="directory"
              className="directory-input"
              value={draftDirectory}
              readOnly={updating}
              onChange={(event) => setDraftDirectory(event.target.value)}
              aria-invalid={!directoryValid}
              aria-describedby="directory-help"
            />
            <p id="directory-help" className={`field-help ${directoryValid ? '' : 'invalid'}`}>
              {directoryValid
                ? updating ? t.options.locationHelpUpdate : t.options.locationHelpInstall
                : t.options.locationHelpInvalid}
            </p>
            <div className="option-toggles">
              <label className="option-toggle">
                <span>{t.options.desktopShortcut}</span>
                <input type="checkbox" role="switch" checked={draftShortcut} onChange={(event) => setDraftShortcut(event.target.checked)} />
              </label>
              <label className="option-toggle">
                <span>{t.options.launchAtLogin}</span>
                <input type="checkbox" role="switch" checked={draftAutoStart} onChange={(event) => setDraftAutoStart(event.target.checked)} />
              </label>
            </div>
            <button className="solid-button" type="submit" disabled={!directoryValid}>{t.options.save}</button>
          </form>
        </Dialog>
      )}

      {cancelOpen && (
        <Dialog title={t.cancelDialog.title[mode]} closeLabel={t.closeDialog} onClose={() => setCancelOpen(false)}>
          <p className="dialog-copy">{t.cancelDialog.body}</p>
          <div className="dialog-actions">
            <button
              className="secondary-button"
              onClick={() => {
                if (!preview) {
                  void invoke('maintenance_cancel').catch(() => setWindowError({ kind: 'native', code: 'finishing' }))
                  setCancelOpen(false)
                  return
                }
                rollbackStart.current = state.progress
                dispatch({ type: 'cancel' }); setCancelOpen(false)
              }}
            >
              {t.cancelDialog.confirm[mode]}
            </button>
            <button autoFocus className="solid-button" onClick={() => setCancelOpen(false)}>{t.cancelDialog.keepGoing[mode]}</button>
          </div>
        </Dialog>
      )}
    </main>
  )
}
