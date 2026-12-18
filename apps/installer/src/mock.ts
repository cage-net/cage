export type Mode = 'install' | 'update' | 'uninstall'
export type Platform = 'windows' | 'macos' | 'linux'
export type Phase = 'ready' | 'running' | 'rolling-back' | 'error' | 'done' | 'restart-required' | 'approval-required'

export interface Installation {
  phase: Phase
  progress: number
  cancelled: boolean
  failedOnce: boolean
  canCancel?: boolean
  code?: string
  version?: string
  message?: string
}

export type Action =
  | { type: 'native'; state: Installation }
  | { type: 'start' }
  | { type: 'advance'; progress: number; fail: boolean }
  | { type: 'cancel' }
  | { type: 'rollback'; progress: number }
  | { type: 'reset' }

export const initialInstallation: Installation = {
  phase: 'ready', progress: 0, cancelled: false, failedOnce: false,
}

// Drives UI preview only; does not touch the filesystem, system services, or installer APIs.
export function installationReducer(state: Installation, action: Action): Installation {
  switch (action.type) {
    case 'native':
      return action.state
    case 'start':
      return state.phase === 'ready' || state.phase === 'error'
        ? { ...state, phase: 'running', progress: 0, cancelled: false }
        : state
    case 'advance':
      if (state.phase !== 'running') return state
      if (action.fail && !state.failedOnce && action.progress >= 62) {
        return { ...state, phase: 'error', progress: 62, failedOnce: true }
      }
      return { ...state, progress: Math.min(100, action.progress), phase: action.progress >= 100 ? 'done' : 'running' }
    case 'cancel':
      return state.phase === 'running' ? { ...state, phase: 'rolling-back' } : state
    case 'rollback':
      if (state.phase !== 'rolling-back') return state
      return action.progress <= 0
        ? { ...state, phase: 'ready', progress: 0, cancelled: true }
        : { ...state, progress: action.progress }
    case 'reset':
      return initialInstallation
  }
}

export function stageFor(progress: number) {
  return progress < 16 ? 0 : progress < 86 ? 1 : 2
}

export const defaultDirectories: Record<Platform, string> = {
  windows: 'C:\\Program Files\\Cage',
  macos: '/Applications/Cage.app',
  linux: '/opt/cage',
}

export function validDirectory(directory: string, platform: Platform) {
  const path = directory.trim()
  return platform === 'windows'
    ? /^[a-z]:\\[^\u0000-\u001f<>:"|?*]+$/i.test(path) && !path.split('\\').includes('..')
    : path.startsWith('/') && path.length > 1 && !/[\u0000-\u001f]/.test(path) && !path.split('/').includes('..')
}
