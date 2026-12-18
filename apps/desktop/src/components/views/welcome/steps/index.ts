import { i18n } from '@/lib/i18n'
import type { CaptureMode } from '@/lib/capture-settings'
import type { ThemePreference } from '@/lib/theme'
import type { RoutingMode } from '@/types'

export type WelcomeStepId = 'appearance' | 'capture' | 'import' | 'ready'

export type ImportMethodId = 'provider' | 'subscription' | 'uri' | 'file' | 'sync'

export interface WelcomeStepMeta {
  id: WelcomeStepId
  label: string
}

export const WELCOME_STEP_IDS: readonly WelcomeStepId[] = [
  'appearance',
  'capture',
  'import',
  'ready',
] as const

export function getWelcomeSteps(): WelcomeStepMeta[] {
  return WELCOME_STEP_IDS.map((id) => ({
    id,
    label: i18n.t(`settings:welcome.steps.${id}`),
  }))
}

export interface WelcomeDraft {
  captureMode?: CaptureMode
  importMethod: ImportMethodId | null
  providerHost: string
  providerConnected: boolean
  imported?: { method: Exclude<ImportMethodId, 'provider'>; outbound?: string }
  nodeRoutingMode?: RoutingMode
  blockStun?: boolean
  dnsLogs?: boolean
}

export const INITIAL_WELCOME_DRAFT: WelcomeDraft = {
  importMethod: null,
  providerHost: '',
  providerConnected: false,
}

export function getThemeLabel(preference: ThemePreference): string {
  return i18n.t(`settings:appearance.themes.${preference}`)
}

export function getCaptureModeLabel(mode: CaptureMode): string {
  return i18n.t(`settings:capture.modes.${mode}.title`)
}

export function getImportMethodLabel(method: ImportMethodId): string {
  return i18n.t(`settings:welcome.import.methods.${method}`)
}

export function getRoutingModeLabel(mode: RoutingMode): string {
  return i18n.t(`settings:welcome.import.routing.${mode}.label`)
}

export function pickWelcomeStep(value: unknown): WelcomeStepId | undefined {
  if (typeof value !== 'string') return undefined
  return WELCOME_STEP_IDS.includes(value as WelcomeStepId) ? (value as WelcomeStepId) : undefined
}
