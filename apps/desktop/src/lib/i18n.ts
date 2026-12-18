import i18next from 'i18next'
import { initReactI18next } from 'react-i18next'
import { en, type Namespace } from '@/locales/en'

export type Locale = 'en' | 'zh-CN'
export type LocalePreference = 'system' | Locale

export const SUPPORTED_LOCALES: readonly Locale[] = ['en', 'zh-CN'] as const
export const LOCALE_STORAGE_KEY = 'cage-locale'

export const LOCALE_NATIVE_NAMES: Record<Locale, string> = {
  en: 'English',
  'zh-CN': '简体中文',
}

export const NAMESPACES = Object.keys(en) as Namespace[]

export function parseLocalePreference(value: string | null | undefined): LocalePreference {
  if (!value) return 'system'
  const normalized = value.trim().toLowerCase()
  if (normalized === 'en' || normalized.startsWith('en-')) return 'en'
  if (normalized === 'zh' || normalized.startsWith('zh-')) return 'zh-CN'
  return 'system'
}

export function resolveSystemLocale(languages?: readonly string[]): Locale {
  const candidates = languages?.length
    ? languages
    : typeof navigator !== 'undefined'
      ? (navigator.languages?.length ? navigator.languages : [navigator.language])
      : []

  for (const tag of candidates) {
    if (!tag) continue
    const normalized = tag.toLowerCase()
    if (normalized.startsWith('zh')) return 'zh-CN'
    if (normalized.startsWith('en')) return 'en'
  }
  return 'en'
}

export function resolveLocale(preference: LocalePreference, languages?: readonly string[]): Locale {
  return preference === 'system' ? resolveSystemLocale(languages) : preference
}

export const i18n = i18next.createInstance()

void i18n.use(initReactI18next).init({
  lng: 'en',
  fallbackLng: 'en',
  supportedLngs: [...SUPPORTED_LOCALES],
  ns: NAMESPACES,
  defaultNS: 'common',
  fallbackNS: 'common',
  resources: { en },
  interpolation: { escapeValue: false },
  returnEmptyString: false,
  initAsync: false,
})

const loadedLocales = new Set<Locale>(['en'])
const pendingLoads = new Map<Locale, Promise<void>>()

export async function ensureLocaleLoaded(locale: Locale): Promise<void> {
  if (loadedLocales.has(locale)) return
  let pending = pendingLoads.get(locale)
  if (!pending) {
    pending = (async () => {
      if (locale === 'zh-CN') {
        const { zhCN } = await import('@/locales/zh-CN')
        for (const ns of NAMESPACES) {
          i18n.addResourceBundle('zh-CN', ns, zhCN[ns], true, true)
        }
      }
      loadedLocales.add(locale)
    })().finally(() => {
      pendingLoads.delete(locale)
    })
    pendingLoads.set(locale, pending)
  }
  await pending
}

export function activeLocale(): Locale {
  return i18n.resolvedLanguage === 'zh-CN' || i18n.language === 'zh-CN' ? 'zh-CN' : 'en'
}

export async function setLocale(locale: Locale): Promise<void> {
  await ensureLocaleLoaded(locale)
  if (i18n.language !== locale) {
    await i18n.changeLanguage(locale)
  }
}

export type LocaleSnapshot = {
  preference: LocalePreference
  locale: Locale
}

export function createLocaleStore(target: Window) {
  const listeners = new Set<() => void>()
  const readPreference = (): LocalePreference => {
    try {
      return parseLocalePreference(target.localStorage.getItem(LOCALE_STORAGE_KEY))
    } catch {
      return 'system'
    }
  }
  const systemLanguages = () =>
    target.navigator.languages?.length ? target.navigator.languages : [target.navigator.language]

  let snapshot: LocaleSnapshot = {
    preference: readPreference(),
    locale: 'en',
  }
  snapshot = {
    preference: snapshot.preference,
    locale: resolveLocale(snapshot.preference, systemLanguages()),
  }
  let seq = 0

  const applyDocumentLang = (locale: Locale) => {
    target.document.documentElement.lang = locale
  }

  const notify = () => {
    listeners.forEach((listener) => listener())
  }

  const apply = async (nextPreference: LocalePreference): Promise<Locale> => {
    const token = ++seq
    const nextLocale = resolveLocale(nextPreference, systemLanguages())
    await ensureLocaleLoaded(nextLocale)
    if (token !== seq) return nextLocale
    if (i18n.language !== nextLocale) {
      await i18n.changeLanguage(nextLocale)
    }
    if (token !== seq) return nextLocale
    applyDocumentLang(nextLocale)
    if (snapshot.preference !== nextPreference || snapshot.locale !== nextLocale) {
      snapshot = { preference: nextPreference, locale: nextLocale }
      notify()
    }
    return nextLocale
  }

  const syncFromStorage = (event: StorageEvent) => {
    if (event.storageArea === target.localStorage && (event.key === LOCALE_STORAGE_KEY || event.key === null)) {
      void apply(readPreference())
    }
  }

  const onLanguageChange = () => {
    if (snapshot.preference === 'system') {
      void apply('system')
    }
  }

  applyDocumentLang(snapshot.locale)
  const ready = apply(snapshot.preference).then(() => {})
  target.addEventListener('storage', syncFromStorage)
  target.addEventListener('languagechange', onLanguageChange)

  return {
    ready,
    getSnapshot: () => snapshot,
    subscribe: (listener: () => void) => {
      listeners.add(listener)
      return () => {
        listeners.delete(listener)
      }
    },
    setPreference: async (next: LocalePreference) => {
      try {
        if (next === 'system') target.localStorage.removeItem(LOCALE_STORAGE_KEY)
        else target.localStorage.setItem(LOCALE_STORAGE_KEY, next)
      } catch {
        /* Storage unavailable; still apply for current window. */
      }
      await apply(next)
    },
    syncExternal: async (next: LocalePreference) => {
      try {
        if (next === 'system') target.localStorage.removeItem(LOCALE_STORAGE_KEY)
        else target.localStorage.setItem(LOCALE_STORAGE_KEY, next)
      } catch {
        /* ignored */
      }
      await apply(next)
    },
    dispose: () => {
      target.removeEventListener('storage', syncFromStorage)
      target.removeEventListener('languagechange', onLanguageChange)
      listeners.clear()
    },
  }
}

export function formatBackendMessage(
  code?: string | null,
  params?: Record<string, string> | null,
  fallback = '',
): string {
  if (code && i18n.exists(code, { ns: 'backend' })) {
    return i18n.t(code as never, { ns: 'backend', ...(params ?? {}) }) as unknown as string
  }
  return fallback
}

export default i18n
