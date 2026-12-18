import 'i18next'
import type { LocaleResources } from '@/locales/en'

declare module 'i18next' {
  interface CustomTypeOptions {
    defaultNS: 'common'
    fallbackNS: 'common'
    resources: LocaleResources
  }
}
