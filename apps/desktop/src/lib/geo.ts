import { backend } from './backend'
import { getCountries } from './countries'
import { activeLocale, i18n, type Locale } from './i18n'
import type { Option } from './rules'

/** Available GEOIP values: LAN and all countries/regions. */
export function getCountryRuleOptions(locale: Locale = activeLocale()): Option[] {
  const lanLabel = i18n.t('common:lanWithCode', {
    lng: locale,
    defaultValue: locale === 'zh-CN' ? '\u5c40\u57df\u7f51 (LAN)' : 'LAN',
  })
  return [
    { value: 'LAN', label: lanLabel },
    ...getCountries(locale).map((country) => ({ value: country.code, label: `${country.name} (${country.code})` })),
  ]
}

export const COUNTRY_RULE_OPTIONS: Option[] = getCountryRuleOptions('en')

let siteCategories: Promise<string[]> | null = null

/** Categories from the current GEOSITE database; falls back to empty on read error and retries on the next call. */
export const loadSiteCategories = () =>
  (siteCategories ??= (backend?.geositeCategories() ?? Promise.resolve([])).catch(() => {
    siteCategories = null
    return []
  }))

export function clearSiteCategories() {
  siteCategories = null
}
