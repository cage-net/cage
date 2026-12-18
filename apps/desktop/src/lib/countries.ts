import data from './country-data.json'
import { activeLocale, i18n, type Locale } from './i18n'

export type Country = { code: string; name: string; englishName: string; zhName?: string }

const zhNames = new Intl.DisplayNames(['zh-CN'], { type: 'region' })
const enNames = new Intl.DisplayNames(['en'], { type: 'region' })
const zhShortNames: Record<string, string> = { HK: '香港', MO: '澳门', TW: '台湾' }
const enShortNames: Record<string, string> = { HK: 'Hong Kong', MO: 'Macao', TW: 'Taiwan' }

type LocaleCache = {
  countries: Country[]
  byCode: Map<string, Country>
  unspecified: Country
  options: Country[]
}

const cache = new Map<Locale, LocaleCache>()

function buildLocaleCache(locale: Locale): LocaleCache {
  const existing = cache.get(locale)
  if (existing) return existing

  const names = locale === 'zh-CN' ? zhNames : enNames
  const shortNames = locale === 'zh-CN' ? zhShortNames : enShortNames

  const countries: Country[] = data
    .map((country) => {
      const zhName = zhShortNames[country.code] ?? zhNames.of(country.code) ?? country.englishName
      const name = shortNames[country.code] ?? names.of(country.code) ?? country.englishName
      return { ...country, name, zhName }
    })
    .sort((a, b) => a.name.localeCompare(b.name, locale))

  const unspecified: Country = {
    code: '',
    name: i18n.t('common:unspecified', { lng: locale, defaultValue: locale === 'zh-CN' ? '未指定' : 'Unspecified' }),
    englishName: '',
    zhName: '未指定',
  }
  const options = [unspecified, ...countries]
  const byCode = new Map(countries.map((country) => [country.code, country]))
  const entry = { countries, byCode, unspecified, options }
  cache.set(locale, entry)
  return entry
}

const byAlias = new Map<string, string>([
  ['uk', 'GB'],
  ['usa', 'US'],
  ['u.s.', 'US'],
  ['u.s.a.', 'US'],
  ['united states', 'US'],
  ['czech republic', 'CZ'],
  ['korea', 'KR'],
  ['republic of korea', 'KR'],
  ['south korea', 'KR'],
  ['north korea', 'KP'],
  ['russia', 'RU'],
  ['russian federation', 'RU'],
  ['taiwan', 'TW'],
  ['taiwan, province of china', 'TW'],
  ['hong kong', 'HK'],
  ['hong kong sar', 'HK'],
  ['macau', 'MO'],
  ['macao', 'MO'],
  ['vietnam', 'VN'],
  ['turkey', 'TR'],
  ['turkiye', 'TR'],
  ['türkiye', 'TR'],
])

for (const country of buildLocaleCache('zh-CN').countries) {
  byAlias.set(country.code.toLowerCase(), country.code)
  byAlias.set(country.englishName.toLowerCase(), country.code)
  if (country.zhName) byAlias.set(country.zhName.toLowerCase(), country.code)
  const en = enNames.of(country.code)
  if (en) byAlias.set(en.toLowerCase(), country.code)
  const enShort = enShortNames[country.code]
  if (enShort) byAlias.set(enShort.toLowerCase(), country.code)
}

export function getCountries(locale: Locale = activeLocale()): Country[] {
  return buildLocaleCache(locale).countries
}

export function getUnspecifiedCountry(locale: Locale = activeLocale()): Country {
  return buildLocaleCache(locale).unspecified
}

export function getCountryOptions(locale: Locale = activeLocale()): Country[] {
  return buildLocaleCache(locale).options
}

export const countryFromCode = (code?: string, locale: Locale = activeLocale()) =>
  buildLocaleCache(locale).byCode.get(code?.trim().toUpperCase() ?? '')

/** Default exports for existing static imports; prefer getCountries / getCountryOptions for dynamic display. */
export const COUNTRIES: Country[] = getCountries('en')
export const UNSPECIFIED_COUNTRY: Country = getUnspecifiedCountry('en')
export const COUNTRY_OPTIONS: Country[] = getCountryOptions('en')

/** Normalizes display only while preserving the original node name and config references. Explicit country takes precedence over flag emojis in the name. */
export function normalizeNodeLabel(
  name: string,
  country?: string,
  locale: Locale = activeLocale(),
): { name: string; country?: string } {
  let flagCountry: Country | undefined
  const label = name.replace(/[\u{1F1E6}-\u{1F1FF}]{2}\uFE0F?/gu, (flag) => {
    const code = Array.from(flag).slice(0, 2)
      .map((letter) => String.fromCharCode(letter.codePointAt(0)! - 0x1F1E6 + 65)).join('')
    const region = countryFromCode(code, locale)
    if (!region) return flag
    flagCountry ??= region
    return ''
  })
  const region = countryFromCode(country, locale) ?? flagCountry
  return {
    name: flagCountry ? label.trim() || region!.name : name,
    country: region?.code,
  }
}

/** Normalizes an ISO region code, English name, or Chinese name into an uppercase two-letter ISO code. */
export function resolveCountryCode(value?: string | null): string | undefined {
  const trimmed = value?.trim()
  if (!trimmed) return undefined
  const direct = countryFromCode(trimmed)
  if (direct) return direct.code
  return byAlias.get(trimmed.toLowerCase())
}

export function countryMatches(country: Country, query: string): boolean {
  const term = query.trim().toLocaleLowerCase()
  return [country.name, country.englishName, country.zhName, country.code]
    .filter((text): text is string => Boolean(text))
    .some((text) => text.toLocaleLowerCase().includes(term))
}

export const countryFlagUrl = (country: Country) => `${import.meta.env.BASE_URL}flags/${country.code.toLowerCase()}.svg`
