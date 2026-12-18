import { activeLocale, type Locale } from './i18n'

const HOUR_MS = 3_600_000

/** Formats a millisecond duration, returning an em dash when missing. */
export function formatMs(value: number | null | undefined): string {
  return value == null ? '—' : `${Math.round(value)} ms`
}

/** Formats a ratio (0-1) as a percentage with one decimal place, returning an em dash when missing. */
export function formatPercent(value: number | null | undefined): string {
  return value == null ? '—' : `${(value * 100).toFixed(1)}%`
}

/** Formats a byte count using binary units (KiB / MiB / GiB / TiB). */
export function formatBinaryBytes(value: number): string {
  const units = ['B', 'KiB', 'MiB', 'GiB', 'TiB']
  let index = 0
  let current = value
  while (current >= 1024 && index < units.length - 1) {
    current /= 1024
    index++
  }
  return `${current.toFixed(index ? 1 : 0)} ${units[index]}`
}

export function formatNumber(
  value: number,
  options?: Intl.NumberFormatOptions,
  locale: Locale = activeLocale(),
): string {
  return value.toLocaleString(locale, options)
}

export function formatDateTime(
  value: number | Date,
  options?: Intl.DateTimeFormatOptions,
  locale: Locale = activeLocale(),
): string {
  return new Date(value).toLocaleString(locale, options)
}

export function formatDate(
  value: number | Date,
  options?: Intl.DateTimeFormatOptions,
  locale: Locale = activeLocale(),
): string {
  return new Date(value).toLocaleDateString(locale, options)
}

export function formatTime(
  value: number | Date,
  options?: Intl.DateTimeFormatOptions,
  locale: Locale = activeLocale(),
): string {
  return new Date(value).toLocaleTimeString(locale, options)
}

/** Formats a timestamp as month/day hour:minute. */
export function formatShortTime(value: number, locale: Locale = activeLocale()): string {
  return new Date(value).toLocaleString(locale, {
    month: 'numeric',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  })
}

/** Formats a timestamp as month/day hour:minute:second. */
export function formatShortTimeWithSeconds(value: number, locale: Locale = activeLocale()): string {
  return new Date(value).toLocaleString(locale, {
    month: 'numeric',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  })
}

/** Formats a one-hour time range, e.g. `11/22 14:00–15:00`. */
export function formatHourRange(start: number, locale: Locale = activeLocale()): string {
  const startText = formatShortTime(start, locale)
  const endText = new Date(start + HOUR_MS).toLocaleTimeString(locale, {
    hour: '2-digit',
    minute: '2-digit',
    hour12: false,
  })
  return `${startText}–${endText}`
}
