import { useCallback } from 'react'
import { useNavigate, useSearch } from '@tanstack/react-router'

/** Binds the current route's `?tab=` search param to controlled tab state; omits the param for the default tab. */
export function useRouteTab<T extends string>(fallback: T): [T, (next: T) => void] {
  const tab = useSearch({
    strict: false,
    select: (search) => (search as { tab?: T }).tab,
  }) as T | undefined
  const navigate = useNavigate()
  const value = tab ?? fallback

  const setTab = useCallback(
    (next: T) => {
      void navigate({
        to: '.',
        search: ((prev: Record<string, unknown>) => ({
          ...prev,
          tab: next === fallback ? undefined : next,
        })) as never,
      })
    },
    [fallback, navigate],
  )

  return [value, setTab]
}
