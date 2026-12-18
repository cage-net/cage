import { useEffect, useRef, useState } from 'react'
import { usePageVisible } from './use-page-visible'

export interface PolledQueryOptions<T> {
  /** Serialized query key; stale results are invalidated when it changes to prevent showing mismatched data. */
  queryKey: string
  /** Whether querying is enabled (defaults to true). Automatically pauses when the page is hidden. */
  enabled?: boolean
  /** Polling interval in milliseconds; pass null or 0 to fetch once without polling. Defaults to 5000. */
  intervalMs?: number | null
  /** Manual refresh counter; incrementing triggers an immediate refetch. */
  refresh?: number
  /** Fetch function. */
  fetcher: () => Promise<T>
  /** Fallback error message when the request throws a non-string error. */
  fallbackError: string
  /** Success callback (invoked only if the request was not cancelled and still matches the current queryKey). */
  onSuccess?: (data: T) => void
}

/**
 * Visibility-aware polling hook:
 * - Pauses polling while the page is hidden and resumes immediately when visible again
 * - Isolates stale results and errors whenever queryKey changes
 */
export function usePolledQuery<T>({
  queryKey,
  enabled = true,
  intervalMs = 5000,
  refresh = 0,
  fetcher,
  fallbackError,
  onSuccess,
}: PolledQueryOptions<T>) {
  const visible = usePageVisible()
  const [record, setRecord] = useState<{ key: string; data: T } | null>(null)
  const [problem, setProblem] = useState<{ key: string; message: string } | null>(null)

  const fetcherRef = useRef(fetcher)
  const onSuccessRef = useRef(onSuccess)
  const fallbackErrorRef = useRef(fallbackError)

  useEffect(() => {
    fetcherRef.current = fetcher
    onSuccessRef.current = onSuccess
    fallbackErrorRef.current = fallbackError
  })

  useEffect(() => {
    if (!enabled || !visible) return
    let active = true
    let timer: ReturnType<typeof setTimeout>
    const load = async () => {
      try {
        const data = await fetcherRef.current()
        if (active) {
          setRecord({ key: queryKey, data })
          setProblem(null)
          onSuccessRef.current?.(data)
        }
      } catch (reason) {
        if (active) {
          setProblem({
            key: queryKey,
            message: typeof reason === 'string' ? reason : fallbackErrorRef.current,
          })
        }
      } finally {
        if (active && intervalMs && intervalMs > 0) {
          timer = setTimeout(load, intervalMs)
        }
      }
    }
    void load()
    return () => {
      active = false
      clearTimeout(timer)
    }
  }, [queryKey, enabled, visible, intervalMs, refresh])

  return {
    data: record?.key === queryKey ? record.data : null,
    error: problem?.key === queryKey ? problem.message : '',
  }
}
