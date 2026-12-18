import type { Backend, ProxySpeedTest } from '@/lib/backend'
import i18n from '@/lib/i18n'
import type { ProxyConfig } from '@/types'

export async function runSpeedTestBatch({ backend, config, names = config.proxies.map((proxy) => proxy.name), stopped, onResult, onError, onActive,
  wait = () => new Promise<void>((resolve) => setTimeout(resolve, 500)),
}: {
  backend: Pick<Backend, 'startProxySpeedTest' | 'proxySpeedTestStatus' | 'stopProxySpeedTest'>
  config: ProxyConfig
  names?: string[]
  stopped: () => boolean
  onResult: (index: number, result: ProxySpeedTest) => void
  onError: (index: number, message: string) => void
  onActive: (id: string | null) => void
  wait?: () => Promise<void>
}): Promise<boolean> {
  for (const [index, name] of names.entries()) {
    if (stopped()) return false
    let result: ProxySpeedTest
    try { result = await backend.startProxySpeedTest(config, name) }
    catch (reason) {
      onError(index, typeof reason === 'string' ? reason : i18n.t('proxies:speedTest.errors.startFailed'))
      continue
    }
    onActive(result.id)
    onResult(index, result)
    let stopSent = false
    try {
      while (result.running) {
        if (stopped() && !stopSent) {
          await backend.stopProxySpeedTest(result.id)
          stopSent = true
        }
        await wait()
        result = await backend.proxySpeedTestStatus(result.id)
        onResult(index, result)
      }
    } catch (reason) {
      await backend.stopProxySpeedTest(result.id).catch(() => {})
      const message = typeof reason === 'string' ? reason : i18n.t('proxies:speedTest.errors.statusFailed')
      onError(index, message)
      throw new Error(message)
    } finally { onActive(null) }
    if (stopped() || result.phase === 'cancelled') return false
  }
  return true
}

/** Rounds up to 1, 1.5, 2, 3, 4, 5, 6, or 8 times a power of 10. */
export function niceMax(value: number) {
  if (!(value > 0)) return 1
  const scale = 10 ** Math.floor(Math.log10(value))
  return ([1, 1.5, 2, 3, 4, 5, 6, 8, 10].find((step) => step * scale >= value) ?? 10) * scale
}

/** Contiguous index runs of successful samples; failures break the polyline. */
export function latencySegments(samples: Array<number | null>) {
  const segments: number[][] = []
  samples.forEach((value, index) => {
    if (value === null) return
    if (index > 0 && samples[index - 1] !== null) segments[segments.length - 1].push(index)
    else segments.push([index])
  })
  return segments
}
