import { countryCenter } from '@/lib/route-map'
import type { EgressReport } from '@/lib/network-diagnostics'

/** Extracts a mappable country or region code from backend-maintained local direct egress info (IPv4 preferred). */
export function pickEgressCountry(report: EgressReport | null | undefined): string | undefined {
  if (!report || report.mode !== 'local') return undefined
  for (const stack of [report.ipv4, report.ipv6]) {
    if (stack?.status === 'ok' && stack.country && countryCenter(stack.country)) {
      return stack.country.toUpperCase()
    }
  }
  return undefined
}
