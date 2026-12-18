import { ArrowRight, Server, ShieldBan, ShieldCheck } from 'lucide-react'
import { normalizeNodeLabel } from '@/lib/countries'
import type { RouteKind } from '@/types'
import { CountryFlag } from './CountryFlag'

const builtinKinds: Partial<Record<string, RouteKind>> = { PASS: 'pass', DIRECT: 'direct', REJECT: 'blocked' }

export function PolicyIcon({ policy, country, kind }: { policy: string; country?: string; kind?: RouteKind }) {
  const builtin = kind ?? builtinKinds[policy.toUpperCase()]
  const Icon = builtin === 'pass' ? ShieldCheck
    : builtin === 'direct' ? ArrowRight
      : builtin === 'blocked' ? ShieldBan : null

  const region = normalizeNodeLabel(policy, country).country
  if (!Icon && region) return <CountryFlag code={region} decorative />
  const RouteIcon = Icon ?? Server
  return <RouteIcon aria-hidden="true" className="size-3.5 shrink-0" />
}
