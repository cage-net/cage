import { Server } from 'lucide-react'
import { countryFlagUrl, countryFromCode, normalizeNodeLabel } from '@/lib/countries'

export function CountryFlag({ code, name = '', decorative = false }: { code?: string; name?: string; decorative?: boolean }) {
  const country = countryFromCode(normalizeNodeLabel(name, code).country)
  return country ? (
    <img
      src={countryFlagUrl(country)}
      alt={decorative ? '' : country.name}
      title={decorative ? undefined : country.name}
      width={20}
      height={15}
      className="h-[15px] w-5 shrink-0 rounded-[2px] object-contain ring-1 ring-foreground/10"
    />
  ) : <Server aria-hidden="true" className="size-4 shrink-0 text-muted-foreground" />
}
