import { cn } from '@/lib/utils'
import { PageTitle } from './PageActions'

type Option<T extends string> = { value: T; label: string }

/** Page header tabs where the active tab is enlarged as the title. */
export function PageTabs<T extends string>({ label, value, options, onChange, wrap = false }: { label: string; value: T; options: Option<T>[]; onChange: (value: T) => void; wrap?: boolean }) {
  return <PageTitle>
    <div role="tablist" aria-label={label} className={cn("flex items-baseline gap-4", wrap && "flex-wrap gap-y-2")}>
      {options.map((option) => {
        const selected = option.value === value
        return <button key={option.value} type="button" role="tab" aria-selected={selected} onClick={() => onChange(option.value)} className={cn('inline-flex cursor-pointer flex-col whitespace-nowrap rounded-sm outline-none transition-colors focus-visible:ring-1 focus-visible:ring-brand', selected ? 'text-xl font-semibold text-foreground' : 'text-sm text-muted-foreground hover:text-foreground')}>
          {option.label}
          {/* Reserve the enlarged width so sibling tabs do not shift when switching. */}
          <span aria-hidden className="invisible h-0 overflow-hidden text-xl font-semibold">{option.label}</span>
        </button>
      })}
    </div>
  </PageTitle>
}
