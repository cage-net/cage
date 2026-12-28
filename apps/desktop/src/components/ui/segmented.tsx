import { cn } from '@/lib/utils'

type Option<T extends string> = { value: T; label: string }

/** Segmented radio button group for a small set of options. */
function Segmented<T extends string>({
  value,
  options,
  onChange,
  disabled,
  label,
}: {
  value: T
  options: Option<T>[]
  onChange: (value: T) => void
  disabled?: boolean
  label: string
}) {
  return (
    <div
      role="radiogroup"
      aria-label={label}
      className="inline-flex rounded-lg bg-muted p-0.5"
    >
      {options.map((option) => {
        const selected = option.value === value
        return (
          <button
            key={option.value}
            type="button"
            role="radio"
            aria-checked={selected}
            disabled={disabled}
            onClick={() => onChange(option.value)}
            className={cn(
              'h-7 cursor-pointer whitespace-nowrap rounded-md px-3 text-[13px] transition-colors outline-none focus-visible:ring-1 focus-visible:ring-brand disabled:cursor-not-allowed disabled:opacity-50',
              selected
                ? 'bg-card font-medium text-foreground shadow-xs dark:bg-[color-mix(in_oklch,var(--muted),var(--foreground)_12%)]'
                : 'text-muted-foreground hover:text-foreground'
            )}
          >
            {option.label}
          </button>
        )
      })}
    </div>
  )
}

export { Segmented }
