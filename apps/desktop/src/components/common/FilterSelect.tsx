import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { cn } from '@/lib/utils'

interface FilterSelectProps {
  label: string
  value: string
  options: { value: string; label: string }[]
  onChange: (value: string) => void
  className?: string
}

/** Filter dropdown for toolbars. */
export function FilterSelect({ label, value, options, onChange, className }: FilterSelectProps) {
  return (
    <Select value={value} items={options} onValueChange={(next) => { if (next !== null) onChange(next) }}>
      <SelectTrigger size="sm" aria-label={label} className={cn('max-w-48', className)}><SelectValue /></SelectTrigger>
      <SelectContent>{options.map((option) => <SelectItem key={option.value} value={option.value}>{option.label}</SelectItem>)}</SelectContent>
    </Select>
  )
}
