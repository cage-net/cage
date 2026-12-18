import type { ComponentProps } from 'react'
import { Search } from 'lucide-react'
import { Input } from '@/components/ui/input'
import { cn } from '@/lib/utils'

export interface SearchInputProps extends Omit<ComponentProps<typeof Input>, 'value' | 'onChange'> {
  value: string
  onValueChange: (value: string) => void
  containerClassName?: string
}

/** Input field with a leading search icon. */
export function SearchInput({
  value,
  onValueChange,
  containerClassName,
  className,
  ...props
}: SearchInputProps) {
  return (
    <div className={cn('relative w-56 max-w-full', containerClassName)}>
      <Search className="pointer-events-none absolute left-2.5 top-1/2 size-3.5 -translate-y-1/2 text-muted-foreground" />
      <Input
        {...props}
        value={value}
        onChange={(event) => onValueChange(event.target.value)}
        className={cn('pl-8', className)}
      />
    </div>
  )
}
