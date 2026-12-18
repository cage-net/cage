import { Layers, ListFilter } from 'lucide-react'
import { resourceIcons, type ResourceIconKind } from '@/lib/resource-icons'
import { cn } from '@/lib/utils'

export type { ResourceIconKind }

export function ResourceIcon({ kind, icon, className }: { kind: ResourceIconKind; icon?: string; className?: string }) {
  const Icon = resourceIcons.find((option) => option.id === icon)?.icon ?? (kind === 'group' ? Layers : ListFilter)
  return <Icon aria-hidden="true" className={cn('size-4 shrink-0', className)} />
}
