import { createContext, useContext, useState, type ComponentProps, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { Dialog } from '@base-ui/react/dialog'
import { X } from 'lucide-react'
import { PageSurfaceSlot } from '@/components/layout/page-actions-slot'
import { cn } from '@/lib/utils'

type SheetScope = 'global' | 'page'
const SheetScopeContext = createContext<SheetScope>('global')

/**
 * Callers typically clear data and unmount content on close, which would cut off the exit animation.
 * Retain the last open children while closing and release them once the animation completes.
 */
function Sheet({
  open,
  children,
  scope = 'global',
  modal,
  onOpenChangeComplete,
  ...props
}: Omit<Dialog.Root.Props, 'children'> & { children?: ReactNode; scope?: SheetScope }) {
  const [retained, setRetained] = useState(children)
  if (open && retained !== children) setRetained(children)
  return (
    <SheetScopeContext.Provider value={scope}>
      <Dialog.Root
        open={open}
        modal={modal ?? (scope === 'page' ? false : true)}
        onOpenChangeComplete={(next) => {
          if (!next) setRetained(null)
          onOpenChangeComplete?.(next)
        }}
        {...props}
      >
        {open ? children : retained}
      </Dialog.Root>
    </SheetScopeContext.Provider>
  )
}
const SheetTitle = Dialog.Title
const SheetDescription = Dialog.Description

function SheetContent({
  children,
  className,
  side = 'right',
  size = 'default',
  ...props
}: ComponentProps<typeof Dialog.Popup> & { side?: 'right' | 'bottom'; size?: 'default' | 'wide' }) {
  const { t } = useTranslation('common')
  const scope = useContext(SheetScopeContext)
  const pageSurface = useContext(PageSurfaceSlot)
  const inPage = scope === 'page' && pageSurface !== null

  return (
    <Dialog.Portal container={inPage ? pageSurface : undefined}>
      <Dialog.Backdrop
        className={cn(
          inPage ? 'pointer-events-auto absolute inset-0 z-40 bg-black/30' : 'fixed inset-0 z-50 bg-black/40',
          'transition-opacity duration-200 data-starting-style:opacity-0 data-ending-style:opacity-0',
        )}
      />
      <Dialog.Popup
        className={cn(
          inPage ? 'pointer-events-auto absolute z-40' : 'fixed z-50',
          'flex flex-col border-border bg-background shadow-xl outline-none transition-transform duration-200',
          side === 'bottom'
            ? cn(
                'inset-x-0 bottom-0 rounded-t-2xl border-t data-starting-style:translate-y-full data-ending-style:translate-y-full',
                inPage ? 'max-h-[82%]' : 'max-h-[82vh]',
              )
            : cn(
                'inset-y-0 right-0 w-full border-l data-starting-style:translate-x-full data-ending-style:translate-x-full',
                size === 'wide' ? 'max-w-xl' : 'max-w-lg',
              ),
          className,
        )}
        {...props}
      >
        {children}
        <Dialog.Close
          aria-label={t('actions.close')}
          className="absolute right-4 top-4 rounded-md p-1 text-muted-foreground hover:bg-muted hover:text-foreground focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-brand"
        >
          <X className="size-4" />
        </Dialog.Close>
      </Dialog.Popup>
    </Dialog.Portal>
  )
}

export { Sheet, SheetContent, SheetTitle, SheetDescription }
