import { useContext, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { PageActionsSlot, PageTitleSlot } from './page-actions-slot'

/** Renders children into the action area of the current page header bar. */
export function PageActions({ children }: { children: ReactNode }) {
  const slot = useContext(PageActionsSlot)
  return slot ? createPortal(children, slot) : null
}

/** Renders children into the title area of the current page header bar. */
export function PageTitle({ children }: { children: ReactNode }) {
  const slot = useContext(PageTitleSlot)
  return slot ? createPortal(children, slot) : null
}
