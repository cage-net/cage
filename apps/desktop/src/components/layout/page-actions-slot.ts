import { createContext } from 'react'

/** Right-hand actions slot in the page header. */
export const PageActionsSlot = createContext<HTMLElement | null>(null)

/** Left-hand title slot in the page header, rendered by the active page. */
export const PageTitleSlot = createContext<HTMLElement | null>(null)

/** Main content surface container for mounting page-scoped drawers or overlays. */
export const PageSurfaceSlot = createContext<HTMLElement | null>(null)
