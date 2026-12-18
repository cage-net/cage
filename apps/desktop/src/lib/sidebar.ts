export interface SidebarCollapseState {
  collapsed: boolean
  autoCollapsedByHttp: boolean
}

/**
 * Handles automatic sidebar collapse and restoration on tab transitions:
 * - Entering HTTP Records auto-collapses the sidebar if it was expanded, marking it as auto-collapsed.
 * - Leaving HTTP Records restores it to expanded if it was auto-collapsed.
 * - If the user had already collapsed it manually, leaving does not expand it.
 */
export function handleSidebarTabTransition(
  prevState: SidebarCollapseState,
  fromTab: string,
  toTab: string,
): SidebarCollapseState {
  if (fromTab === toTab) return prevState

  if (toTab === 'http-records') {
    if (!prevState.collapsed) {
      return { collapsed: true, autoCollapsedByHttp: true }
    }
    return { ...prevState, autoCollapsedByHttp: false }
  }

  if (fromTab === 'http-records') {
    if (prevState.autoCollapsedByHttp) {
      return { collapsed: false, autoCollapsedByHttp: false }
    }
  }

  return prevState
}

/**
 * Called when the user manually toggles the sidebar via button or shortcut.
 * Resets the auto-collapse flag so the user's explicit intent takes precedence.
 */
export function toggleSidebarManually(prevState: SidebarCollapseState): SidebarCollapseState {
  return {
    collapsed: !prevState.collapsed,
    autoCollapsedByHttp: false,
  }
}
