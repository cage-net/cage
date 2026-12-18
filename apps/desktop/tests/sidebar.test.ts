import { expect, test } from 'bun:test'
import { handleSidebarTabTransition, toggleSidebarManually, type SidebarCollapseState } from '../src/lib/sidebar'

test('auto-collapses an expanded sidebar on entering HTTP records and restores expansion on leave', () => {
  const initial: SidebarCollapseState = { collapsed: false, autoCollapsedByHttp: false }

  // 1. Enter HTTP records: auto-collapse
  const intoHttp = handleSidebarTabTransition(initial, 'overview', 'http-records')
  expect(intoHttp.collapsed).toBe(true)
  expect(intoHttp.autoCollapsedByHttp).toBe(true)

  // 2. Leave HTTP records: restore expanded state
  const leaveHttp = handleSidebarTabTransition(intoHttp, 'http-records', 'connections')
  expect(leaveHttp.collapsed).toBe(false)
  expect(leaveHttp.autoCollapsedByHttp).toBe(false)
})

test('does not mark auto-collapsed when already collapsed on entering HTTP records and stays collapsed on leave', () => {
  const initial: SidebarCollapseState = { collapsed: true, autoCollapsedByHttp: false }

  // 1. Enter HTTP records: stay collapsed without marking auto-collapsed
  const intoHttp = handleSidebarTabTransition(initial, 'overview', 'http-records')
  expect(intoHttp.collapsed).toBe(true)
  expect(intoHttp.autoCollapsedByHttp).toBe(false)

  // 2. Leave HTTP records: stay collapsed
  const leaveHttp = handleSidebarTabTransition(intoHttp, 'http-records', 'overview')
  expect(leaveHttp.collapsed).toBe(true)
  expect(leaveHttp.autoCollapsedByHttp).toBe(false)
})

test('does not auto-collapse or override user preference on leave after manually expanding in HTTP records', () => {
  const initial: SidebarCollapseState = { collapsed: false, autoCollapsedByHttp: false }
  const intoHttp = handleSidebarTabTransition(initial, 'overview', 'http-records')
  expect(intoHttp.collapsed).toBe(true)
  expect(intoHttp.autoCollapsedByHttp).toBe(true)

  // User manually expands the sidebar on the HTTP records page
  const manualExpand = toggleSidebarManually(intoHttp)
  expect(manualExpand.collapsed).toBe(false)
  expect(manualExpand.autoCollapsedByHttp).toBe(false)

  // Leave HTTP records page: remain expanded
  const leaveHttp = handleSidebarTabTransition(manualExpand, 'http-records', 'overview')
  expect(leaveHttp.collapsed).toBe(false)
  expect(leaveHttp.autoCollapsedByHttp).toBe(false)
})

test('transitioning within the same tab leaves state unchanged', () => {
  const state: SidebarCollapseState = { collapsed: false, autoCollapsedByHttp: false }
  expect(handleSidebarTabTransition(state, 'overview', 'overview')).toBe(state)
})
