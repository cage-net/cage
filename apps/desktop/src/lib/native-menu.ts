import { isTauri } from '@tauri-apps/api/core'
import { LogicalPosition } from '@tauri-apps/api/dpi'
import { Menu, MenuItem, PredefinedMenuItem, Submenu } from '@tauri-apps/api/menu'

/** Menu entry; when `items` is non-empty, renders a submenu. Falsy entries are ignored for convenient conditional assembly. */
export type MenuEntry =
  | { text: string; action?: () => void; enabled?: boolean; items?: MenuEntries }
  | 'separator'

export type MenuEntries = (MenuEntry | false | null | undefined)[]

/** Native menus are only available in the desktop app; unavailable in the web build. */
export const nativeMenuAvailable = isTauri()

async function build(entries: MenuEntries): Promise<(MenuItem | Submenu | PredefinedMenuItem)[]> {
  // Strip leading, trailing, and consecutive separators.
  const visible: MenuEntry[] = []
  for (const entry of entries) {
    if (!entry || (entry === 'separator' && (visible.length === 0 || visible.at(-1) === 'separator'))) continue
    visible.push(entry)
  }
  if (visible.at(-1) === 'separator') visible.pop()
  return Promise.all(visible.map((entry) => {
    if (entry === 'separator') return PredefinedMenuItem.new({ item: 'Separator' })
    if (entry.items) {
      return build(entry.items).then((items) => Submenu.new({ text: entry.text, enabled: entry.enabled ?? items.length > 0, items }))
    }
    return MenuItem.new({ text: entry.text, enabled: entry.enabled ?? true, action: entry.action })
  }))
}

/** Opens a native popup menu at the given position and resolves once closed. Returns false if unavailable. */
export async function popupMenu(entries: MenuEntries, at?: { x: number; y: number }): Promise<boolean> {
  if (!nativeMenuAvailable) return false
  const menu = await Menu.new({ items: await build(entries) })
  await menu.popup(at && new LogicalPosition(at.x, at.y))
  return true
}
