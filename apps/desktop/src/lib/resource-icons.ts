import {
  Bot, BriefcaseBusiness, Cloud, CodeXml, Film, Gamepad2, Globe,
  MessageCircle, Music2, Network, ShieldBan, ShoppingCart, Zap,
} from 'lucide-react'
import { i18n } from './i18n'

export const RESOURCE_ICON_DEFS = [
  { id: 'film', icon: Film },
  { id: 'music-2', icon: Music2 },
  { id: 'gamepad-2', icon: Gamepad2 },
  { id: 'message-circle', icon: MessageCircle },
  { id: 'briefcase-business', icon: BriefcaseBusiness },
  { id: 'code-xml', icon: CodeXml },
  { id: 'cloud', icon: Cloud },
  { id: 'bot', icon: Bot },
  { id: 'shopping-cart', icon: ShoppingCart },
  { id: 'globe', icon: Globe },
  { id: 'network', icon: Network },
  { id: 'zap', icon: Zap },
  { id: 'shield-ban', icon: ShieldBan },
] as const

export type ResourceIconId = (typeof RESOURCE_ICON_DEFS)[number]['id']

export function getResourceIcons() {
  return RESOURCE_ICON_DEFS.map(({ id, icon }) => ({
    id,
    icon,
    label: i18n.t(`common:iconPicker.icons.${id}.label`),
    keywords: i18n.t(`common:iconPicker.icons.${id}.keywords`),
  }))
}

export const resourceIcons = RESOURCE_ICON_DEFS.map(({ id, icon }) => ({ id, icon }))

export type ResourceIconKind = 'group' | 'ruleSet'
