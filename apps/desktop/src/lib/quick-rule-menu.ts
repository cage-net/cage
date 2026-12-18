import type { ProxyStatus, Settings } from '@/types'
import { i18n } from './i18n'
import type { MenuEntry } from './native-menu'
import { policyNames } from './proxy-groups'
import { quickRule, rulePatch, type ConnectionCondition } from './connection-config'

const kindLabel = (kind: ConnectionCondition['kind']) => i18n.t(`rules:quickMenu.kinds.${kind}`)

/**
 * "Add Rule" submenu: grouped by condition and match scope so users can add a rule by picking a policy directly;
 * "Custom..." opens the full rule dialog.
 * `apply` accepts a patch-builder callback so callers can uniformly handle errors like "rule already exists".
 */
export function addRuleMenu({ settings, status, conditions, apply, custom }: {
  settings: Settings
  status: ProxyStatus | null
  conditions: ConnectionCondition[]
  apply: (patch: () => Partial<Settings>) => void
  custom: (condition: ConnectionCondition) => void
}): Exclude<MenuEntry, 'separator'> | null {
  if (conditions.length === 0) return null
  const netfilter = status?.backend === 'netfilter'
  const policies = [
    { value: 'DIRECT', label: i18n.t('common:route.direct') },
    { value: 'REJECT', label: i18n.t('common:route.reject') },
    ...policyNames(settings).map((name) => ({ value: name, label: name })),
  ]
  const scopes = conditions.flatMap((condition) => (condition.kind === 'domain'
    ? [
        { condition, suffix: false, text: i18n.t('rules:quickMenu.domainExact', { value: condition.value }) },
        { condition, suffix: true, text: i18n.t('rules:quickMenu.domainSuffix', { value: condition.value }) },
      ]
    : [{ condition, suffix: false, text: i18n.t('rules:quickMenu.conditionItem', { kind: kindLabel(condition.kind), value: condition.value }) }]))
  return {
    text: i18n.t('rules:quickMenu.addRule'),
    items: [
      ...scopes.map(({ condition, suffix, text }): MenuEntry => ({
        text,
        items: policies.flatMap(({ value, label }, index): MenuEntry[] => [
          ...(index === 2 ? ['separator' as const] : []),
          { text: label, action: () => apply(() => rulePatch(settings, quickRule(condition, condition.value, value, suffix), netfilter)) },
        ]),
      })),
      'separator',
      { text: i18n.t('rules:quickMenu.custom'), action: () => custom(conditions[0]) },
    ],
  }
}
