import { useEffect, useState } from 'react'
import { useTranslation } from 'react-i18next'
import type { Settings } from '@/types'
import type { QuickConfigProps } from '@/components/views/connections/ConnectionQuickConfig'
import type { ConnectionCondition } from '../lib/connection-config'

/** Adds a rule directly from the context menu: builds the patch, saves it, and shows a result notice; "Custom..." hands off the selected condition to the rule dialog. */
export function useQuickRule(quickConfig: QuickConfigProps) {
  const { t } = useTranslation(['rules', 'common'])
  const [notice, setNotice] = useState<{ message: string; error: boolean } | null>(null)
  const [custom, setCustom] = useState<ConnectionCondition | null>(null)

  useEffect(() => {
    if (!notice) return
    const timer = window.setTimeout(() => setNotice(null), 4000)
    return () => window.clearTimeout(timer)
  }, [notice])

  const apply = (make: () => Partial<Settings>) => {
    let patch: Partial<Settings>
    try {
      patch = make()
    } catch (reason) {
      setNotice({ message: reason instanceof Error ? reason.message : t('quickMenu.invalidConfig'), error: true })
      return
    }
    void quickConfig.onUpdate(patch).then(
      (result) => setNotice(result
        ? { message: result, error: true }
        : { message: t(quickConfig.status?.enabled ? 'quickMenu.addedAndApplied' : 'quickMenu.added'), error: false }),
      (reason) => setNotice({ message: typeof reason === 'string' ? reason : t('common:form.saveFailed'), error: true }),
    )
  }

  return { notice, setNotice, custom, setCustom, apply }
}
