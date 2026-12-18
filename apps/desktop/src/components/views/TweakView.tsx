import { useTranslation } from 'react-i18next'
import type { Settings } from '@/types'
import { Button } from '@/components/ui/button'
import { PageActions } from '@/components/layout/PageActions'
import { ConfigForm, Section, NumberField } from '@/components/common/ConfigForm'
import { getTweakSections, setTweakValue, tweakError, tweakValue } from '@/lib/tweak'

type Props = {
  settings: Settings
  busy: boolean
  isProxyRunning: boolean
  onUpdate: (patch: Partial<Settings>) => Promise<string | null>
}

export function TweakView({ settings, busy, isProxyRunning, onUpdate }: Props) {
  const { t } = useTranslation('settings')
  const sections = getTweakSections()

  return (
    <ConfigForm
      saved={{ tweak: settings.tweak }}
      busy={busy}
      isProxyRunning={isProxyRunning}
      onSave={async (draft) => tweakError(draft.tweak) ?? (await onUpdate(draft))}
    >
      {(draft, update, disabled) => (
        <>
          <p className="text-xs text-muted-foreground">{t('tweak.intro')}</p>
          <PageActions>
            <Button
              type="button"
              variant="ghost"
              size="sm"
              disabled={disabled || !draft.tweak}
              onClick={() => update({ tweak: undefined })}
            >
              {t('tweak.resetAll')}
            </Button>
          </PageActions>
          {sections.map((section) => (
            <Section key={section.id} title={section.title}>
              {section.fields.map((field) => (
                <NumberField
                  key={field.key}
                  label={field.label}
                  value={tweakValue(draft.tweak, field)}
                  min={field.min}
                  max={field.max}
                  placeholder={field.placeholder}
                  hint={field.hint}
                  onChange={(value) => update({ tweak: setTweakValue(draft.tweak, field, value) })}
                />
              ))}
            </Section>
          ))}
        </>
      )}
    </ConfigForm>
  )
}
