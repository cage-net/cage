import { lazy, Suspense } from 'react'
import { useTranslation } from 'react-i18next'
import { cn } from 'cn'

export type CodeEditorProps = {
  value: string
  onChange: (value: string) => void
  language: 'json' | 'javascript'
  scriptKind?: 'flow' | 'flowExpression' | 'dns'
  label: string
  readOnly?: boolean
  lineNumbers?: boolean
  variant?: 'field' | 'plain'
  className?: string
}

const MonacoEditor = lazy(() => import('@/components/editor/MonacoEditor'))

const VARIANT_CLASSES = {
  field: 'rounded-lg border border-input bg-transparent transition-colors focus-within:border-brand dark:bg-input/30',
  plain: '',
}

export function CodeEditor({ variant = 'field', className, ...props }: CodeEditorProps) {
  const { t } = useTranslation('common')
  return (
    <div className={cn('app-monaco relative min-h-0 overflow-hidden', VARIANT_CLASSES[variant], className)}>
      <Suspense fallback={<p role="status" className="px-2.5 py-2 text-xs text-muted-foreground">{t('editor.loading')}</p>}>
        <MonacoEditor {...props} />
      </Suspense>
    </div>
  )
}
