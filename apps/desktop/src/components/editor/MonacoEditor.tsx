import { useEffect, useRef } from 'react'
import type { CodeEditorProps } from '@/components/common/CodeEditor'
import { currentEditorTheme, monaco, typescript } from './monaco'

let nextModel = 0

function layoutOptions(lineNumbers: boolean): monaco.editor.IEditorOptions {
  return lineNumbers
    ? {
        lineNumbers: 'on',
        glyphMargin: false,
        folding: true,
        lineDecorationsWidth: 8,
        lineNumbersMinChars: 3,
        overviewRulerLanes: 2,
        overviewRulerBorder: false,
        hideCursorInOverviewRuler: false,
        renderLineHighlight: 'line',
        padding: { top: 12, bottom: 12 },
      }
    : {
        lineNumbers: 'off',
        glyphMargin: false,
        folding: false,
        lineDecorationsWidth: 10,
        lineNumbersMinChars: 0,
        overviewRulerLanes: 0,
        overviewRulerBorder: false,
        hideCursorInOverviewRuler: true,
        renderLineHighlight: 'none',
        padding: { top: 8, bottom: 8 },
      }
}

export default function MonacoEditor({
  value,
  onChange,
  language,
  scriptKind,
  label,
  readOnly,
  lineNumbers = true,
}: CodeEditorProps) {
  const container = useRef<HTMLDivElement>(null)
  const instance = useRef<monaco.editor.IStandaloneCodeEditor | null>(null)
  const change = useRef(onChange)
  const initial = useRef(value)
  change.current = onChange

  useEffect(() => {
    if (!container.current) return
    const id = ++nextModel
    const uri = monaco.Uri.parse(`file:///cage/${language === 'json' ? 'config' : 'script'}-${id}.${language === 'json' ? 'json' : 'js'}`)
    const model = monaco.editor.createModel(initial.current, language, uri)
    const inputDeclaration = scriptKind === 'dns' ? 'declare const query: CageDnsQuery;'
      : scriptKind === 'flowExpression' ? 'declare const flow: CageFlow;' : null
    const inputTypes = inputDeclaration
      ? typescript.javascriptDefaults.addExtraLib(inputDeclaration, `file:///script-input-${id}.d.ts`)
      : null
    const editor = monaco.editor.create(container.current, {
      model,
      ariaLabel: label,
      automaticLayout: true,
      theme: currentEditorTheme(),
      minimap: { enabled: false },
      fontSize: 12,
      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace',
      lineHeight: 20,
      tabSize: 2,
      insertSpaces: true,
      scrollBeyondLastLine: false,
      wordWrap: 'on',
      fixedOverflowWidgets: true,
      useShadowDOM: false,
      readOnly,
      accessibilitySupport: 'auto',
      renderValidationDecorations: 'on',
      ...layoutOptions(lineNumbers),
    })
    instance.current = editor
    let syncing = false
    const changed = editor.onDidChangeModelContent(() => {
      if (!syncing) change.current(model.getValue())
    })
    // External replacements stay undoable and do not emit another user edit.
    const replacement = { set(value: string) {
      syncing = true
      editor.pushUndoStop()
      editor.executeEdits('external', [{ range: model.getFullModelRange(), text: value }])
      editor.pushUndoStop()
      syncing = false
    } }
    replacements.set(editor, replacement)
    const observer = new MutationObserver(() => {
      monaco.editor.setTheme(currentEditorTheme())
    })
    observer.observe(document.documentElement, { attributes: true, attributeFilter: ['class'] })
    return () => {
      observer.disconnect()
      changed.dispose()
      replacements.delete(editor)
      editor.dispose()
      model.dispose()
      inputTypes?.dispose()
      instance.current = null
    }
    // Models belong to an editing session; controlled updates are handled below.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [language, scriptKind])

  useEffect(() => {
    const editor = instance.current
    if (editor && editor.getValue() !== value) replacements.get(editor)?.set(value)
  }, [value])

  useEffect(() => {
    instance.current?.updateOptions({ readOnly, ariaLabel: label, ...layoutOptions(lineNumbers) })
  }, [readOnly, label, lineNumbers])

  return <div ref={container} className="absolute inset-0" />
}

const replacements = new WeakMap<monaco.editor.IStandaloneCodeEditor, { set(value: string): void }>()
