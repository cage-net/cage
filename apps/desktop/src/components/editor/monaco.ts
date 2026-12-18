import * as monaco from 'monaco-editor/editor/editor.api.js'
import * as typescript from 'monaco-editor/languages/features/typescript/register.js'
import { jsonDefaults } from 'monaco-editor/languages/features/json/register.js'
import 'monaco-editor/languages/definitions/javascript/register.js'
import 'monaco-editor/editor/browser/coreCommands.js'
import 'monaco-editor/editor/common/services/treeViewsDndService.js'
import 'monaco-editor/editor/contrib/clipboard/browser/clipboard.js'
import 'monaco-editor/editor/contrib/codelens/browser/codeLensCache.js'
import 'monaco-editor/editor/contrib/find/browser/findController.js'
import 'monaco-editor/editor/contrib/contextmenu/browser/contextmenu.js'
import 'monaco-editor/editor/contrib/folding/browser/folding.js'
import 'monaco-editor/editor/contrib/hover/browser/hoverContribution.js'
import 'monaco-editor/editor/contrib/parameterHints/browser/parameterHints.js'
import 'monaco-editor/editor/contrib/suggest/browser/suggestController.js'
import 'monaco-editor/editor/contrib/snippet/browser/snippetController2.js'
import 'monaco-editor/editor/contrib/format/browser/formatActions.js'
import 'monaco-editor/editor/contrib/bracketMatching/browser/bracketMatching.js'
import 'monaco-editor/editor/contrib/comment/browser/comment.js'
import 'monaco-editor/editor/contrib/gotoError/browser/gotoError.js'
import 'monaco-editor/editor/contrib/wordOperations/browser/wordOperations.js'
import 'monaco-editor/editor/contrib/tokenization/browser/tokenization.js'
import EditorWorker from 'monaco-editor/editor/editor.worker.js?worker'
import JsonWorker from 'monaco-editor/languages/features/json/json.worker.js?worker'
import TypeScriptWorker from 'monaco-editor/languages/features/typescript/ts.worker.js?worker'
import scriptTypes from '../../../../../crates/script/cage-script.d.ts?raw'
import { configSchema } from './schema'
import './monaco.css'

export const LIGHT_THEME = 'app-light'
export const DARK_THEME = 'app-dark'

export function currentEditorTheme(): string {
  return document.documentElement.classList.contains('dark') ? DARK_THEME : LIGHT_THEME
}

monaco.editor.defineTheme(LIGHT_THEME, {
  base: 'vs',
  inherit: true,
  rules: [
    { token: '', foreground: '111419' },
  ],
  colors: {
    'editor.background': '#f9fafc',
    'editor.foreground': '#111419',
    'editorCursor.foreground': '#2a80e2',
    'editor.lineHighlightBackground': '#eef0f480',
    'editor.lineHighlightBorder': '#00000000',
    'editor.selectionBackground': '#2a80e226',
    'editor.inactiveSelectionBackground': '#2a80e214',
    'editorLineNumber.foreground': '#6c727b99',
    'editorLineNumber.activeForeground': '#111419',
    'editorGutter.background': '#f9fafc',
    'editorIndentGuide.background1': '#e0e3e8',
    'editorIndentGuide.activeBackground1': '#6c727b66',
    'editorWidget.background': '#ffffff',
    'editorWidget.foreground': '#111419',
    'editorWidget.border': '#e0e3e8',
    'editorSuggestWidget.background': '#ffffff',
    'editorSuggestWidget.border': '#e0e3e8',
    'editorSuggestWidget.foreground': '#111419',
    'editorSuggestWidget.selectedBackground': '#eef0f4',
    'editorSuggestWidget.selectedForeground': '#111419',
    'editorSuggestWidget.highlightForeground': '#2a80e2',
    'editorHoverWidget.background': '#ffffff',
    'editorHoverWidget.border': '#e0e3e8',
    'editorHoverWidget.foreground': '#111419',
    'menu.background': '#ffffff',
    'menu.foreground': '#111419',
    'menu.border': '#e0e3e8',
    'menu.selectionBackground': '#eef0f4',
    'menu.selectionForeground': '#111419',
    'menu.selectionBorder': '#00000000',
    'menu.separatorBackground': '#e0e3e8',
    'list.hoverBackground': '#eef0f4',
    'list.hoverForeground': '#111419',
    focusBorder: '#2a80e2',
    'widget.shadow': '#0000001a',
    'scrollbarSlider.background': '#6c727b33',
    'scrollbarSlider.hoverBackground': '#6c727b59',
    'scrollbarSlider.activeBackground': '#6c727b80',
  },
})

monaco.editor.defineTheme(DARK_THEME, {
  base: 'vs-dark',
  inherit: true,
  rules: [
    { token: '', foreground: 'f0f2f5' },
  ],
  colors: {
    'editor.background': '#1f2227',
    'editor.foreground': '#f0f2f5',
    'editorCursor.foreground': '#4a9cf1',
    'editor.lineHighlightBackground': '#c4cee20d',
    'editor.lineHighlightBorder': '#00000000',
    'editor.selectionBackground': '#4a9cf138',
    'editor.inactiveSelectionBackground': '#4a9cf11c',
    'editorLineNumber.foreground': '#969ba680',
    'editorLineNumber.activeForeground': '#f0f2f5',
    'editorGutter.background': '#1f2227',
    'editorIndentGuide.background1': '#c4cee21a',
    'editorIndentGuide.activeBackground1': '#969ba666',
    'editorWidget.background': '#24262c',
    'editorWidget.foreground': '#f0f2f5',
    'editorWidget.border': '#32353d',
    'editorSuggestWidget.background': '#24262c',
    'editorSuggestWidget.border': '#32353d',
    'editorSuggestWidget.foreground': '#f0f2f5',
    'editorSuggestWidget.selectedBackground': '#2b2e34',
    'editorSuggestWidget.selectedForeground': '#f0f2f5',
    'editorSuggestWidget.highlightForeground': '#4a9cf1',
    'editorHoverWidget.background': '#24262c',
    'editorHoverWidget.border': '#32353d',
    'editorHoverWidget.foreground': '#f0f2f5',
    'menu.background': '#24262c',
    'menu.foreground': '#f0f2f5',
    'menu.border': '#32353d',
    'menu.selectionBackground': '#2b2e34',
    'menu.selectionForeground': '#f0f2f5',
    'menu.selectionBorder': '#00000000',
    'menu.separatorBackground': '#32353d',
    'list.hoverBackground': '#2b2e34',
    'list.hoverForeground': '#f0f2f5',
    focusBorder: '#4a9cf1',
    'widget.shadow': '#00000059',
    'scrollbarSlider.background': '#969ba633',
    'scrollbarSlider.hoverBackground': '#969ba659',
    'scrollbarSlider.activeBackground': '#969ba680',
  },
})

self.MonacoEnvironment = {
  getWorker(_id, label) {
    if (label === 'json') return new JsonWorker()
    if (label === 'typescript' || label === 'javascript') return new TypeScriptWorker()
    return new EditorWorker()
  },
}

const js = typescript.javascriptDefaults
js.setCompilerOptions({
  target: typescript.ScriptTarget.ESNext,
  lib: ['lib.es2023.d.ts'],
  allowJs: true,
  checkJs: true,
  strict: true,
  noEmit: true,
})
js.setDiagnosticsOptions({ noSemanticValidation: false, noSyntaxValidation: false })
js.addExtraLib(scriptTypes, 'file:///cage-script.d.ts')
jsonDefaults.setDiagnosticsOptions({
  validate: true,
  allowComments: false,
  enableSchemaRequest: false,
  schemas: [{ uri: 'cage://schema/config', fileMatch: ['**/config-*.json'], schema: configSchema }],
})

export { monaco, typescript }
