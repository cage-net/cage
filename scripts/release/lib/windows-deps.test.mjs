// Test Windows runtime library discovery and classification.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { collectVisualCppRuntime, importedLibraries } from './windows-deps.mjs'

test('includes transitive Visual C++ dependencies with case-insensitive deduplication', () => {
  const imports = {
    'cage.exe': ['VCRUNTIME140.dll', 'KERNEL32.dll'],
    'desktop.exe': ['vcruntime140.DLL', 'MSVCP140.dll'],
    'vcruntime140.dll': ['api-ms-win-crt-runtime-l1-1-0.dll'],
    'msvcp140.dll': ['vcruntime140.dll', 'VCRUNTIME140_1.dll'],
    'vcruntime140_1.dll': ['vcruntime140.dll'],
  }
  const files = ['vcruntime140.dll', 'msvcp140.dll', 'vcruntime140_1.dll']
  assert.deepEqual(collectVisualCppRuntime(['cage.exe', 'desktop.exe'], files, file => imports[file]), files.toSorted())
})

test('missing direct or transitive runtimes stop packaging', () => {
  assert.throws(() => collectVisualCppRuntime(['cage.exe'], [], () => ['VCRUNTIME140.dll']), /Missing redistributable runtime/)
  assert.throws(() => collectVisualCppRuntime(['desktop.exe'], ['msvcp140.dll'], file => file === 'desktop.exe' ? ['msvcp140.dll'] : ['vcruntime140_1.dll']), /vcruntime140_1.dll/)
})

test('failed PE inspection stops packaging instead of treating it as no dependencies', () => {
  assert.throws(() => importedLibraries('nonexistent-dumpbin', 'cage.exe'), /Cannot inspect PE dependencies/)
})
