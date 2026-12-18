// Find Windows runtime libraries required by packaged executables.
import { spawnSync } from 'node:child_process'
import { existsSync, readdirSync } from 'node:fs'
import { basename, join } from 'node:path'

export const isVisualCppRuntime = name => /^(?:vcruntime|msvcp|msvcr|concrt|vccorlib|vcomp|vcamp)\d[^/\\]*\.dll$/i.test(name)

const newestDirectories = directory => readdirSync(directory, { withFileTypes: true })
  .filter(entry => entry.isDirectory() && /^\d+\.\d+/.test(entry.name))
  .map(entry => entry.name).sort((a, b) => b.localeCompare(a, 'en', { numeric: true }))

export function visualCppTools(redistOverride) {
  const vswhere = join(process.env['ProgramFiles(x86)'] ?? 'C:/Program Files (x86)', 'Microsoft Visual Studio/Installer/vswhere.exe')
  const result = spawnSync(vswhere, ['-latest', '-products', '*', '-requires', 'Microsoft.VisualStudio.Component.VC.Tools.x86.x64', '-property', 'installationPath'], { encoding: 'utf8', windowsHide: true })
  const installation = result.stdout?.trim()
  if (result.status !== 0 || !installation) throw new Error('Visual C++ tools not found; install the MSVC x64 build tools')
  const toolsRoot = join(installation, 'VC/Tools/MSVC')
  const dumpbin = process.env.CAGE_DUMPBIN ?? newestDirectories(toolsRoot)
    .map(version => join(toolsRoot, version, 'bin/Hostx64/x64/dumpbin.exe')).find(existsSync)
  const redistRoot = join(installation, 'VC/Redist/MSVC')
  const redist = redistOverride ?? newestDirectories(redistRoot)
    .flatMap(version => {
      const x64 = join(redistRoot, version, 'x64')
      return readdirSync(x64).filter(name => /^Microsoft\.VC\d+\.CRT$/i.test(name)).map(name => join(x64, name))
    })[0]
  if (!dumpbin || !redist) throw new Error('MSVC dumpbin or x64 redistributable CRT directory missing; specify CAGE_VC_REDIST_DIR if needed')
  return { dumpbin, redist }
}

export function importedLibraries(dumpbin, executable) {
  const result = spawnSync(dumpbin, ['/nologo', '/dependents', executable], { encoding: 'utf8', windowsHide: true })
  if (result.status !== 0) {
    const detail = result.error?.message ?? [result.stdout, result.stderr].map(text => text?.trim()).filter(Boolean).join('\n')
    throw new Error(`Cannot inspect PE dependencies: ${executable} (exit ${result.status})${detail ? `\n${detail}` : ''}`)
  }
  // Matches DLL rows in both normal and delay-load imports, independent of UI language.
  return [...result.stdout.matchAll(/^\s+([\w.-]+\.dll)\s*$/gim)].map(match => match[1])
}

export function collectVisualCppRuntime(executables, available, dependencies) {
  const names = new Map(available.map(file => [basename(file).toLowerCase(), file]))
  const needed = new Map()
  const pending = [...executables]
  while (pending.length) {
    const executable = pending.pop()
    for (const name of dependencies(executable).filter(isVisualCppRuntime)) {
      const key = name.toLowerCase()
      if (needed.has(key)) continue
      const file = names.get(key)
      if (!file) throw new Error(`Missing redistributable runtime ${name}, required by ${executable}`)
      needed.set(key, file)
      pending.push(file)
    }
  }
  return [...needed.values()].sort()
}
