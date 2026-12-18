import { invoke, isTauri } from '@tauri-apps/api/core'

export const remoteAddress = typeof window !== 'undefined' && isTauri()
  ? (window as Window & { __CAGE_REMOTE__?: string }).__CAGE_REMOTE__
  : undefined

export const remoteBackends = {
  list: () => invoke<string[]>('remote_list'),
  connect: (address: string, password: string) => invoke<string>('remote_connect', { address, password }),
  open: (address: string | null) => invoke<void>('remote_open', { address }),
  forget: (address: string) => invoke<void>('remote_forget', { address }),
  request: (address: string, method: string, path: string, { body, revision }: { body?: unknown; revision?: number }) =>
    invoke<{ status: number; body: unknown }>('remote_request', { address, method, path, body, revision }),
}
