import { i18n } from './i18n'

/** Remote sync storage; reads and writes the full text blob without merging. */
export interface SyncStore {
  resolve(): Promise<string | undefined>
  read(): Promise<string | null>
  write(content: string): Promise<void>
}

export type SyncOptions = { token: string; password: string; gistId?: string }

const OPTIONS_KEY = 'config-sync'

/** Sync credentials and password are stored alongside local settings. */
export function loadSyncOptions(): SyncOptions {
  try {
    const saved = JSON.parse(localStorage.getItem(OPTIONS_KEY) ?? '{}')
    return {
      token: typeof saved.token === 'string' ? saved.token : '',
      password: typeof saved.password === 'string' ? saved.password : '',
      ...(typeof saved.gistId === 'string' ? { gistId: saved.gistId } : {}),
    }
  } catch {
    return { token: '', password: '' }
  }
}

export function saveSyncOptions(options: SyncOptions) {
  localStorage.setItem(OPTIONS_KEY, JSON.stringify(options))
}

const GIST_FILE = 'cage-sync.json'
const API = 'https://api.github.com'

export function syncSetupLink(gistId: string, token?: string) {
  const params = new URLSearchParams({ gist: `https://gist.github.com/${gistId}` })
  if (token) params.set('token', token)
  return `cage://config-sync?${params}`
}

/** GitHub Gist storage. Looks up by filename when no Gist ID is set, and creates a secret Gist on first upload. */
export function gistStore(token: string, gistId: string | undefined, onGistId: (id: string) => void): SyncStore {
  let id = gistId

  const request = async (path: string, init?: RequestInit) => {
    let response: Response
    try {
      response = await fetch(`${API}${path}`, {
        ...init,
        headers: {
          Accept: 'application/vnd.github+json',
          Authorization: `Bearer ${token}`,
          'X-GitHub-Api-Version': '2022-11-28',
          ...(init?.body ? { 'Content-Type': 'application/json' } : {}),
        },
      })
    } catch {
      throw i18n.t('profiles:sync.errors.githubUnreachable')
    }
    if (response.status === 401) throw i18n.t('profiles:sync.errors.tokenInvalid')
    if (response.status === 403) throw i18n.t('profiles:sync.errors.tokenMissingGistScope')
    return response
  }

  const find = async () => {
    for (let page = 1; ; page++) {
      const response = await request(`/gists?per_page=100&page=${page}`)
      if (!response.ok) throw i18n.t('profiles:sync.errors.listGistsFailed', { status: response.status })
      const gists = (await response.json()) as Array<{ id: string; public: boolean; files: Record<string, unknown> }>
      const match = gists.find((gist) => !gist.public && GIST_FILE in gist.files)
      if (match || gists.length < 100) return match?.id
    }
  }

  const resolve = async () => {
    if (!id) {
      id = await find()
      if (id) onGistId(id)
    }
    return id
  }

  return {
    resolve,
    async read() {
      if (!(await resolve())) return null
      const response = await request(`/gists/${id}`)
      if (response.status === 404) return null
      if (!response.ok) throw i18n.t('profiles:sync.errors.readGistFailedStatus', { status: response.status })
      const file = (await response.json()).files?.[GIST_FILE] as { content: string; truncated: boolean; raw_url: string } | undefined
      if (!file) return null
      if (!file.truncated) return file.content
      // Payloads larger than 1 MB are truncated by the API and must be fetched from raw_url.
      const raw = await fetch(file.raw_url).catch(() => null)
      if (!raw?.ok) throw i18n.t('profiles:sync.errors.readGistFailed')
      return raw.text()
    },
    async write(content) {
      const files = { [GIST_FILE]: { content } }
      if (await resolve()) {
        const response = await request(`/gists/${id}`, { method: 'PATCH', body: JSON.stringify({ files }) })
        if (response.ok) return
        if (response.status !== 404) throw i18n.t('profiles:sync.errors.uploadFailedStatus', { status: response.status })
      }
      const response = await request('/gists', {
        method: 'POST',
        body: JSON.stringify({ description: i18n.t('profiles:sync.gistDescription'), public: false, files }),
      })
      if (!response.ok) throw i18n.t('profiles:sync.errors.uploadFailedStatus', { status: response.status })
      id = (await response.json()).id as string
      onGistId(id)
    },
  }
}

const ITERATIONS = 600_000

type Encryption = { kdf: 'PBKDF2-SHA256'; iterations: number; salt: string; iv: string }
type Envelope = { format: 'cage-sync'; version: 1; updatedAt: string } & (
  | { encryption?: undefined; config: unknown }
  | { encryption: Encryption; config: string }
)

function encode(bytes: Uint8Array) {
  let text = ''
  for (let start = 0; start < bytes.length; start += 0x8000) {
    text += String.fromCharCode(...bytes.subarray(start, start + 0x8000))
  }
  return btoa(text)
}
const decode = (text: string) => Uint8Array.from(atob(text), (char) => char.charCodeAt(0))

async function deriveKey(password: string, salt: Uint8Array<ArrayBuffer>, iterations: number) {
  const material = await crypto.subtle.importKey('raw', new TextEncoder().encode(password), 'PBKDF2', false, ['deriveKey'])
  return crypto.subtle.deriveKey(
    { name: 'PBKDF2', hash: 'SHA-256', salt, iterations },
    material,
    { name: 'AES-GCM', length: 256 },
    false,
    ['encrypt', 'decrypt'],
  )
}

/** Packs configuration for upload, encrypting the entire payload when a password is set. */
export async function pack(config: unknown, password: string): Promise<string> {
  const header = { format: 'cage-sync', version: 1, updatedAt: new Date().toISOString() } as const
  if (!password) return JSON.stringify({ ...header, config } satisfies Envelope, null, 2)
  const salt = crypto.getRandomValues(new Uint8Array(16))
  const iv = crypto.getRandomValues(new Uint8Array(12))
  const key = await deriveKey(password, salt, ITERATIONS)
  const cipher = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(JSON.stringify(config)))
  const encryption: Encryption = { kdf: 'PBKDF2-SHA256', iterations: ITERATIONS, salt: encode(salt), iv: encode(iv) }
  return JSON.stringify({ ...header, encryption, config: encode(new Uint8Array(cipher)) } satisfies Envelope, null, 2)
}

/** Unpacks remote sync content and returns the embedded configuration. */
export async function unpack(content: string, password: string): Promise<unknown> {
  let envelope: Envelope
  try {
    envelope = JSON.parse(content)
  } catch {
    throw i18n.t('profiles:sync.errors.notCageConfig')
  }
  if (envelope?.format !== 'cage-sync') throw i18n.t('profiles:sync.errors.notCageConfig')
  if (envelope.version !== 1) throw i18n.t('profiles:sync.errors.newerVersion')
  if (!envelope.encryption) return envelope.config
  if (!password) throw i18n.t('profiles:sync.errors.passwordRequired')
  const { salt, iv, iterations } = envelope.encryption
  try {
    const key = await deriveKey(password, decode(salt), iterations)
    const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: decode(iv) }, key, decode(envelope.config))
    return JSON.parse(new TextDecoder().decode(plain))
  } catch {
    throw i18n.t('profiles:sync.errors.wrongPassword')
  }
}
