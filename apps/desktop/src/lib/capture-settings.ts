export type CaptureMode = 'transparent' | 'vpn' | 'tun' | 'systemProxy'

export function activeCaptureMode(backend?: string): CaptureMode | undefined {
  switch (backend) {
    case 'macos-packet': case 'windows-vpn': return 'vpn'
    case 'macos': case 'linux': case 'windows': case 'netfilter': return 'transparent'
    case 'tun': case 'systemProxy': return backend
  }
}

export type ProxyEndpoint = { inbound: string; listen: string; protocol: 'http' }

export type CaptureSettings = {
  mode: CaptureMode | null
  tun: { inbound: string | null; configureRoutes: boolean; routes: string[]; exclude: string[] }
  systemProxy: { target: ProxyEndpoint | null; exclude: string[] }
}

export type CaptureStatus = {
  settings: CaptureSettings
  choices: { tun: string[]; systemProxy: ProxyEndpoint[] }
  supported: CaptureMode[]
}
