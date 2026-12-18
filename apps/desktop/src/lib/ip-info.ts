import { backend } from './backend'
import { dnsName } from './dns-records'

export type IpInfo = { lan: boolean; country: string | null; asn: number | null; organization: string | null; network: string | null }

const IPV4 = /^(?:(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/

/** Checks whether the value is an IP address literal; full IPv6 validation is delegated to the backend. */
export const isIpAddress = (value: string) => IPV4.test(value) || (value.includes(':') && /^[\da-f:.]+$/i.test(value))

export const canLoadIpInfo = () => !!backend?.ipInfo

const cache = new Map<string, Promise<IpInfo | null>>()

export function clearIpInfo() {
  cache.clear()
}

/** Loads IP geolocation/ASN metadata cached by address; returns null on failure and retries on the next call. */
export function loadIpInfo(ip: string): Promise<IpInfo | null> {
  let info = cache.get(ip)
  if (!info) {
    info = (backend?.ipInfo?.(ip) ?? Promise.reject()).catch(() => {
      cache.delete(ip)
      return null
    })
    cache.set(ip, info)
  }
  return info
}

/** Returns domains from DNS records that resolved to this IP, ordered by most recent query; empty if records are unavailable. */
export async function loadIpDomains(ip: string): Promise<string[]> {
  const page = await backend?.dnsRecords({ kind: 'list', query: { search: ip, limit: 100 } }).catch(() => null)
  const names = (page?.items ?? [])
    .filter((record) => record.answers.some((answer) => answer.slice(answer.indexOf(' ') + 1) === ip))
    .map((record) => dnsName(record.name).toLowerCase())
  return [...new Set(names)]
}
