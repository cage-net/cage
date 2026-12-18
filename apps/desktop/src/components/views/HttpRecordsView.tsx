import { useCallback, useEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent, type PointerEvent, type ReactNode } from 'react'
import { useTranslation } from 'react-i18next'
import { ArrowDown, ArrowUp, ChevronDown, Copy, Download, Globe, Inbox, Layers, PanelBottom, PanelLeft, PanelRight, Pause, Pin, Play, Settings2, Trash2, X } from 'lucide-react'
import type { ConnectionSnapshot, ProxyStatus } from '@/types'
import { formatBytes } from '@/types'
import { formatDate, formatTime } from '@/lib/format'
import i18n from '@/lib/i18n'
import { captureCall, captureMocked } from '@/lib/mock/mock-capture'
import { popupMenu } from '@/lib/native-menu'
import { usePageVisible } from '@/hooks/use-page-visible'
import { useColumnWidths, type ColumnSpec } from '@/hooks/use-column-widths'
import { cn } from '@/lib/utils'
import { bodyText, messageContent, captureAddress, captureUrl, curlCommand, downloadCapture, formatBody, formatMessage, getTunnelStateLabel, matchesCapture, noCaptureFilters, queryParams, rawMessage, statusGroup, statusReason, type CaptureFilters, type CaptureMessage, type CaptureRecord, type CaptureRequest, type CaptureStatus, type CaptureTunnel, type TunnelMessage } from '@/lib/tls-capture'
import { AppIcon } from '@/components/common/AppIcon'
import { ColumnResizer } from '@/components/common/ColumnResizer'
import { Copyable } from '@/components/common/Copyable'
import { SearchInput } from '@/components/common/SearchInput'
import { PageActions } from '@/components/layout/PageActions'
import { Button } from '@/components/ui/button'
import { Dialog, DialogContent, DialogDescription, DialogTitle } from '@/components/ui/dialog'
import { DropdownMenu, DropdownMenuContent, DropdownMenuItem, DropdownMenuTrigger } from '@/components/ui/dropdown-menu'
import { Input } from '@/components/ui/input'

type Client = { name: string; path: string; identifier: string }
type Source = { kind: 'all' | 'saved' } | { kind: 'app' | 'host'; value: string }
type Layout = 'bottom' | 'right'
type RequestTab = 'headers' | 'query' | 'body' | 'raw' | 'summary'
type ResponseTab = 'headers' | 'body' | 'raw' | 'tunnel'

const COLUMNS: ColumnSpec[] = [
  { key: 'url', min: 220 },
  { key: 'client', width: 140, min: 88 },
  { key: 'method', width: 76, min: 64 },
  { key: 'status', width: 72, min: 60 },
  { key: 'time', width: 104, min: 88 },
  { key: 'size', width: 84, min: 64 },
]
const COLUMN_KEYS = ['url', 'client', 'method', 'status', 'time', 'size'] as const

function getFilterGroups(): { key: keyof CaptureFilters; options: { value: string; label: string }[] }[] {
  return [
    { key: 'kind', options: [{ value: 'https', label: 'HTTPS' }, { value: 'websocket', label: 'WebSocket' }, { value: 'connect', label: 'CONNECT' }] },
    {
      key: 'content',
      options: (['json', 'form', 'xml', 'js', 'css', 'document', 'media', 'other'] as const).map((value) => ({
        value,
        label: i18n.t(`connections:http.filters.content.${value}`),
      })),
    },
    { key: 'version', options: [{ value: 'h1', label: 'h1' }, { value: 'h2', label: 'h2' }] },
    {
      key: 'status',
      options: [
        { value: '1xx', label: '1xx' },
        { value: '2xx', label: '2xx' },
        { value: '3xx', label: '3xx' },
        { value: '4xx', label: '4xx' },
        { value: '5xx', label: '5xx' },
        { value: 'failed', label: i18n.t('connections:http.filters.statusFailed') },
      ],
    },
  ]
}

const STATUS_TONE: Record<string, string> = {
  '1xx': 'text-chart-2 bg-chart-2/15',
  '2xx': 'text-chart-2 bg-chart-2/15',
  '3xx': 'text-brand bg-brand/15',
  '4xx': 'text-chart-4 bg-chart-4/15',
  '5xx': 'text-destructive bg-destructive/15',
  failed: 'text-destructive bg-destructive/15',
}

const clientKey = (record: CaptureRecord) => `${record.instanceId}/${record.connectionId}`
const timeText = (time: number) => {
  const date = new Date(time)
  return `${formatTime(date, { hour12: false })}.${String(date.getMilliseconds()).padStart(3, '0')}`
}
const sizeText = (record: CaptureRecord) => record.tunnel ? formatBytes(record.tunnel.downloadBytes) : record.response.bodyBytes ? formatBytes(record.response.bodyBytes) : '—'
const statusText = (record: CaptureRecord) => record.status ?? i18n.t(record.error ? 'connections:http.statusFailed' : 'connections:http.statusPending')
const methodText = (record: CaptureRecord) => record.method || 'TLS'

function readStored<T extends string>(key: string, allowed: readonly T[], fallback: T): T {
  try {
    const value = localStorage.getItem(key)
    return allowed.includes(value as T) ? value as T : fallback
  } catch { return fallback }
}
function store(key: string, value: string) {
  try { localStorage.setItem(key, value) } catch { /* Keep in memory for this session if storage is unavailable. */ }
}

/** Split ratio between the two panes, adjusted by dragging the divider and persisted locally. */
function usePaneRatio(key: string, initial: number) {
  const [ratio, setRatio] = useState(() => {
    try {
      const value = Number(localStorage.getItem(key))
      return value >= 0.15 && value <= 0.85 ? value : initial
    } catch { return initial }
  })
  const update = useCallback((value: number, persist: boolean) => {
    const next = Math.min(0.85, Math.max(0.15, value))
    setRatio(next)
    if (persist) store(key, String(next))
  }, [key])
  return [ratio, update] as const
}

function Splitter({ vertical, onRatio }: { vertical: boolean; onRatio: (ratio: number, persist: boolean) => void }) {
  const { t } = useTranslation('connections')
  const measure = (event: PointerEvent<HTMLElement>) => {
    const box = event.currentTarget.parentElement!.getBoundingClientRect()
    return vertical ? (event.clientX - box.left) / box.width : (event.clientY - box.top) / box.height
  }
  return (
    <div
      role="separator"
      aria-orientation={vertical ? 'vertical' : 'horizontal'}
      aria-label={t('http.resizePane')}
      onPointerDown={(event) => { event.preventDefault(); event.currentTarget.setPointerCapture(event.pointerId) }}
      onPointerMove={(event) => { if (event.currentTarget.hasPointerCapture(event.pointerId)) onRatio(measure(event), false) }}
      onPointerUp={(event) => { if (event.currentTarget.hasPointerCapture(event.pointerId)) onRatio(measure(event), true) }}
      className={cn('group/split relative z-10 shrink-0 touch-none select-none bg-border', vertical ? 'w-px cursor-col-resize' : 'h-px cursor-row-resize')}
    >
      <span className={cn('absolute group-hover/split:bg-ring', vertical ? '-inset-x-1 inset-y-0' : '-inset-y-1 inset-x-0')} />
    </div>
  )
}

function Tag({ tone, children }: { tone?: string; children: ReactNode }) {
  return <span className={cn('inline-flex h-5 items-center rounded px-1.5 font-mono text-[11px] font-medium tabular-nums', tone ?? 'bg-muted text-foreground')}>{children}</span>
}
const statusTone = (record: CaptureRecord) => STATUS_TONE[statusGroup(record) ?? ''] ?? 'bg-muted text-muted-foreground'

function StateDot({ record }: { record: CaptureRecord }) {
  const live = record.tunnel ? record.tunnel.state === 'active' || record.tunnel.state === 'opening' : record.status === null && !record.error
  const failed = record.error || record.tunnel?.state === 'failed' || (record.status ?? 0) >= 500
  return <span aria-hidden className={cn('inline-block size-2 shrink-0 rounded-full', failed ? 'bg-destructive' : live ? 'bg-chart-4' : 'bg-chart-2')} />
}

function RailItem({ active, icon, label, count, onClick }: { active: boolean; icon: ReactNode; label: string; count: number; onClick: () => void }) {
  return (
    <button type="button" aria-pressed={active} title={label} onClick={onClick} className={cn('flex h-7 w-full items-center gap-2 rounded-md px-2 text-left text-[13px] outline-none focus-visible:ring-1 focus-visible:ring-brand', active ? 'bg-brand/15' : 'hover:bg-foreground/[0.06]')}>
      {icon}
      <span className="min-w-0 flex-1 truncate">{label}</span>
      <span className="text-[11px] tabular-nums text-muted-foreground">{count}</span>
    </button>
  )
}

function countBy(records: CaptureRecord[], key: (record: CaptureRecord) => string | undefined) {
  const counts = new Map<string, number>()
  for (const record of records) {
    const value = key(record)
    if (value) counts.set(value, (counts.get(value) ?? 0) + 1)
  }
  return [...counts].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
}

function FilterBar({ filters, onChange }: { filters: CaptureFilters; onChange: (filters: CaptureFilters) => void }) {
  const { t } = useTranslation(['connections', 'common'])
  const filterGroups = getFilterGroups()
  const chip = (active: boolean, label: string, onClick: () => void) => (
    <button key={label} type="button" aria-pressed={active} onClick={onClick} className={cn('h-6 shrink-0 rounded px-2 text-xs outline-none focus-visible:ring-1 focus-visible:ring-brand', active ? 'bg-brand/15 font-medium text-brand' : 'text-muted-foreground hover:text-foreground')}>{label}</button>
  )
  return (
    <div role="group" aria-label={t('http.filters.ariaLabel')} className="flex min-w-0 items-center gap-0.5 overflow-x-auto">
      {chip(Object.values(filters).every((value) => value === null), t('common:labels.all'), () => onChange(noCaptureFilters))}
      {filterGroups.map((group) => (
        <div key={group.key} className="flex shrink-0 items-center gap-0.5">
          <span aria-hidden className="mx-1 h-3.5 w-px bg-border" />
          {group.options.map((option) => chip(filters[group.key] === option.value, option.label, () => onChange({ ...filters, [group.key]: filters[group.key] === option.value ? null : option.value })))}
        </div>
      ))}
    </div>
  )
}

function PaneTabs<T extends string>({ title, value, options, onChange }: { title: string; value: T; options: { value: T; label: string }[]; onChange: (value: T) => void }) {
  return (
    <div className="flex h-8 shrink-0 items-center gap-3 border-b border-border px-3">
      <span className="text-[13px] font-semibold">{title}</span>
      <div role="tablist" aria-label={title} className="flex min-w-0 items-center gap-2.5 overflow-x-auto">
        {options.map((option) => (
          <button key={option.value} type="button" role="tab" aria-selected={value === option.value} onClick={() => onChange(option.value)} className={cn('shrink-0 text-xs outline-none focus-visible:underline', value === option.value ? 'font-medium text-brand' : 'text-muted-foreground hover:text-foreground')}>{option.label}</button>
        ))}
      </div>
    </div>
  )
}

function KeyValues({ rows, empty }: { rows: [string, string][]; empty: string }) {
  if (!rows.length) return <p className="p-4 text-xs text-muted-foreground">{empty}</p>
  return (
    <table className="w-full table-fixed border-collapse text-left font-mono text-xs">
      <colgroup><col className="w-[34%]" /><col /></colgroup>
      <tbody>
        {rows.map(([key, value], index) => (
          <tr key={`${key}-${index}`} className="align-top even:bg-foreground/[0.03]">
            <td className="select-text break-all px-3 py-1 text-muted-foreground">{key}</td>
            <td className="px-3 py-1"><Copyable value={value} className="items-start" /></td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

function BodyView({ message }: { message: CaptureMessage }) {
  const { t } = useTranslation('connections')
  const text = bodyText(message)
  const notes = [message.truncated && t('http.body.truncated'), !message.complete && t('http.body.incomplete'), message.previewNote].filter(Boolean).join(t('http.body.noteSeparator'))
  return (
    <div className="flex h-full min-h-0 flex-col">
      <pre className="min-h-0 flex-1 select-text overflow-auto whitespace-pre-wrap break-all p-3 font-mono text-xs">{text ? formatBody(text, message) : <span className="text-muted-foreground">{t('http.body.empty')}</span>}</pre>
      {(message.bodyBytes > 0 || notes) && <p className="shrink-0 border-t border-border px-3 py-1 text-[11px] text-muted-foreground">{formatBytes(message.bodyBytes)}{notes && ` · ${notes}`}</p>}
    </div>
  )
}

function Summary({ rows }: { rows: [string, ReactNode][] }) {
  return (
    <dl className="grid grid-cols-[88px_minmax(0,1fr)] gap-x-3 gap-y-1.5 p-3 text-xs">
      {rows.map(([key, value]) => [<dt key={`${key}-k`} className="text-muted-foreground">{key}</dt>, <dd key={`${key}-v`} className="select-text break-all">{value}</dd>])}
    </dl>
  )
}

function RequestPane({ record, client }: { record: CaptureRecord; client?: Client }) {
  const { t } = useTranslation(['connections', 'common'])
  const [tab, setTab] = useState<RequestTab>('headers')
  const params = queryParams(record.path)
  return (
    <div className="flex h-full min-h-0 min-w-0 flex-col">
      <PaneTabs title={t('http.request.title')} value={tab} onChange={setTab} options={[{ value: 'headers', label: t('http.request.headers') }, { value: 'query', label: params.length ? t('http.request.queryWithCount', { count: params.length }) : t('http.request.query') }, { value: 'body', label: t('http.request.body') }, { value: 'raw', label: t('http.request.raw') }, { value: 'summary', label: t('http.request.summary') }]} />
      <div className="min-h-0 flex-1 overflow-auto">
        {tab === 'headers' && <KeyValues rows={record.request.headers} empty={t('http.request.noHeaders')} />}
        {tab === 'query' && <KeyValues rows={params} empty={t('http.request.noQueryParams')} />}
        {tab === 'body' && <BodyView message={record.request} />}
        {tab === 'raw' && <pre className="select-text whitespace-pre-wrap break-all p-3 font-mono text-xs">{rawMessage(record, 'request')}</pre>}
        {tab === 'summary' && <Summary rows={[
          [t('http.request.url'), captureUrl(record)],
          [t('http.request.protocol'), record.protocol],
          [t('http.request.client'), client?.name || t('common:labels.unknownApp')],
          [t('http.request.startTime'), `${formatDate(record.startedAt)} ${timeText(record.startedAt)}`],
          [t('http.request.requestBody'), formatBytes(record.request.bodyBytes)],
          [t('http.request.responseBody'), formatBytes(record.response.bodyBytes)],
          [t('http.request.savedStatus'), t(record.saved ? 'http.request.saved' : 'http.request.temporary')],
        ]} />}
      </div>
    </div>
  )
}

function WebSocketMessages({ tunnel }: { tunnel: CaptureTunnel }) {
  const { t } = useTranslation(['connections', 'common'])
  const [direction, setDirection] = useState<'all' | 'upload' | 'download'>('all')
  const [control, setControl] = useState(false)
  const [search, setSearch] = useState('')
  const [selected, setSelected] = useState<TunnelMessage | null>(null)
  const [ratio, setRatio] = usePaneRatio('cage-http-websocket', 0.55)
  const query = search.trim().toLowerCase()
  const messages = (tunnel.messages ?? []).filter((message) => {
    if (direction !== 'all' && message.upload !== (direction === 'upload')) return false
    if (!control && (message.kind === 'ping' || message.kind === 'pong')) return false
    return !query || messageContent(message).toLowerCase().includes(query)
  })
  const toggle = (active: boolean, label: string, onClick: () => void) => (
    <button key={label} type="button" aria-pressed={active} onClick={onClick} className={cn('h-5 shrink-0 rounded px-1.5 text-[11px] outline-none focus-visible:ring-1 focus-visible:ring-brand', active ? 'bg-brand/15 font-medium text-brand' : 'text-muted-foreground hover:text-foreground')}>{label}</button>
  )
  const notes = [
    tunnel.droppedMessages ? t('http.ws.dropped', { count: tunnel.droppedMessages }) : '',
    tunnel.messagesIncomplete ? t('http.ws.incomplete') : '',
  ].filter(Boolean).join(t('http.body.noteSeparator'))
  return (
    <div className="flex h-full min-h-0 flex-col">
      <div className="flex h-8 shrink-0 items-center gap-1 border-b border-border px-2">
        {toggle(direction === 'all', t('common:labels.all'), () => setDirection('all'))}
        {toggle(direction === 'upload', t('http.ws.sent'), () => setDirection('upload'))}
        {toggle(direction === 'download', t('http.ws.received'), () => setDirection('download'))}
        <span aria-hidden className="mx-1 h-3 w-px bg-border" />
        {toggle(control, 'Ping/Pong', () => setControl(!control))}
        <Input aria-label={t('http.ws.searchPlaceholder')} value={search} onChange={(event) => setSearch(event.target.value)} placeholder={t('http.ws.searchPlaceholder')} className="ml-auto h-6 w-32 min-w-0 text-xs" />
      </div>
      <div className="flex min-h-0 flex-1 flex-col">
        <div className="min-h-0 overflow-auto" style={selected ? { flex: `0 0 ${ratio * 100}%` } : { flex: 1 }}>
          {messages.map((message, index) => (
            <button key={`${message.at}-${index}`} type="button" aria-pressed={selected?.at === message.at && selected.upload === message.upload} onClick={() => setSelected(message)} className="flex h-6 w-full items-center gap-2 px-2 text-left font-mono text-[11px] outline-none even:bg-foreground/[0.03] hover:bg-foreground/[0.06] aria-pressed:bg-brand/15">
              {message.upload ? <ArrowUp aria-label={t('http.ws.sent')} className="size-3 shrink-0 text-upload" /> : <ArrowDown aria-label={t('http.ws.received')} className="size-3 shrink-0 text-chart-2" />}
              <span className="w-20 shrink-0 tabular-nums text-muted-foreground">{timeText(message.at).slice(0, 12)}</span>
              <span className="w-10 shrink-0 font-sans text-muted-foreground">{t(`http.ws.kinds.${message.kind}`)}</span>
              <span className="min-w-0 flex-1 truncate">{messageContent(message).slice(0, 200) || <span className="text-muted-foreground">{message.note ?? t('http.ws.noContent')}</span>}</span>
              <span className="shrink-0 tabular-nums text-muted-foreground">{formatBytes(message.bytes)}</span>
            </button>
          ))}
          {!messages.length && <p className="p-4 text-xs text-muted-foreground">{t(tunnel.messageCount ? 'http.ws.noMatchingMessages' : 'http.ws.noMessages')}</p>}
        </div>
        {selected && <>
          <Splitter vertical={false} onRatio={setRatio} />
          <div className="flex min-h-0 flex-1 flex-col">
            <pre className="min-h-0 flex-1 select-text overflow-auto whitespace-pre-wrap break-all p-3 font-mono text-xs">{formatMessage(selected) || <span className="text-muted-foreground">{selected.note ?? t('http.ws.noContent')}</span>}</pre>
            <p className="shrink-0 border-t border-border px-3 py-1 text-[11px] text-muted-foreground">{formatBytes(selected.bytes)}{selected.truncated ? t('http.ws.truncatedSuffix') : ''}{selected.note && messageContent(selected) ? ` · ${selected.note}` : ''}</p>
          </div>
        </>}
      </div>
      <p className="flex h-6 shrink-0 items-center gap-3 border-t border-border px-3 text-[11px] tabular-nums text-muted-foreground">
        <span>{getTunnelStateLabel(tunnel.state)}</span>
        <span>↑ {formatBytes(tunnel.uploadBytes)}</span>
        <span>↓ {formatBytes(tunnel.downloadBytes)}</span>
        <span>{t('http.ws.messageCount', { count: tunnel.messageCount ?? 0 })}</span>
        {notes && <span className="min-w-0 truncate">{notes}</span>}
      </p>
    </div>
  )
}

function ResponsePane({ record }: { record: CaptureRecord }) {
  const { t } = useTranslation(['connections', 'common'])
  const [tab, setTab] = useState<ResponseTab>(record.tunnel?.kind === 'websocket' ? 'tunnel' : 'headers')
  const tunnel = record.tunnel
  const active = tab === 'tunnel' && !tunnel ? 'headers' : tab
  const rows = [...record.response.headers, ...record.response.trailers]
  return (
    <div className="flex h-full min-h-0 min-w-0 flex-col">
      <PaneTabs title={t('http.response.title')} value={active} onChange={setTab} options={[{ value: 'headers', label: t('http.response.headers') }, ...(tunnel ? [{ value: 'tunnel' as const, label: tunnel.kind === 'websocket' ? t('http.response.messagesWithCount', { count: tunnel.messageCount ?? 0 }) : 'CONNECT' }] : []), { value: 'body', label: t('http.response.body') }, { value: 'raw', label: t('http.response.raw') }]} />
      <div className="min-h-0 flex-1 overflow-auto">
        {active === 'headers' && <KeyValues rows={rows} empty={record.error ?? t('http.response.noResponse')} />}
        {active === 'tunnel' && tunnel?.kind === 'websocket' && <WebSocketMessages tunnel={tunnel} />}
        {active === 'tunnel' && tunnel?.kind === 'connect' && <>
          <Summary rows={[[t('http.response.status'), getTunnelStateLabel(tunnel.state)], ...(tunnel.target ? [[t('http.response.target'), tunnel.target] as [string, string]] : []), [t('common:direction.upload'), formatBytes(tunnel.uploadBytes)], [t('common:direction.download'), formatBytes(tunnel.downloadBytes)]]} />
          <p className="px-3 text-[11px] text-muted-foreground">{t('http.response.connectNote')}</p>
        </>}
        {active === 'body' && <BodyView message={record.response} />}
        {active === 'raw' && <pre className="select-text whitespace-pre-wrap break-all p-3 font-mono text-xs">{rawMessage(record, 'response')}</pre>}
      </div>
    </div>
  )
}

function Inspector({ record, client, stacked, busy, onSave, onDelete, onExport }: { record: CaptureRecord; client?: Client; stacked: boolean; busy: boolean; onSave: () => void; onDelete: () => void; onExport: (format: 'json' | 'har') => void }) {
  const { t } = useTranslation('connections')
  const [ratio, setRatio] = usePaneRatio(`cage-http-message-${stacked ? 'stacked' : 'split'}`, 0.5)
  const url = captureUrl(record)
  const saveLabel = t(record.saved ? 'http.inspector.saved' : 'http.inspector.saveRecord')
  return (
    <div className="flex h-full min-h-0 min-w-0 flex-col">
      <div className="flex h-9 shrink-0 items-center gap-2 border-b border-border px-3">
        <Tag>{methodText(record)}</Tag>
        <Tag tone={statusTone(record)}>{statusText(record)}{record.status !== null && statusReason(record.status) ? ` ${statusReason(record.status)}` : ''}</Tag>
        <Copyable value={url} truncate className="min-w-0 flex-1 font-mono text-xs" />
        <Button variant="ghost" size="icon-xs" title={saveLabel} aria-label={saveLabel} aria-pressed={record.saved} disabled={busy || record.saved} onClick={onSave}><Pin className={record.saved ? 'fill-current text-brand' : undefined} /></Button>
        {record.method && record.method !== 'CONNECT' && <Button variant="ghost" size="icon-xs" title={t('http.inspector.copyCurl')} aria-label={t('http.inspector.copyCurl')} onClick={() => void navigator.clipboard.writeText(curlCommand(record))}><Copy /></Button>}
        <DropdownMenu>
          <DropdownMenuTrigger render={<Button variant="ghost" size="xs" aria-label={t('http.inspector.exportRecord')}><Download data-icon="inline-start" /><ChevronDown data-icon="inline-end" /></Button>} />
          <DropdownMenuContent align="end">
            <DropdownMenuItem onClick={() => onExport('har')}>{t('http.inspector.exportHar')}</DropdownMenuItem>
            <DropdownMenuItem onClick={() => onExport('json')}>{t('http.inspector.exportJson')}</DropdownMenuItem>
          </DropdownMenuContent>
        </DropdownMenu>
        <Button variant="ghost" size="icon-xs" title={t('http.inspector.deleteRecord')} aria-label={t('http.inspector.deleteRecord')} disabled={busy} onClick={onDelete}><Trash2 /></Button>
      </div>
      {record.error && <p role="alert" className="shrink-0 border-b border-border px-3 py-1 text-xs text-destructive">{record.error}</p>}
      <div className={cn('flex min-h-0 flex-1', stacked ? 'flex-col' : 'flex-row')}>
        <div className="min-h-0 min-w-0" style={{ flex: `0 0 ${ratio * 100}%` }}><RequestPane key={record.id} record={record} client={client} /></div>
        <Splitter vertical={!stacked} onRatio={setRatio} />
        <div className="min-h-0 min-w-0 flex-1"><ResponsePane key={record.id} record={record} /></div>
      </div>
    </div>
  )
}

export function HttpRecordsView({ status, connections, connectionFilter = null, onClearFilter, onManage }: { status: ProxyStatus | null; connections: ConnectionSnapshot; connectionFilter?: string | null; onClearFilter?: () => void; onManage?: () => void }) {
  const { t } = useTranslation(['connections', 'common'])
  const [capture, setCapture] = useState<CaptureStatus | null>(null)
  const [records, setRecords] = useState<CaptureRecord[]>([])
  const [paused, setPaused] = useState<{ records: CaptureRecord[]; time: number } | null>(null)
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [detail, setDetail] = useState<CaptureRecord | null>(null)
  const [search, setSearch] = useState('')
  const [filters, setFilters] = useState<CaptureFilters>(noCaptureFilters)
  const [source, setSource] = useState<Source>({ kind: 'all' })
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [confirmClear, setConfirmClear] = useState(false)
  const [layout, setLayout] = useState<Layout>(() => readStored('cage-http-layout', ['bottom', 'right'], 'bottom'))
  const [rail, setRail] = useState(() => readStored('cage-http-rail', ['shown', 'hidden'], 'shown') === 'shown')
  const [ratio, setRatio] = usePaneRatio(`cage-http-list-${layout}`, 0.5)
  const columns = useColumnWidths('cage-columns-http-records-v1', COLUMNS)
  const generation = useRef(0)
  const visible = usePageVisible()
  const supported = captureMocked || !!status?.capabilities?.includes('mitm')
  const call = useCallback(async <T,>(request: CaptureRequest) => await captureCall!(request) as T, [])

  // Retain client metadata after connections close, as decrypted records typically outlive their connections.
  const [clients, setClients] = useState(() => new Map<string, Client>())
  const [prevConnections, setPrevConnections] = useState(connections)
  if (prevConnections !== connections) {
    setPrevConnections(connections)
    const unseen = [...connections.active, ...connections.closed].filter((conn) => !clients.has(conn.id))
    if (unseen.length) {
      const next = new Map(clients)
      for (const conn of unseen) next.set(conn.id, { name: conn.appName, path: conn.appPath, identifier: conn.appIdentifier })
      setClients(next)
    }
  }
  const clientOf = useCallback((record: CaptureRecord) => clients.get(clientKey(record)) ?? clients.get(String(record.connectionId)), [clients])

  const refresh = useCallback(async () => {
    const observed = generation.current
    const [rows, next] = await Promise.all([call<CaptureRecord[]>({ operation: 'list' }), call<CaptureStatus>({ operation: 'status' })])
    if (observed === generation.current) { setRecords(rows); setCapture(next) }
  }, [call])

  useEffect(() => {
    if (!supported || !visible) return
    let active = true
    let timer: ReturnType<typeof setTimeout>
    const poll = async () => {
      try { await refresh(); if (active) setError('') } catch (e) { if (active) setError(String(e)) }
      if (active) timer = setTimeout(() => void poll(), 1500)
    }
    void poll()
    return () => { active = false; clearTimeout(timer) }
  }, [supported, visible, status?.instanceId, refresh])

  const shown = paused?.records ?? records
  const selectedSummary = shown.find((record) => record.id === selectedId)
  // Reload details when the summary changes so in-flight requests update without reselecting.
  const detailKey = selectedSummary && [selectedSummary.id, selectedSummary.status, selectedSummary.error, selectedSummary.saved, selectedSummary.request.bodyBytes, selectedSummary.response.bodyBytes, selectedSummary.response.complete, selectedSummary.tunnel?.messageCount].join('|')
  useEffect(() => {
    if (!detailKey || !selectedId) return
    let active = true
    call<CaptureRecord>({ operation: 'read', id: selectedId }).then((record) => { if (active) setDetail(record) }).catch((e) => { if (active) setError(String(e)) })
    return () => { active = false }
  }, [detailKey, selectedId, call])
  const inspected = detail?.id === selectedId ? (selectedSummary?.tunnel ? { ...detail!, tunnel: { ...selectedSummary.tunnel, messages: detail!.tunnel?.messages } } : detail) : null

  async function execute(request: CaptureRequest) {
    generation.current++
    setBusy(true); setError(''); setConfirmClear(false)
    try {
      await call(request)
      if (request.operation === 'clear' || request.operation === 'delete') { setSelectedId(null); setDetail(null); setPaused(null) }
      await refresh()
    } catch (e) { setError(String(e)) } finally { setBusy(false) }
  }
  async function exportRecord(id: string, format: 'json' | 'har') {
    try {
      const result = await call<{ content: string; extension: string }>({ operation: 'export', id, format })
      downloadCapture(result.content, `cage-http-${id}.${result.extension}`, 'application/json')
    } catch (e) { setError(String(e)) }
  }

  const scoped = useMemo(() => shown.filter((record) => !connectionFilter || clientKey(record) === connectionFilter || String(record.connectionId) === connectionFilter), [shown, connectionFilter])
  const apps = countBy(scoped, (record) => clientOf(record)?.name)
  const hosts = countBy(scoped, (record) => record.host)
  const savedCount = scoped.filter((record) => record.saved).length
  const filtered = scoped.filter((record) => {
    if (source.kind === 'saved' && !record.saved) return false
    if (source.kind === 'app' && clientOf(record)?.name !== source.value) return false
    if (source.kind === 'host' && record.host !== source.value) return false
    return matchesCapture(record, filters, search)
  })
  const selectedIndex = filtered.findIndex((record) => record.id === selectedId)
  const hasCriteria = !!search.trim() || source.kind !== 'all' || Object.values(filters).some((value) => value !== null)

  function changeLayout(next: Layout) { setLayout(next); store('cage-http-layout', next) }
  function toggleRail() { setRail(!rail); store('cage-http-rail', rail ? 'hidden' : 'shown') }
  function moveSelection(event: KeyboardEvent<HTMLElement>) {
    if (event.key !== 'ArrowDown' && event.key !== 'ArrowUp') return
    event.preventDefault()
    const next = filtered[event.key === 'ArrowDown' ? Math.min(filtered.length - 1, selectedIndex + 1) : Math.max(0, selectedIndex - 1)]
    if (next) setSelectedId(next.id)
  }
  function openMenu(event: MouseEvent, record: CaptureRecord) {
    if (window.getSelection()?.toString()) return
    event.preventDefault()
    setSelectedId(record.id)
    const app = clientOf(record)?.name
    void popupMenu([
      { text: t('http.contextMenu.copyUrl'), action: () => void navigator.clipboard.writeText(captureUrl(record)) },
      'separator',
      { text: t('http.contextMenu.filterByDomain'), action: () => setSource({ kind: 'host', value: record.host }) },
      !!app && { text: t('http.contextMenu.filterByApp'), action: () => setSource({ kind: 'app', value: app }) },
      'separator',
      { text: t('http.contextMenu.saveRecord'), enabled: !record.saved && !busy, action: () => void execute({ operation: 'save', id: record.id }) },
      { text: t('http.contextMenu.deleteRecord'), enabled: !busy, action: () => void execute({ operation: 'delete', id: record.id }) },
    ], { x: event.clientX, y: event.clientY })
  }

  const enabled = capture?.settings.enabled ?? false
  const pauseLabel = t(paused ? 'http.toolbar.resumeUpdates' : 'http.toolbar.pauseUpdates')
  const actions = (
    <PageActions>
      {supported && <span role="status" className="flex items-center gap-1.5 text-xs text-muted-foreground">
        <span aria-hidden className={cn('size-2 rounded-full', enabled ? 'bg-chart-2' : 'bg-muted-foreground/50')} />
        {paused ? t('http.toolbar.pausedAt', { time: formatTime(paused.time, { hour12: false }) }) : t(enabled ? 'http.toolbar.decryptionOn' : 'http.toolbar.decryptionOff')}
      </span>}
      <Button variant="ghost" size="icon-sm" title={pauseLabel} aria-label={pauseLabel} disabled={!supported} onClick={() => setPaused(paused ? null : { records, time: Date.now() })}>{paused ? <Play /> : <Pause />}</Button>
      <Button variant="ghost" size="icon-sm" title={t('http.toolbar.clearRecords')} aria-label={t('http.toolbar.clearRecords')} disabled={busy || !records.length} onClick={() => setConfirmClear(true)}><Trash2 /></Button>
      <span aria-hidden className="mx-1 h-4 w-px bg-border" />
      <Button variant="ghost" size="icon-sm" title={t(rail ? 'http.toolbar.hideRail' : 'http.toolbar.showRail')} aria-label={t('http.toolbar.toggleRail')} aria-pressed={rail} onClick={toggleRail}><PanelLeft /></Button>
      <Button variant="ghost" size="icon-sm" title={t('http.toolbar.layoutBottom')} aria-label={t('http.toolbar.layoutBottom')} aria-pressed={layout === 'bottom'} className={layout === 'bottom' ? 'text-brand' : undefined} onClick={() => changeLayout('bottom')}><PanelBottom /></Button>
      <Button variant="ghost" size="icon-sm" title={t('http.toolbar.layoutRight')} aria-label={t('http.toolbar.layoutRight')} aria-pressed={layout === 'right'} className={layout === 'right' ? 'text-brand' : undefined} onClick={() => changeLayout('right')}><PanelRight /></Button>
      <Button variant="ghost" size="icon-sm" title={t('http.toolbar.decryptionSettings')} aria-label={t('http.toolbar.decryptionSettings')} onClick={onManage}><Settings2 /></Button>
    </PageActions>
  )

  if (!supported) return <>{actions}<p className="py-16 text-center text-[13px] text-muted-foreground">{t(status ? 'http.unsupported.outdated' : 'http.unsupported.disconnected')}</p></>

  const list = (
    <div tabIndex={0} aria-label={t('http.listAria')} onKeyDown={moveSelection} className="h-full overflow-auto outline-none">
      <table style={{ minWidth: columns.minWidth }} className="w-full table-fixed border-collapse text-left text-[13px] [&_td]:overflow-hidden [&_td]:text-ellipsis">
        <colgroup>{COLUMNS.map((column) => <col key={column.key} style={{ width: columns.widths[column.key] }} />)}</colgroup>
        <thead className="sticky top-0 z-10 bg-background text-[11px] text-muted-foreground shadow-[inset_0_-1px_0_var(--border)]">
          <tr>{COLUMN_KEYS.map((key, index) => <th key={key} className="relative px-3 py-1.5 font-medium">{t(`http.columns.${key}`)}{index < COLUMN_KEYS.length - 1 && <ColumnResizer {...columns.resizer(index)} />}</th>)}</tr>
        </thead>
        <tbody>
          {filtered.map((record) => {
            const client = clientOf(record)
            return (
              <tr key={record.id} aria-selected={record.id === selectedId} onClick={() => setSelectedId(record.id)} onContextMenu={(event) => openMenu(event, record)} className="cursor-default even:bg-foreground/[0.03] hover:bg-foreground/[0.06] aria-selected:bg-brand/15 [&>td]:px-3 [&>td]:py-1 [&>td]:leading-5">
                <td>
                  <div className="flex min-w-0 items-center gap-2 font-mono text-xs">
                    <StateDot record={record} />
                    <span className="truncate" title={captureUrl(record)}>{record.method === 'CONNECT' ? captureAddress(record) : captureUrl(record)}</span>
                    {record.saved && <Pin aria-label={t('http.inspector.saved')} className="size-3 shrink-0 fill-current text-brand" />}
                  </div>
                </td>
                <td>
                  <div className="flex min-w-0 items-center gap-1.5">
                    {client ? <AppIcon path={client.path} identifier={client.identifier} name={client.name} className="size-4 shrink-0 rounded-[3px]" /> : null}
                    <span className={cn('truncate text-xs', !client && 'text-muted-foreground')}>{client?.name || '—'}</span>
                  </div>
                </td>
                <td><Tag>{methodText(record)}</Tag></td>
                <td><Tag tone={statusTone(record)}>{statusText(record)}</Tag></td>
                <td className="whitespace-nowrap font-mono text-[11px] tabular-nums text-muted-foreground">{timeText(record.startedAt)}</td>
                <td className="whitespace-nowrap text-xs tabular-nums text-muted-foreground">{sizeText(record)}</td>
              </tr>
            )
          })}
        </tbody>
      </table>
      {!filtered.length && (
        <div className="flex flex-col items-center gap-3 py-16 text-[13px] text-muted-foreground">
          <p>{t(hasCriteria ? 'http.empty.noMatch' : capture && !enabled ? 'http.empty.decryptionOff' : 'http.empty.noRecords')}</p>
          {!hasCriteria && capture && !enabled && <Button size="sm" variant="outline" onClick={onManage}>{t('http.toolbar.decryptionSettings')}</Button>}
        </div>
      )}
    </div>
  )

  return (
    <div className="-mx-6 -mb-6 flex min-h-0 flex-1 flex-col border-t border-border text-[13px]">
      {actions}
      <div className="flex shrink-0 items-center gap-2 border-b border-border px-3 py-1.5">
        <SearchInput
          containerClassName="w-52 shrink-0"
          aria-label={t('http.searchAria')}
          value={search}
          onValueChange={setSearch}
          placeholder={t('http.searchPlaceholder')}
          className="h-7 text-xs"
        />
        <FilterBar filters={filters} onChange={setFilters} />
      </div>
      <div className="flex min-h-0 flex-1">
        {rail && <aside aria-label={t('http.rail.ariaLabel')} className="w-44 shrink-0 space-y-3 overflow-y-auto border-r border-border p-2">
          <div className="space-y-0.5">
            <RailItem active={source.kind === 'all'} icon={<Layers className="size-3.5 text-muted-foreground" />} label={t('common:labels.all')} count={scoped.length} onClick={() => setSource({ kind: 'all' })} />
            <RailItem active={source.kind === 'saved'} icon={<Inbox className="size-3.5 text-muted-foreground" />} label={t('http.rail.saved')} count={savedCount} onClick={() => setSource({ kind: 'saved' })} />
          </div>
          {apps.length > 0 && <div className="space-y-0.5">
            <h3 className="px-2 pb-0.5 text-[11px] text-muted-foreground">{t('http.rail.apps')}</h3>
            {apps.map(([name, count]) => {
              const client = [...clients.values()].find((item) => item.name === name)
              return <RailItem key={name} active={source.kind === 'app' && source.value === name} icon={<AppIcon path={client?.path ?? ''} identifier={client?.identifier ?? ''} name={name} className="size-4 shrink-0 rounded-[3px]" />} label={name} count={count} onClick={() => setSource({ kind: 'app', value: name })} />
            })}
          </div>}
          {hosts.length > 0 && <div className="space-y-0.5">
            <h3 className="px-2 pb-0.5 text-[11px] text-muted-foreground">{t('http.rail.domains')}</h3>
            {hosts.map(([host, count]) => <RailItem key={host} active={source.kind === 'host' && source.value === host} icon={<Globe className="size-3.5 text-muted-foreground" />} label={host} count={count} onClick={() => setSource({ kind: 'host', value: host })} />)}
          </div>}
        </aside>}
        <div className={cn('flex min-h-0 min-w-0 flex-1', layout === 'bottom' ? 'flex-col' : 'flex-row')}>
          {inspected ? <>
            <div className="min-h-0 min-w-0" style={{ flex: `0 0 ${ratio * 100}%` }}>{list}</div>
            <Splitter vertical={layout === 'right'} onRatio={setRatio} />
            <div className="min-h-0 min-w-0 flex-1">
              <Inspector record={inspected} client={clientOf(inspected)} stacked={layout === 'right'} busy={busy} onSave={() => void execute({ operation: 'save', id: inspected.id })} onDelete={() => void execute({ operation: 'delete', id: inspected.id })} onExport={(format) => void exportRecord(inspected.id, format)} />
            </div>
          </> : <div className="min-h-0 min-w-0 flex-1">{list}</div>}
        </div>
      </div>
      <footer className="flex h-7 shrink-0 items-center gap-3 border-t border-border px-3 text-[11px] text-muted-foreground">
        {connectionFilter && <button type="button" onClick={onClearFilter} className="flex items-center gap-1 rounded bg-brand/15 px-1.5 text-brand">{t('http.footer.currentConnection')}<X className="size-3" /></button>}
        <span className="tabular-nums">{selectedIndex >= 0 ? t('http.footer.selected', { index: selectedIndex + 1, total: filtered.length }) : t('http.footer.recordCount', { count: filtered.length })}</span>
        {error ? <span role="alert" className="min-w-0 truncate text-destructive">{error}</span> : <span className="ml-auto tabular-nums">{capture ? t('http.footer.decryptedConnections', { count: capture.activeConnections }) : ''}</span>}
      </footer>
      <Dialog open={confirmClear} onOpenChange={setConfirmClear}>
        <DialogContent>
          <DialogTitle className="font-semibold">{t('http.clearDialog.title')}</DialogTitle>
          <DialogDescription className="mt-3 text-sm leading-relaxed text-muted-foreground">{t('http.clearDialog.description')}</DialogDescription>
          <div className="mt-5 flex justify-end gap-2">
            <Button variant="ghost" onClick={() => setConfirmClear(false)}>{t('common:actions.cancel')}</Button>
            <Button disabled={busy} onClick={() => void execute({ operation: 'clear' })}>{t('common:actions.confirm')}</Button>
          </div>
        </DialogContent>
      </Dialog>
    </div>
  )
}
