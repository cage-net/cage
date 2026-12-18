import { useEffect, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { LoaderCircle, ScanSearch } from 'lucide-react'
import { backend } from '@/lib/backend'
import { ruleLines, type RuleDetectionInput, type RuleDetectionResult, type Settings } from '@/types'
import { mapRuleDetection, ruleEntries } from '@/lib/rules'
import { Button } from '@/components/ui/button'
import { Input } from '@/components/ui/input'
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from '@/components/ui/select'
import { Sheet, SheetContent, SheetDescription, SheetTitle } from '@/components/ui/sheet'

const initial = {
  host: '', destinationIp: '', port: '443', transport: 'tcp', protocol: '',
  sourceIp: '', sourcePort: '', sourceMac: '', executable: '', bundleId: '', signingId: '', ownerBundleId: '',
  interface: '', interfaceType: '', service: '', inboundName: '', inboundProto: '', inboundPort: '',
}

type Fields = typeof initial

export function RuleDetector({ settings, open, onOpenChange }: {
  settings: Settings; open: boolean; onOpenChange: (open: boolean) => void
}) {
  const { t } = useTranslation(['rules', 'common'])
  const port = (value: string, label: string) => {
    if (!/^\d+$/.test(value) || Number(value) < 1 || Number(value) > 65535) {
      throw t('detector.errors.portRange', { label })
    }
    return Number(value)
  }
  const [fields, setFields] = useState(initial)
  const [advanced, setAdvanced] = useState(false)
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<{ value: RuleDetectionResult; snapshot: string; rules: ReturnType<typeof ruleEntries> } | null>(null)
  const generation = useRef(0)
  const snapshot = JSON.stringify({ fields, settings })
  const current = useRef(snapshot)
  useEffect(() => { current.current = snapshot }, [snapshot])
  const update = (key: keyof Fields, value: string) => {
    generation.current++
    setFields((previous) => ({ ...previous, [key]: value }))
    setError(null)
    setResult(null)
  }

  const detect = async () => {
    if (busy || !backend?.detectRules) return
    const request = ++generation.current
    setBusy(true)
    setError(null)
    setResult(null)
    try {
      const text = (value: string) => value.trim() || undefined
      if (!text(fields.host)) throw t('detector.errors.hostRequired')
      if (Boolean(text(fields.sourceIp)) !== Boolean(text(fields.sourcePort))) {
        throw t('detector.errors.sourcePairRequired')
      }
      const hasInbound = Boolean(text(fields.inboundName) || fields.inboundProto || text(fields.inboundPort))
      if (hasInbound && !(text(fields.inboundName) && fields.inboundProto && text(fields.inboundPort))) {
        throw t('detector.errors.inboundIncomplete')
      }
      const input: RuleDetectionInput = {
        host: fields.host.trim(), destinationIp: text(fields.destinationIp),
        port: port(fields.port, t('detector.portLabel')), transport: fields.transport as RuleDetectionInput['transport'],
        protocol: (fields.protocol || undefined) as RuleDetectionInput['protocol'],
        source: text(fields.sourceIp) ? { host: fields.sourceIp.trim(), port: port(fields.sourcePort, t('detector.sourcePortLabel')) } : undefined,
        sourceMac: text(fields.sourceMac),
        application: { executable: text(fields.executable), bundle_id: text(fields.bundleId), signing_id: text(fields.signingId), owner_bundle_id: text(fields.ownerBundleId) },
        network: { interface: text(fields.interface), service: text(fields.service), interface_type: (fields.interfaceType || undefined) as RuleDetectionInput['network']['interface_type'] },
        inbound: hasInbound ? { name: fields.inboundName.trim(), proto: fields.inboundProto as NonNullable<RuleDetectionInput['inbound']>['proto'], port: port(fields.inboundPort, t('detector.inboundPortLabel')) } : undefined,
      }
      const rules = ruleLines(settings.rules)
      const value = await backend.detectRules({ ...settings, rules, ruleSets: settings.ruleSets?.map((set) => ({ ...set, rules: ruleLines(set.rules) })) }, input)
      if (request === generation.current && current.current === snapshot) {
        setResult({ ...mapRuleDetection(settings.rules, value), snapshot })
      }
    } catch (reason) {
      if (request === generation.current && current.current === snapshot) setError(typeof reason === 'string' ? reason : t('detector.errors.failed'))
    } finally {
      setBusy(false)
    }
  }

  const field = (key: keyof Fields, label: string, placeholder?: string, numeric = false) => (
    <label className="block space-y-1.5 text-xs text-muted-foreground">
      <span>{label}</span>
      <Input value={fields[key]} onChange={(event) => update(key, event.target.value)} placeholder={placeholder}
        inputMode={numeric ? 'numeric' : undefined} spellCheck={false} />
    </label>
  )
  const select = (key: keyof Fields, label: string, options: [string, string][]) => (
    <div className="space-y-1.5 text-xs text-muted-foreground">
      <span>{label}</span>
      <Select value={fields[key]} onValueChange={(value) => update(key, value ?? '')} items={Object.fromEntries(options)}>
        <SelectTrigger aria-label={label} className="w-full"><SelectValue /></SelectTrigger>
        <SelectContent>{options.map(([value, name]) => <SelectItem key={value} value={value}>{name}</SelectItem>)}</SelectContent>
      </Select>
    </div>
  )
  const visible = result?.snapshot === snapshot ? result : null
  const decision = visible?.value.decision
  const strategy = decision?.type === 'proxy' ? decision.outbound : decision?.type === 'pass' ? t('common:route.pass') : decision?.type === 'block' ? t('common:route.reject') : t('common:route.direct')
  const unspecified = t('common:labels.unspecified')

  return (
    <Sheet open={open} onOpenChange={(next) => { if (!next) generation.current++; onOpenChange(next) }}>
      <SheetContent>
        <div className="border-b border-border p-5 pr-12">
          <SheetTitle className="text-[15px] font-semibold">{t('detector.title')}</SheetTitle>
          <SheetDescription className="mt-1 text-[13px] text-muted-foreground">
            {t('detector.description')}
          </SheetDescription>
        </div>
        <form className="flex min-h-0 flex-1 flex-col" onSubmit={(event) => { event.preventDefault(); void detect() }}>
          <div className="flex-1 overflow-y-auto p-5 space-y-4">
            {field('host', t('detector.hostLabel'), t('detector.hostPlaceholder'))}
            <div className="grid grid-cols-2 gap-3">
              {field('port', t('detector.portLabel'), '443', true)}
              {select('transport', t('detector.transportLabel'), [['tcp', 'TCP'], ['udp', 'UDP']])}
            </div>
            {field('destinationIp', t('detector.destinationIpLabel'), t('detector.destinationIpPlaceholder'))}
            <p className="text-xs text-muted-foreground">{t('detector.noAutoResolveHint')}</p>
            <Button type="button" variant="ghost" size="sm" className="-ml-2" onClick={() => setAdvanced(!advanced)} aria-expanded={advanced}>
              {t(advanced ? 'detector.hideAdvanced' : 'detector.showAdvanced')}
            </Button>
            {advanced && <div className="grid grid-cols-2 gap-3">
              {select('protocol', t('detector.protocolLabel'), [['', unspecified], ['tls', 'TLS'], ['quic', 'QUIC'], ['http', 'HTTP'], ['http-connect', 'HTTP CONNECT'], ['ssh', 'SSH'], ['socks4', 'SOCKS4'], ['trojan', 'Trojan'], ['vless', 'VLESS'], ['tuic', 'TUIC'], ['socks5', 'SOCKS5']])}
              {field('executable', t('detector.executableLabel'))}
              {field('sourceIp', t('detector.sourceIpLabel'))}
              {field('sourcePort', t('detector.sourcePortLabel'), undefined, true)}
              {field('sourceMac', t('detector.sourceMacLabel'), '02:11:22:33:44:55')}
              {field('bundleId', t('detector.bundleIdLabel'))}
              {field('signingId', t('detector.signingIdLabel'))}
              {field('ownerBundleId', t('detector.ownerBundleIdLabel'))}
              {field('interface', t('detector.interfaceLabel'), 'en0')}
              {select('interfaceType', t('detector.interfaceTypeLabel'), [['', unspecified], ['wifi', t('fields.choices.wifi')], ['wired', t('fields.choices.wired')], ['cellular', t('fields.choices.cellular')], ['virtual', t('fields.choices.virtual')]])}
              {field('service', t('detector.serviceLabel'), 'Wi-Fi')}
              {field('inboundName', t('detector.inboundNameLabel'))}
              {select('inboundProto', t('detector.inboundProtoLabel'), [['', unspecified], ['socks5', 'SOCKS5'], ['http', 'HTTP'], ['transparent', t('fields.choices.transparent')], ['tun', 'TUN']])}
              {field('inboundPort', t('detector.inboundPortLabel'), undefined, true)}
            </div>}
            {error && <p role="alert" className="text-[13px] text-destructive">{error}</p>}
            {visible && <div className="space-y-3" aria-live="polite">
              <div className="rounded-lg bg-muted/60 p-3 space-y-0.5">
                <p className="text-[13px] font-semibold">{t('detector.finalPolicy', { strategy })}</p>
                <p className="text-xs text-muted-foreground">{visible.value.mode === 'global' ? t('detector.reasonGlobal') : visible.value.mode === 'direct' ? t('detector.reasonDirect') : visible.value.matchedIndex === null ? t('detector.reasonDefaultDirect') : t('detector.reasonMatched', { number: visible.value.matchedIndex + 1 })}</p>
                {!!Object.keys(visible.value.tags ?? {}).length && (
                  <p className="break-all text-xs text-muted-foreground">{t('detector.tagsResult', { tags: Object.entries(visible.value.tags ?? {}).map(([key, value]) => value === true ? key : `${key}=${JSON.stringify(value)}`).join(t('list.listSeparator')) })}</p>
                )}
              </div>
              {(!visible.value.mode || visible.value.mode === 'rule') && visible.rules.length > 0 && <ol className="divide-y divide-border rounded-lg border border-border">
                {visible.rules.map((rule, index) => <li key={index} className="p-3 space-y-1">
                  <div className="flex items-center justify-between text-xs text-muted-foreground">
                    <span>{t('detector.ruleNumber', { number: index + 1 })}</span>
                    <span className={index === visible.value.matchedIndex ? 'text-brand font-medium' : ''}>
                      {!rule.enabled ? t('detector.statusDisabled') : index === visible.value.matchedIndex ? t('detector.statusMatchedActive') : visible.value.matches[index] ? t('detector.statusMatchedShadowed') : t('detector.statusNoMatch')}
                    </span>
                  </div>
                  <p className="break-all font-mono text-xs">{rule.text}</p>
                </li>)}
              </ol>}
            </div>}
          </div>
          <div className="border-t border-border p-5 flex justify-end">
            <Button type="submit" size="sm" disabled={busy}>
              {busy ? <LoaderCircle data-icon="inline-start" className="animate-spin" /> : <ScanSearch data-icon="inline-start" />}
              {busy ? t('detector.testing') : t('common:actions.test')}
            </Button>
          </div>
        </form>
      </SheetContent>
    </Sheet>
  )
}
