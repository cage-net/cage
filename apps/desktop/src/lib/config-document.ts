/** The editor form is a view model, not a second persisted configuration format.
 * All file, HTTP and native configuration boundaries use the generated v1 schema.
 */
import type { ProxyConfig, ProxyNode } from '@/types'
import type { ConfigDocument } from './config-v1.generated'
import { i18n } from './i18n'
import schema from '../../../../config.schema.json'
import Ajv, { type ValidateFunction } from 'ajv'

let validateDocument: ValidateFunction<ConfigDocument> | undefined

/** The Rust engine also validates format and cross-resource invariants. Here,
 * reject document shape errors before any form normalization can mask them. */
export function assertConfigDocument(value: unknown): asserts value is ConfigDocument {
  validateDocument ??= new Ajv({ strict: false, validateFormats: false }).compile<ConfigDocument>(schema)
  if (validateDocument(value)) return
  const error = validateDocument.errors?.[0]
  const field = error?.keyword === 'additionalProperties' ? error.params.additionalProperty : undefined
  const path = error?.instancePath || '/'
  throw new Error(
    field
      ? i18n.t('profiles:errors.invalidV1AdditionalProperty', { path, field })
      : i18n.t('profiles:errors.invalidV1', { path, message: error?.message ?? '' }),
  )
}

type Fields = Record<string, any>
const fields = (value: unknown): Fields => value && typeof value === 'object' && !Array.isArray(value) ? value as Fields : {}
const clone = (value: unknown): Fields => structuredClone(fields(value))
const take = (o: Fields, key: string) => { const value = o[key]; delete o[key]; return value }
const put = (o: Fields, key: string, value: any) => { if (value !== undefined && value !== null) o[key] = value }
const rename = (o: Fields, old: string, next: string) => put(o, next, take(o, old))
const extract = (o: Fields, keys: string[]): Fields => Object.fromEntries(keys.flatMap(key => { const v = take(o, key); return v === undefined || v === null ? [] : [[key, v]] }))
const nonempty = (o: Fields, key: string, v: Fields) => { if (Object.keys(v).length) o[key] = v }
const values = (o: Fields, key: string, f: (v: Fields) => void) => { if (Array.isArray(o[key])) for (const item of o[key]) if (item && typeof item === 'object') f(item) }
const section = (o: Fields, key: string, f: (v: Fields) => void) => { if (o[key] && typeof o[key] === 'object' && !Array.isArray(o[key])) f(o[key]) }
const array = (v: any) => Array.isArray(v) ? v : v === undefined ? [] : [v]
const clean = (o: Fields) => { for (const [k, v] of Object.entries(o)) if (v === undefined || (v === null && k !== 'rawEscalationBytes')) delete o[k] }
const remap = (o: Fields, key: string, a: string, b: string) => { if (o[key] === a) o[key] = b }
const congestion = (o: Fields, encode: boolean) => {
  rename(o, encode ? 'congestionController' : 'congestion', encode ? 'congestion' : 'congestionController')
  const key = encode ? 'congestion' : 'congestionController'
  for (const [a,b] of [['bbr_quiche','bbr-quiche'],['new_reno','new-reno']]) remap(o,key,encode?a:b,encode?b:a)
}

function stream(o: Fields, encode: boolean) {
  if (encode) {
    const t = extract(o,['network','wsPath','wsHost','grpcServiceName'])
    const type = t.network ?? 'tcp'
    if (type === 'ws') {
      const result: Fields = { type }
      put(result,'path',t.wsPath); put(result,'host',t.wsHost); o.transport = result
    } else if (type === 'grpc') {
      const result: Fields = { type }; put(result,'serviceName',t.grpcServiceName); o.transport = result
    }
  } else {
    const t = fields(take(o,'transport'))
    put(o,'network',t.type); put(o,'wsPath',t.path); put(o,'wsHost',t.host); put(o,'grpcServiceName',t.serviceName)
  }
}
export function proxyToForm(value: unknown): ProxyNode {
  const o = clone(value), type = o.type
  o.tags ??= []
  if (type === 'http') {
    const protocol = fields(take(o,'protocol')); o.carrier = protocol.type ?? 'h1'
    delete protocol.type; Object.assign(o,protocol)
    if (o.carrier !== 'h1' && o.tls === undefined) o.tls = {}
  }
  const tls = take(o,'tls')
  if (type === 'cage-wire') {
    const shared = extract(fields(tls),['verifyName','ech'])
    Object.assign(o,shared); rename(o,'verifyName','tlsVerifyName')
    if (tls !== undefined) o.tls = tls
  } else if (type === 'socks5' || type === 'http' || type === 'vless') {
    o.tls = tls !== undefined && tls !== false
    Object.assign(o,fields(tls))
    rename(o,'verifyName','tlsVerifyName')
  } else if (type !== 'warp-l4') {
    Object.assign(o,fields(tls)); rename(o,'verifyName','tlsVerifyName')
  }
  section(o,'ech',v=>{ delete v.type; rename(v,'upstream','dns') })
  if (type === 'vless' || type === 'trojan') stream(o,false)
  if (type === 'hysteria2') rename(o,'hopIntervalSecs','hopInterval')
  if (type === 'warp-l4') { const a=fields(take(o,'account'));delete a.type;Object.assign(o,a) }
  if (type === 'cage-cable') {
    remap(o,'innerCipher','aes-256-gcm','aes256gcm')
  }
  if (type === 'cage-wire') {
    if (typeof o.reuse === 'boolean') o.reuse = { enabled:o.reuse }
    section(o,'prewarm',p=>rename(p,'idleTimeoutSecs','idleTtlSecs'))
    section(o,'ktls',k=>{ if (k.enabled===undefined) k.enabled=true })
  }
  congestion(o,false)
  return o as ProxyNode
}
export function proxyToDocument(value: unknown): Fields {
  const o=clone(value), type=o.type
  const tls=take(o,'tls')
  const clientTls=type==='cage-wire' ? fields(tls) : extract(o,['sni','alpn','skipCertVerify','fingerprint','tlsVerifyName','ech'])
  if (type==='cage-wire') Object.assign(clientTls,extract(o,['fingerprint','tlsVerifyName','ech']))
  rename(clientTls,'tlsVerifyName','verifyName')
  section(clientTls,'ech',v=>{v.type=v.configList!==undefined?'config-list':'dns';rename(v,'dns','upstream')})
  clean(clientTls)
  if (clientTls.skipCertVerify===false) delete clientTls.skipCertVerify
  if (type==='vless') o.tls=tls===false?false:clientTls
  else if (type==='http' || type==='socks5') {if(tls===true || (type==='http' && o.carrier!=='h1' && o.carrier!==undefined) || (tls === undefined && Object.keys(clientTls).length)) o.tls=clientTls}
  else if(type!=='warp-l4') nonempty(o,'tls',clientTls)
  if (type==='http') {
    const protocol=extract(o,['carrier','tls','quicVersion'])
    const carrier=protocol.carrier??'h1';delete protocol.carrier
    if(carrier!=='h3')delete protocol.quicVersion
    if(carrier!=='h1'||Object.keys(protocol).length) o.protocol={type:carrier,...protocol}
  }
  if(type==='vless'||type==='trojan')stream(o,true)
  if(type==='hysteria2')rename(o,'hopInterval','hopIntervalSecs')
  if(type==='warp-l4') {
    const a=extract(o,['privateKey','peerPublicKey','acceptTerms','storage','license'])
    const manual=a.privateKey!==undefined||a.peerPublicKey!==undefined
    a.type=manual?'manual':'auto';if(manual){delete a.acceptTerms;delete a.storage;delete a.license}
    o.account=a
  }
  if(type==='cage-cable') {
    remap(o,'innerCipher','aes256gcm','aes-256-gcm')
  }
  if(type==='cage-wire') {
    if (o.reuse && typeof o.reuse==='object') o.reuse=o.reuse.enabled??true
    section(o,'tcp',t=>{delete t.allowFlowTrailer})
    section(o,'prewarm',p=>{rename(p,'idleTtlSecs','idleTimeoutSecs')})
  }
  for(const k of ['providerId','providerName','displayName'])delete o[k]
  congestion(o,true);clean(o)
  return o
}

function group(o:Fields, encode:boolean) {
  if (encode) {
    const source=o.source??'all'
    const result:Fields={type:source}
    if(source==='manual')Object.assign(result,extract(o,['members']))
    else if(source==='filter')Object.assign(result,fields(take(o,'filter')))
    delete o.members;delete o.filter
    o.source=result;o.type??='select'
    section(o,'check',c=>rename(c,'intervalSeconds','intervalSecs'))
    if(o.type==='select'){delete o.check;delete o.strategy}else{delete o.selected;if(o.type!=='load-balance')delete o.strategy}
  } else {
    const source=fields(take(o,'source'));const type=source.type??'all';delete source.type
    o.source=type;if(type==='filter')o.filter=source;else Object.assign(o,source)
    section(o,'check',c=>rename(c,'intervalSecs','intervalSeconds'))
  }
}
function endpoint(o:Fields,encode:boolean){
  if(o.type==='wireguard') {
    if(encode){const p=extract(o,['server','port','peerPublicKey','keepalive','preSharedKey','reserved']);rename(p,'peerPublicKey','publicKey');rename(p,'keepalive','keepaliveSecs');o.peers=[p]}
    else {const p=fields(array(take(o,'peers'))[0]);rename(p,'publicKey','peerPublicKey');rename(p,'keepaliveSecs','keepalive');Object.assign(o,p)}
  }
  if(o.type==='warp'){
    if(encode){const a=extract(o,['server','privateKey','peerPublicKey','ipv4','ipv6','acceptTerms','storage','license']);a.type=a.privateKey||a.peerPublicKey?'manual':'auto';if(a.type==='manual'){delete a.acceptTerms;delete a.storage;delete a.license};o.account=a}
    else {const a=fields(take(o,'account'));delete a.type;Object.assign(o,a)}
  }
}
function dnsRoute(o:Fields,encode:boolean) {
  remap(o,'mode',encode?'dnsRules':'dns-rules',encode?'dns-rules':'dnsRules')
  remap(o,'mode',encode?'trafficRules':'traffic-rules',encode?'traffic-rules':'trafficRules')
  if(encode)o.mode??='dns-rules'
  if(encode&&o.mode==='traffic-rules'){delete o.rules;delete o.fallback;return}
  if(!encode&&o.fallback!==undefined)o.fallback=array(o.fallback)
  values(o,'rules',r=>{
    rename(r,encode?'upstream':'upstreams',encode?'upstreams':'upstream')
    if(!encode&&r.upstream!==undefined)r.upstream=array(r.upstream)
    const m=fields(take(r,'match'))
    if(encode) {
      const [kind,v]=Object.entries(m)[0]??[]
      if(kind==='inline_script'){r.match={type:'script.inline',value:v};put(r.match,'geosite',take(r,'geosite'))}
      else if(kind)r.match={type:kind,value:v}
    } else {
      if(m.type==='script.inline'){r.match={inline_script:m.value};put(r,'geosite',m.geosite)}
      else r.match={[m.type]:array(m.value)}
    }
  })
}
function dns(o:Fields,encode:boolean){
  rename(o,encode?'upstream':'upstreams',encode?'upstreams':'upstream')
  values(o,encode?'upstreams':'upstream',u=>rename(u,encode?'serverName':'sni',encode?'sni':'serverName'))
  section(o,'routing',r=>dnsRoute(r,encode))
  section(o,'fakeIp',f=>{
    if(!encode)f.enabled??=true
    for(const [a,b] of [['domain','domains'],['domainSuffix','domainSuffixes'],['inet4Range','ipv4Range'],['inet6Range','ipv6Range'],['ttl','ttlSecs']])rename(f,encode?a:b,encode?b:a)
  })
  if(o.listen!==undefined){
    const convert=(l:any)=>{if(l&&typeof l==='object'){if(encode){const t=fields(take(l,'tls'));put(l,'cert',t.certRef)}else if(l.cert!==undefined)l.tls={certRef:take(l,'cert')}};return l}
    o.listen=Array.isArray(o.listen)?o.listen.map(convert):convert(o.listen)
  }
}
function serverTls(o:Fields,encode:boolean) {
  if(encode){
    const ref=take(o,'certRef');const file=take(o,'file');const acme=take(o,'acme')
    if(ref!==undefined)o.cert=ref
    else if(acme!==undefined)o.cert={type:'acme',...acme}
    else o.cert={type:'file',...fields(file),...extract(o,['certificate','privateKey'])}
  }else{
    const cert=take(o,'cert')
    if(typeof cert==='string')o.certRef=cert
    else if(cert?.type==='file'){const {type:_,...file}=cert;Object.assign(o,file)}
    else if(cert?.type==='acme'){const {type:_,...acme}=cert;o.acme=acme}
  }
}
function inbound(o:Fields,encode:boolean){
  section(o,'tls',tls=>serverTls(tls,encode))
  if(o.type==='tun'){
    if(encode){const b=extract(o,['bypassMark','bypassInterface']);o.bypass=b.bypassMark!==undefined?{type:'mark',mark:b.bypassMark}:{type:'interface',interface:b.bypassInterface}}
    else{const b=fields(take(o,'bypass'));put(o,'bypassMark',b.mark);put(o,'bypassInterface',b.interface)}
  }
  if(o.type==='vless'||o.type==='trojan')stream(o,encode)
  if(o.type==='cage-cable'||o.type==='cage-wire')values(o,'users',u=>rename(u,encode?'password':'psk',encode?'psk':'password'))
  if(o.type==='cage-cable'){
    const keys=[['allowInnerAesGcm','innerAesGcm'],['allowUdpMultiTarget','udpMultiTarget'],['h3Datagram','h3Datagram']]
    if(encode){const c=extract(o,keys.map(([a])=>a));for(const [a,b] of keys)if(a!==b)rename(c,a,b);nonempty(o,'capabilities',c)}
    else{const c=fields(take(o,'capabilities'));for(const [a,b] of keys)if(a!==b)rename(c,b,a);Object.assign(o,c)}
  }
  if(o.type==='cage-wire'&&encode){delete o.standby;delete o.allowInnerTlsShaping;section(o,'tcp',t=>{delete t.mode;delete t.flowTrailer;delete t.initialPadding});section(o,'ktls',k=>{if(k.enabled===undefined)k.enabled=true})}
  congestion(o,encode)
}
function ruleValue(value:any,encode:boolean) {
  if(encode&&typeof value==='string'&&value.trimStart().startsWith('{')){try{return JSON.parse(value)}catch{return value}}
  if(!encode&&value&&typeof value==='object')return JSON.stringify(value)
  return value
}

export function documentToForm(value: unknown): ProxyConfig {
  if(!value||typeof value!=='object'||Array.isArray(value))throw new Error(i18n.t('profiles:errors.mustBeV1JsonObject'))
  const unknown=Object.keys(value).find(key=>!Object.hasOwn(schema.properties,key))
  if(unknown)throw new Error(i18n.t('profiles:errors.unsupportedV1Field', { field: unknown }))
  const o=clone(value)
  const provider=fields(take(o,'provider'));put(o,'providers',provider.sources);put(o,'providerUpdate',provider.update)
  values(o,'providers',p=>rename(p,'update','providerUpdate'))
  rename(o,'groups','proxyGroups');values(o,'proxyGroups',g=>group(g,false))
  rename(o,'classifiers','classifier')
  if(Array.isArray(o.proxies))o.proxies=o.proxies.map(proxyToForm)
  values(o,'endpoints',e=>endpoint(e,false));values(o,'inbounds',i=>inbound(i,false))
  section(o,'dns',d=>dns(d,false))
  section(o,'routing',r=>{for(const mode of ['global','rule','direct'])section(r,mode,s=>section(s,'dns',d=>dns(d,false)))})
  section(o,'controller',c=>rename(c,'virtualIp','address'))
  const obs=fields(take(o,'observability'));put(o,'connectionRateHistory',obs.connectionRateHistory)
  const cap=fields(take(o,'capture'));put(o,'applicationFilter',cap.apps);put(o,'sourceMacInterfaces',cap.sourceMacInterfaces)
  const bypass=fields(cap.bypass);put(o,'bypassCidr',bypass.cidrs);put(o,'bypassPorts',bypass.ports)
  if(cap.ebpf!==undefined){o.capture=cap.ebpf;o.captureEnabled=cap.ebpf.enabled??true;delete o.capture.enabled}
  if(cap.netfilter!==undefined)o.netfilterEnabled=cap.netfilter.enabled??true
  section(o,'egress',e=>put(o,'bypassDscp',take(e,'dscp')))
  section(o,'tweak',t=>{const inbound=fields(take(t,'inbound'));put(o,'maxInboundFlows',inbound.maxFlows)})
  if(Array.isArray(o.rules))o.rules=o.rules.map((r:any)=>ruleValue(r,false))
  return o as ProxyConfig
}
export function formToDocument(value: unknown): ConfigDocument {
  const o=clone(value)
  const provider=extract(o,['providers','providerUpdate']);rename(provider,'providers','sources');rename(provider,'providerUpdate','update')
  values(provider,'sources',p=>rename(p,'providerUpdate','update'));nonempty(o,'provider',provider)
  rename(o,'proxyGroups','groups');values(o,'groups',g=>group(g,true))
  rename(o,'classifier','classifiers')
  if(Array.isArray(o.proxies))o.proxies=o.proxies.map(proxyToDocument)
  values(o,'endpoints',e=>endpoint(e,true));values(o,'inbounds',i=>inbound(i,true))
  section(o,'dns',d=>dns(d,true));section(o,'routing',r=>{for(const mode of ['global','rule','direct'])section(r,mode,s=>section(s,'dns',d=>dns(d,true)))})
  section(o,'controller',c=>rename(c,'address','virtualIp'))
  const observability=extract(o,['connectionRateHistory']);nonempty(o,'observability',observability)
  const capture=extract(o,['applicationFilter','sourceMacInterfaces']);rename(capture,'applicationFilter','apps')
  const bypass=extract(o,['bypassCidr','bypassPorts']);rename(bypass,'bypassCidr','cidrs');rename(bypass,'bypassPorts','ports');nonempty(capture,'bypass',bypass)
  const ebpf=take(o,'capture');const ebpfEnabled=take(o,'captureEnabled');if(ebpf!==undefined){capture.ebpf=ebpf;if(ebpfEnabled===false)ebpf.enabled=false}
  const netfilterEnabled=take(o,'netfilterEnabled');if(netfilterEnabled!==undefined)capture.netfilter=netfilterEnabled?{}:{enabled:false}
  delete o.backend;nonempty(o,'capture',capture)
  const egress=fields(take(o,'egress'));put(egress,'dscp',take(o,'bypassDscp'));nonempty(o,'egress',egress)
  const maxFlows=take(o,'maxInboundFlows');if(maxFlows!==undefined){o.tweak??={};o.tweak.inbound={maxFlows}}

  if(Array.isArray(o.rules))o.rules=o.rules.map((r:any)=>ruleValue(r,true))
  clean(o)
  return o as ConfigDocument
}

export function outboundToDocument(resource: 'proxy' | 'endpoint' | 'group', value: unknown) {
  const o = clone(value)
  if(resource==='proxy') return proxyToDocument(o)
  if(resource==='endpoint') endpoint(o,true); else group(o,true)
  return o
}

/** Standalone DNS rule validation uses the same tagged document shape. */
export function dnsRuleToDocument(rule:unknown){const routing:Fields={mode:"dnsRules",rules:[clone(rule)]};dnsRoute(routing,true);return routing.rules[0]}
