import { i18n } from '@/lib/i18n'
import type { Tweak } from '@/types'

type Group = keyof Tweak
type UnitKey = 'seconds' | 'kib'
type TweakFieldKey =
  | 'connectTimeoutMs'
  | 'udpIdleTimeoutMs'
  | 'tcpReceiveBufferBytes'
  | 'tcpSendBufferBytes'
  | 'streamReceiveWindowBytes'
  | 'receiveWindowBytes'
  | 'sendWindowBytes'
  | 'maxConnections'
  | 'streamsPerConnection'
  | 'maxTransmitSegments'
  | 'maxTransmitDatagrams'
  | 'notSentLowatBytes'
type TweakHintKey =
  | 'maxConnections'
  | 'streamsPerConnection'
  | 'maxTransmitSegments'
  | 'notSentLowatBytes'

export type TweakFieldSpec = {
  group: Group
  key: TweakFieldKey
  unitKey?: UnitKey
  /** Multiplier converting UI units to config units. */
  scale: number
  /** Allowed value range in UI units. */
  min: number
  max: number
  /** Default value used when left blank, matching the backend's built-in default. */
  placeholder?: string
  placeholderKey?: 'byCaptureMode'
  hintKey?: TweakHintKey
}

export type TweakField = TweakFieldSpec & {
  name: string
  unit?: string
  label: string
  placeholder: string
  hint?: string
}

export type TweakSection = {
  id: Group
  title: string
  fields: TweakField[]
}

const field = <G extends Group>(group: G, key: keyof NonNullable<Tweak[G]> & TweakFieldKey, rest: Omit<TweakFieldSpec, 'group' | 'key'>): TweakFieldSpec => ({
  group,
  key,
  ...rest,
})

export const TWEAK_SECTIONS: readonly { id: Group; fields: readonly TweakFieldSpec[] }[] = [
  {
    id: 'connection',
    fields: [
      field('connection', 'connectTimeoutMs', { unitKey: 'seconds', scale: 1000, min: 1, max: 300, placeholder: '15' }),
      field('connection', 'udpIdleTimeoutMs', { unitKey: 'seconds', scale: 1000, min: 1, max: 3600, placeholderKey: 'byCaptureMode' }),
    ],
  },
  {
    id: 'stack',
    fields: [
      field('stack', 'tcpReceiveBufferBytes', { unitKey: 'kib', scale: 1024, min: 16, max: 16384, placeholder: '1024' }),
      field('stack', 'tcpSendBufferBytes', { unitKey: 'kib', scale: 1024, min: 16, max: 16384, placeholder: '256' }),
    ],
  },
  {
    id: 'quic',
    fields: [
      field('quic', 'streamReceiveWindowBytes', { unitKey: 'kib', scale: 1024, min: 64, max: 262144, placeholder: '8192' }),
      field('quic', 'receiveWindowBytes', { unitKey: 'kib', scale: 1024, min: 64, max: 262144, placeholder: '32768' }),
      field('quic', 'sendWindowBytes', { unitKey: 'kib', scale: 1024, min: 64, max: 262144, placeholder: '16384' }),
      field('quic', 'maxConnections', { scale: 1, min: 1, max: 16, placeholder: '4', hintKey: 'maxConnections' }),
      field('quic', 'streamsPerConnection', { scale: 1, min: 1, max: 1024, placeholder: '16', hintKey: 'streamsPerConnection' }),
      field('quic', 'maxTransmitSegments', { scale: 1, min: 1, max: 64, placeholder: '10', hintKey: 'maxTransmitSegments' }),
      field('quic', 'maxTransmitDatagrams', { scale: 1, min: 1, max: 1024, placeholder: '20' }),
    ],
  },
  {
    id: 'tcp',
    fields: [
      field('tcp', 'notSentLowatBytes', { unitKey: 'kib', scale: 1024, min: 0, max: 16384, placeholder: '128 / 256', hintKey: 'notSentLowatBytes' }),
    ],
  },
]

function localizeField(spec: TweakFieldSpec): TweakField {
  const name = i18n.t(`settings:tweak.fields.${spec.key}.name`)
  const unit = spec.unitKey ? i18n.t(`settings:tweak.units.${spec.unitKey}`) : undefined
  const label = unit ? i18n.t('settings:tweak.fieldWithUnit', { name, unit }) : name
  const placeholder = spec.placeholderKey
    ? i18n.t(`settings:tweak.placeholders.${spec.placeholderKey}`)
    : (spec.placeholder ?? '')
  const hint = spec.hintKey ? i18n.t(`settings:tweak.fields.${spec.hintKey}.hint`) : undefined
  return { ...spec, name, unit, label, placeholder, hint }
}

export function getTweakSections(): TweakSection[] {
  return TWEAK_SECTIONS.map((section) => ({
    id: section.id,
    title: i18n.t(`settings:tweak.sections.${section.id}`),
    fields: section.fields.map(localizeField),
  }))
}

const raw = (tweak: Tweak | undefined, spec: Pick<TweakFieldSpec, 'group' | 'key'>) =>
  (tweak?.[spec.group] as Record<string, number | undefined> | undefined)?.[spec.key]

/** Reads the value in UI units; returns undefined when unset. */
export function tweakValue(tweak: Tweak | undefined, spec: Pick<TweakFieldSpec, 'group' | 'key' | 'scale'>): number | undefined {
  const value = raw(tweak, spec)
  return value === undefined ? undefined : value / spec.scale
}

/** Writes the value in UI units; removes cleared fields and empty groups, returning undefined when all fields are cleared. */
export function setTweakValue(tweak: Tweak | undefined, spec: Pick<TweakFieldSpec, 'group' | 'key' | 'scale'>, value: number | undefined): Tweak | undefined {
  const group: Record<string, number> = { ...(tweak?.[spec.group] as Record<string, number> | undefined) }
  if (value === undefined || Number.isNaN(value)) delete group[spec.key]
  else group[spec.key] = Math.round(value * spec.scale)
  const next: Record<string, unknown> = { ...tweak }
  if (Object.keys(group).length) next[spec.group] = group
  else delete next[spec.group]
  return Object.keys(next).length ? (next as Tweak) : undefined
}

export function tweakError(tweak: Tweak | undefined): string | null {
  for (const spec of TWEAK_SECTIONS.flatMap((section) => section.fields)) {
    const value = raw(tweak, spec)
    if (value === undefined) continue
    if (!Number.isInteger(value) || value < spec.min * spec.scale || value > spec.max * spec.scale) {
      const { name, unit, min, max } = localizeField(spec)
      return unit
        ? i18n.t('settings:tweak.rangeErrorWithUnit', { name, min, max, unit })
        : i18n.t('settings:tweak.rangeError', { name, min, max })
    }
  }
  return null
}
