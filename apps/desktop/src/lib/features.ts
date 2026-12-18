import { i18n } from '@/lib/i18n'

export type FeatureMeta = {
  id: string
  name: string
  description: string
  category: 'role' | 'performance' | 'datapath' | 'transport' | 'tools'
}

const FEATURE_CATEGORIES = {
  serve: 'role',
  daemon: 'role',
  agent: 'role',
  webui: 'role',
  tun: 'datapath',
  ebpf: 'datapath',
  netfilter: 'datapath',
  ech: 'transport',
  'tls-fingerprint': 'transport',
  'post-quantum': 'transport',
  acme: 'transport',
  script: 'tools',
  mitm: 'tools',
  'connection-history': 'tools',
  'network-diagnostics': 'tools',
  probe: 'tools',
  bench: 'tools',
  mimalloc: 'performance',
  jemalloc: 'performance',
  system: 'performance',
} as const satisfies Record<string, FeatureMeta['category']>

type KnownFeatureId = keyof typeof FEATURE_CATEGORIES

function isKnownFeatureId(id: string): id is KnownFeatureId {
  return Object.hasOwn(FEATURE_CATEGORIES, id)
}

export function formatFeature(id: string): FeatureMeta {
  if (isKnownFeatureId(id)) {
    return {
      id,
      name: i18n.t(`settings:features.items.${id}.name`),
      description: i18n.t(`settings:features.items.${id}.description`),
      category: FEATURE_CATEGORIES[id],
    }
  }
  return {
    id,
    name: id,
    description: i18n.t('settings:features.unknownDescription'),
    category: 'tools',
  }
}

export function formatFeatures(features?: string[]): FeatureMeta[] {
  if (!features || features.length === 0) return []
  return features.map(formatFeature)
}
