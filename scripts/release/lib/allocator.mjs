// Share CAGE_FEATURES between the host and standalone backend. The host receives allocator features only.
export function allocatorFeatureArgs(features = process.env.CAGE_FEATURES ?? '') {
  const selected = [...new Set(features.split(/[,\s]+/).filter(feature => ['mimalloc', 'jemalloc'].includes(feature)))]
  if (selected.length > 1) throw new Error('mimalloc and jemalloc cannot be enabled together')
  return selected.length ? ['--features', selected[0]] : []
}
