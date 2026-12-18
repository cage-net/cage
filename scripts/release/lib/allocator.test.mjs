// Test allocator selection and conflicting feature handling.
import assert from 'node:assert/strict'
import { test } from 'node:test'
import { allocatorFeatureArgs } from './allocator.mjs'

test('the host receives allocator features only', () => {
  assert.deepEqual(allocatorFeatureArgs(''), [])
  assert.deepEqual(allocatorFeatureArgs('packet,ebpf'), [])
  assert.deepEqual(allocatorFeatureArgs('tun,mimalloc'), ['--features', 'mimalloc'])
  assert.deepEqual(allocatorFeatureArgs('ech jemalloc'), ['--features', 'jemalloc'])
  assert.deepEqual(allocatorFeatureArgs('mimalloc,mimalloc'), ['--features', 'mimalloc'])
})

test('conflicting allocators fail before the build starts', () => {
  assert.throws(() => allocatorFeatureArgs('mimalloc,packet,jemalloc'), /cannot be enabled together/)
})
