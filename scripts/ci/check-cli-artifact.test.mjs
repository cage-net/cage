import assert from 'node:assert/strict'
import { test } from 'node:test'
import { expectedCliFeatures, parseCliArgs, verifyCliVersionJson } from './check-cli-artifact.mjs'

test('verifies full profile-derived CLI features and protocolVersion for every target role', () => {
  const linuxFeatures = expectedCliFeatures('linux-cli', 'x86_64-unknown-linux-gnu')
  assert.ok(linuxFeatures.includes('ebpf'))
  assert.ok(!linuxFeatures.includes('netfilter'))

  verifyCliVersionJson({
    version: '1.0.0',
    coreBuild: 'abc123',
    target: 'x86_64-unknown-linux-gnu',
    allocator: 'system',
    protocolVersion: 1,
    features: linuxFeatures,
  }, { platform: 'linux-x86_64', expectedVersion: '1.0.0' })

  // Pure agent expects protocolVersion === null and exact agent feature set.
  verifyCliVersionJson({
    version: '1.0.0',
    coreBuild: 'abc123',
    target: 'x86_64-unknown-linux-musl',
    allocator: 'system',
    protocolVersion: null,
    features: ['acme', 'agent', 'ech', 'post-quantum'],
  }, { platform: 'linux-x86_64-agent-musl', expectedVersion: '1.0.0' })

  // Missing a single profile feature (e.g. script) must fail.
  const openwrtFeatures = expectedCliFeatures('openwrt', 'aarch64-unknown-linux-musl')
  assert.throws(() => verifyCliVersionJson({
    version: '1.0.0',
    coreBuild: 'abc123',
    target: 'aarch64-unknown-linux-musl',
    allocator: 'system',
    protocolVersion: 1,
    features: openwrtFeatures.filter(f => f !== 'script'),
  }, { platform: 'linux-aarch64-musl', expectedVersion: '1.0.0' }), /missing=\[script\]/)
})

test('parseCliArgs parses valid flags and rejects unknown options', () => {
  assert.deepEqual(
    parseCliArgs(['--platform', 'linux-aarch64-musl', '--binary', 'target/cage', '--version', '0.3.0', '--runner', 'qemu-aarch64']),
    { platform: 'linux-aarch64-musl', binary: 'target/cage', version: '0.3.0', runner: 'qemu-aarch64' },
  )
  assert.throws(
    () => parseCliArgs(['--platform', 'linux-aarch64-musl', '--binary', 'target/cage', '--emulator', 'qemu-aarch64']),
    /Unknown option: --emulator/,
  )
  assert.throws(
    () => parseCliArgs(['--platform', 'linux-x86_64', '--binary', 'target/cage', '--expected-version', '0.3.0']),
    /Unknown option: --expected-version/,
  )
})
