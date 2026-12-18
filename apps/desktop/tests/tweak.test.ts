import { expect, test } from 'bun:test'
import { TWEAK_SECTIONS, setTweakValue, tweakError, tweakValue } from '../src/lib/tweak'

const field = (key: string) => TWEAK_SECTIONS.flatMap((section) => section.fields).find((item) => item.key === key)!

test('converts tweak parameters by UI units and removes empty sections when cleared', () => {
  const timeout = field('connectTimeoutMs')
  const buffer = field('tcpReceiveBufferBytes')
  let tweak = setTweakValue(undefined, timeout, 1.5)
  tweak = setTweakValue(tweak, buffer, 2048)
  expect(tweak).toEqual({ connection: { connectTimeoutMs: 1500 }, stack: { tcpReceiveBufferBytes: 2 * 1024 * 1024 } })
  expect(tweakValue(tweak, buffer)).toBe(2048)
  tweak = setTweakValue(tweak, buffer, undefined)
  expect(tweak).toEqual({ connection: { connectTimeoutMs: 1500 } })
  expect(setTweakValue(tweak, timeout, undefined)).toBeUndefined()
})

test('validates tweak parameter ranges and integer constraints', () => {
  expect(tweakError({ connection: { connectTimeoutMs: 500 } })).not.toBeNull()
  expect(tweakError({ connection: { connectTimeoutMs: 1500.5 } })).not.toBeNull()
})

test('distinguishes system default from unset for TCP not-sent low-water mark', () => {
  const lowat = field('notSentLowatBytes')
  const tweak = setTweakValue(undefined, lowat, 256)
  expect(tweak).toEqual({ tcp: { notSentLowatBytes: 262144 } })
  expect(tweakValue(tweak, lowat)).toBe(256)
  expect(tweakError(tweak)).toBeNull()
  expect(setTweakValue(tweak, lowat, 0)).toEqual({ tcp: { notSentLowatBytes: 0 } })
  expect(setTweakValue(tweak, lowat, undefined)).toBeUndefined()
  expect(tweakError({ tcp: { notSentLowatBytes: 16777217 } })).not.toBeNull()
})
