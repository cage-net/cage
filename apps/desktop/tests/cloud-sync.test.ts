import { afterEach, expect, test } from 'bun:test'
import { pack, unpack } from '../src/lib/cloud-sync'
import { setLocale } from '../src/lib/i18n'

const config = { proxies: [{ name: 'A', type: 'trojan', password: 'secret' }], rules: ['MATCH,A'] }

afterEach(async () => {
  await setLocale('en')
})

test('encrypts the full payload when a password is set and requires the same password to decrypt', async () => {
  const content = await pack(config, 'hunter2')
  expect(content).not.toContain('secret')
  expect(await unpack(content, 'hunter2')).toEqual(config)
  await expect(unpack(content, 'wrong')).rejects.toBe('Incorrect sync password')
  await expect(unpack(content, '')).rejects.toBe('Remote configuration is encrypted; please enter the sync password')

  await setLocale('zh-CN')
  await expect(unpack(content, 'wrong')).rejects.toBe('同步密码错误')
  await expect(unpack(content, '')).rejects.toBe('远端配置已加密，请填写同步密码')
})

test('uploads plaintext when no password is set and requires no password on download', async () => {
  expect(await unpack(await pack(config, ''), 'any')).toEqual(config)
})
