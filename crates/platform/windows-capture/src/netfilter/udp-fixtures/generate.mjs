// Synthetic QUIC v1 Initials carrying a ClientHello split across two datagrams.
// No captured traffic or credentials. Run with Node.js to regenerate the fixtures.
import { createHmac, createCipheriv } from 'node:crypto'
import { writeFileSync } from 'node:fs'

const hmac = (key, data) => createHmac('sha256', key).update(data).digest()
const u16 = n => Buffer.from([n >> 8, n & 255])
const variable = n => n < 64 ? Buffer.from([n]) : Buffer.from([0x40 | (n >> 8), n & 255])
const expand = (secret, label, length) => {
  const name = Buffer.from(`tls13 ${label}`)
  const info = Buffer.concat([u16(length), Buffer.from([name.length]), name, Buffer.from([0])])
  return hmac(secret, Buffer.concat([info, Buffer.from([1])])).subarray(0, length)
}
const dcid = Buffer.from('8394c8f03e515708', 'hex')
const salt = Buffer.from('38762cf7f55934b34d179ae6a4c80cadccbb7f0a', 'hex')
const secret = expand(hmac(salt, dcid), 'client in', 32)
const key = expand(secret, 'quic key', 16)
const iv = expand(secret, 'quic iv', 12)
const hp = expand(secret, 'quic hp', 16)
const name = Buffer.from('github.githubassets.com')
const entry = Buffer.concat([Buffer.from([0]), u16(name.length), name])
const sni = Buffer.concat([u16(entry.length), entry])
const extension = Buffer.concat([u16(0), u16(sni.length), sni])
const body = Buffer.concat([Buffer.from([3, 3]), Buffer.alloc(32, 7), Buffer.from([0, 0, 2, 0x13, 1, 1, 0]), u16(extension.length), extension])
const hello = Buffer.concat([Buffer.from([1, 0]), u16(body.length), body])

function initial(number, offset, part) {
  const frame = Buffer.concat([Buffer.from([6]), variable(offset), variable(part.length), part])
  const plain = Buffer.alloc(1200)
  frame.copy(plain)
  const pn = Buffer.alloc(4)
  pn.writeUInt32BE(number)
  const header = Buffer.concat([Buffer.from([0xc3, 0, 0, 0, 1, dcid.length]), dcid,
    Buffer.from([4, 1, 2, 3, 4, 0]), variable(4 + plain.length + 16), pn])
  const nonce = Buffer.from(iv)
  nonce[nonce.length - 1] ^= number
  const cipher = createCipheriv('aes-128-gcm', key, nonce)
  cipher.setAAD(header)
  const payload = Buffer.concat([cipher.update(plain), cipher.final(), cipher.getAuthTag()])
  const protection = createCipheriv('aes-128-ecb', hp, null)
  protection.setAutoPadding(false)
  const mask = protection.update(payload.subarray(0, 16))
  header[0] ^= mask[0] & 0x0f
  for (let i = 0; i < 4; i++) header[header.length - 4 + i] ^= mask[1 + i]
  return Buffer.concat([header, payload])
}
writeFileSync(new URL('initial-1.bin', import.meta.url), initial(0, 0, hello.subarray(0, 30)))
writeFileSync(new URL('initial-2.bin', import.meta.url), initial(1, 30, hello.subarray(30)))
