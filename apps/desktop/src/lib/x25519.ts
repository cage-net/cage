/**
 * WireGuard keys: X25519 (RFC 7748), Base64-encoded.
 * Used only for local key generation and public-key derivation; constant-time execution is not required.
 */
const P = 2n ** 255n - 19n

const mod = (value: bigint) => ((value % P) + P) % P

function power(base: bigint, exponent: bigint): bigint {
  let result = 1n
  for (base = mod(base); exponent > 0n; exponent >>= 1n) {
    if (exponent & 1n) result = (result * base) % P
    base = (base * base) % P
  }
  return result
}

const decode = (bytes: Uint8Array) => bytes.reduceRight((value, byte) => (value << 8n) | BigInt(byte), 0n)

function encode(value: bigint): Uint8Array {
  const bytes = new Uint8Array(32)
  for (let index = 0; index < 32; index++, value >>= 8n) bytes[index] = Number(value & 0xffn)
  return bytes
}

/** Scalar multiplication with u-coordinate; scalar is clamped per RFC 7748. */
export function x25519(scalar: Uint8Array, u: Uint8Array): Uint8Array {
  const k = decode(scalar) & ~7n & ((1n << 255n) - 1n) | (1n << 254n)
  const x1 = decode(u) & ((1n << 255n) - 1n)
  let [x2, z2, x3, z3] = [1n, 0n, x1, 1n]
  let swap = 0n
  for (let t = 254n; t >= 0n; t--) {
    const bit = (k >> t) & 1n
    if (swap ^ bit) [x2, x3, z2, z3] = [x3, x2, z3, z2]
    swap = bit
    const a = x2 + z2, aa = mod(a * a), b = x2 - z2, bb = mod(b * b), e = aa - bb
    const c = x3 + z3, d = x3 - z3, da = mod(d * a), cb = mod(c * b)
    x3 = mod((da + cb) ** 2n)
    z3 = mod(x1 * (da - cb) ** 2n)
    x2 = mod(aa * bb)
    z2 = mod(e * (aa + 121665n * e))
  }
  if (swap) [x2, z2] = [x3, z3]
  return encode(mod(x2 * power(z2, P - 2n)))
}

const toBase64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes))

function fromBase64(text: string): Uint8Array | null {
  try {
    const raw = atob(text.trim())
    return raw.length === 32 ? Uint8Array.from(raw, (char) => char.charCodeAt(0)) : null
  } catch {
    return null
  }
}

/** Generates an X25519-clamped private key, matching `wg genkey`. */
export function generatePrivateKey(): string {
  const key = crypto.getRandomValues(new Uint8Array(32))
  key[0] &= 248
  key[31] = (key[31] & 127) | 64
  return toBase64(key)
}

/** Derives the public key for a private key, returning null if the private key is invalid. */
export function publicKeyOf(privateKey: string): string | null {
  const key = fromBase64(privateKey)
  if (!key) return null
  const base = new Uint8Array(32)
  base[0] = 9
  return toBase64(x25519(key, base))
}
