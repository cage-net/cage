# Cage Wire Protocol Specification (Version 1)

**Version**: `0x01` (Cage Wire v1)\
**Status**: Release Candidate\
**Revision**: RC1

---

## Abstract

Cage Wire v1 carries TCP byte streams and UDP datagrams. It complements [Cage Cable](./cage-cable-rfc.md) for direct end-to-end TLS 1.3 connections. Its design aims to approach the steady-state cost of TCP over TLS while amortizing handshakes across short flows.

Each authenticated TCP/TLS 1.3 connection carries at most one active flow. Chunked TCP permits sequential reuse. Raw TCP can start immediately or follow chunked transfer. UDP associations support fixed or multiple targets. The client may send initial payload after the handshake, before confirmation.

---

## 1. Protocol overview and connection model

### 1.1 Design goals and protocol selection

Cage Wire assumes end-to-end TLS 1.3 between client and proxy, directly or through transparent layer 4 forwarding. Long transfers should approach the cost of `TCP + TLS 1.3`. Short flows share handshake costs by taking turns on a carrier. Use [Cage Cable](./cage-cable-rfc.md) for concurrent HTTP/2 or HTTP/3 multiplexing or when a layer 7 reverse proxy or CDN terminates outer TLS.

| Property | Cage Wire v1 | Cage Cable v1 |
| :--- | :--- | :--- |
| Outer transport | Direct TCP + TLS 1.3 | Bidirectional streaming POST over HTTP/2 or HTTP/3, or WSS (Direct and CDN) |
| Concurrency | One active flow per carrier, reusable after chunked TCP | Concurrent H2/H3 flows, one per POST. One flow per WSS connection |
| Application framing | Four-byte block header, logical `FIN` and separate `READY` / `RETIRE` disposition blocks | gRPC or WSS boundaries while framed, one primary operation per binary message |
| Raw transfer | Start in `TCP_RAW` or switch irreversibly via `RAW_SWITCH` | Direct H2/H3 TCP switches at each direction's protection boundary. Other modes remain framed |
| Inner protection | `early_key` protects upstream setup of the first flow in initial-open mode only | Direct protects each request during setup. CDN uses bidirectional inner AEAD with automatic key rotation throughout |
| Feedback | `CarrierSettings` once per carrier and `OpenResponse` per flow | `OPEN_RESPONSE` and optional `TIMING` |

### 1.2 Terminology

- **Carrier** — A TCP connection with TLS 1.3 bound to one principal by the initial authentication handshake.
- **Flow** — One target TCP connection or UDP association. Each has an increasing sequence number, independent admission checks, quotas, timeouts, and an open response.
- **Upstream (C2S)** runs from client to server. **Downstream (S2C)** runs from server to client.
- **Chunked mode (`TCP_CHUNKED`)** uses four-byte TCP block headers and supports initial padding, independent logical half-closes, and sequential carrier reuse.
- **Raw mode (`TCP_RAW`)** forwards TCP bytes without application framing. A raw direction ends cleanly only with authenticated TLS `close_notify`. The carrier cannot be reused.
- **Idle (`Idle`)** means no active flow and a valid initial standby grant or `READY` grant from the preceding flow. The client may issue the next `OPEN`.
- **Retired (`Retired`)** carriers accept no further `OPEN` and close normally after the current flow finishes.

### 1.3 Initial flow exchange

A typical `INITIAL_OPEN` TCP exchange follows. Outer TLS 1.3 protects all messages. `DATA` denotes payload in the selected format.

```text
Client                                             Server
   |                                                   |
   |  HTTP/1.1 GET headers + AuthHeader ------------->| Route, authenticate, take over
   |  AEAD(OPEN) ------------------------------------>| Validate and admit OPEN, start dial
   |  AEAD(DATA) ------------------------------------->|
   |  AEAD(DATA) ------------------------------------->|
   |                                                   |
   |<-------------------------------- CarrierSettings | Prove identity, supply parameters
   |                                                   |
   |  AEAD_END + DATA ------------------------------->| Verify empty plaintext, accept ordinary early data
   |                                                   |
   |<---------------------------------------- OPEN_OK | Confirm target connection (OpenResponse)
   |                                                   |
   |<================= Chunked / Raw =================>|
```

Initial setup separates **server authentication** from **target connection confirmation**.

1. `CarrierSettings` proves possession of a key bound to this TLS exporter via HMAC. Send settings immediately upon carrier admission without waiting for the dial. Verification grants permission to switch. Here the client has more early data ready and switches under §4.1.2 within its remaining budget.
2. `OpenResponse` (`OPEN_OK` or `OPEN_ERROR`) reports the outcome on the same authenticated TLS connection. If ready, the server may coalesce `CarrierSettings` and `OpenResponse` in that order. It need not receive `AEAD_END` before sending `OpenResponse`. Receiving `OPEN_OK` alone triggers no upstream write. A client ending upstream before confirmation must still read the result and downstream data.

A prewarmed carrier (`STANDBY`) carries no handshake `OPEN`. The client must verify `CarrierSettings` and obtain positive `idle_ttl_secs` before sending its first ordinary `OPEN`.

### 1.4 Limits and non-goals

- **No concurrent multiplexing.** A carrier has no concurrent stream IDs, per-stream receive windows, or shared control connection for active flows.
- **No in-band control in raw mode.** A direction in `Raw` carries no logical `FIN`, `ABORT`, or subsequent `OPEN`.
- **Reuse is conditional.** Rejection, runtime abort, transport failure, `TCP_RAW`, switching to raw mode, any UDP mode, authorization revocation, and node draining (`DRAINING`) retire the carrier.
- **No TLS 1.3 0-RTT.** Both peers MUST NOT send or accept `AuthHeader`, `OPEN`, or application payload in TLS Early Data.

---

## 2. Conventions, cryptographic primitives, and target addresses

### 2.1 Requirements language and notation

The key words **MUST**, **REQUIRED**, **SHALL**, **MUST NOT**, **SHALL NOT**, **SHOULD**, **RECOMMENDED**, **SHOULD NOT**, **NOT RECOMMENDED**, **MAY**, and **OPTIONAL** have their BCP 14 meanings ([RFC 2119], [RFC 8174]) only when capitalized as shown.

This specification uses the following notation.

- `a || b` concatenates byte strings `a` and `b` in order.
- `u16_be(n)`, `u32_be(n)`, and `u64_be(n)` encode unsigned 16-, 32-, and 64-bit integers in network byte order (big-endian).
- `lp(x)` prefixes bytes with a 16-bit length, `u16_be(len(x)) || x`. UTF-8 or raw bytes must satisfy `len(x) <= 65,535`.
- `base64url(x)` uses canonical URL-safe Base64 [RFC 4648 §§3.5, 5] without trailing `=` padding. Unused trailing bits MUST be zero. Receivers MUST reject noncanonical encodings.
- Local PSKs may use standard or URL-safe Base64 with or without padding, or 64 hexadecimal digits. The decoded key must be exactly 32 bytes. Share links use 43 unpadded Base64URL characters. These input allowances do not apply to wire authentication fields.
- `SHA-256(x)` returns the raw 32-byte SHA-256 digest.
- `HMAC-SHA256(key, data)` computes HMAC with SHA-256 [RFC 2104], yielding a 32-byte MAC.
- `HKDF-Extract(salt, ikm)`, `HKDF-Expand(prk, info, L)`, and `HKDF-SHA256(ikm, salt, info, L)` use SHA-256 per [RFC 5869]. In particular, `HKDF-Extract(salt, ikm) = HMAC-SHA256(salt, ikm)`. `HKDF-SHA256` extracts a 32-byte `prk` and expands it to `L` bytes.
- `AEAD-Seal(key, nonce, aad, plaintext)` and `AEAD-Open(key, nonce, aad, ciphertext_and_tag)` use `ChaCha20-Poly1305` [RFC 8439] with a 32-byte key, 12-byte nonce, and 16-byte tag appended to the ciphertext.
- Double-quoted literals such as `"CWIR-v1-carrier-user"` are exact ASCII bytes without an implicit terminator. An explicit NUL is `\0` (`0x00`).
- Unless a field defines extension rules, senders MUST zero reserved bits and receivers MUST treat undefined message types and illegal flag combinations as protocol errors.

### 2.2 Cryptographic primitives and domain separation

Cage Wire v1 fixes `SHA-256`, `HMAC-SHA256`, `HKDF-SHA256`, and `ChaCha20-Poly1305` and uses the following constants.

HKDF-Expand purpose labels contain exactly six ASCII bytes. Bytes 1–4 identify `CWIR`, byte 5 is version character `1`, and byte 6 selects the purpose below. There is no trailing `\0`.

| Constant | ASCII or hex value | Size | Purpose |
| :--- | :--- | ---: | :--- |
| `PROTOCOL_VERSION` | `0x01` | 1 B | Wire v1 version byte |
| Negotiated ALPN | `"http/1.1"` or none | 8 B / 0 B | Outcomes permitting the Wire handshake envelope |
| `EXPORTER_LABEL` | `"EXPORTER-cage-wire-v1"` | 21 B | TLS 1.3 exporter label |
| `UID_MASK_SALT` | `"CWIR-v1-carrier-uid"` | 19 B | User UUID mask salt |
| `USER_KEY_SALT` | `"CWIR-v1-carrier-user"` | 20 B | Salt for the long-term `user_key` |
| `CTX_DOMAIN` | `"CWIR-v1-carrier-direct\0"` | 23 B | Connection context hash prefix |
| `AUTH_INFO_PREFIX` | `"CWIR1a"` | 6 B | Info prefix for `auth_key` |
| `SETTINGS_INFO_PREFIX` | `"CWIR1p"` | 6 B | Info prefix for the server proof key `settings_key` |
| `EARLY_INFO_PREFIX` | `"CWIR1e"` | 6 B | Info prefix for `early_key` |

Distinct exporter labels, HKDF salts, context domain prefixes, and protocol-specific HKDF-Expand labels separate every Wire and Cable subkey even when both protocols share a user UUID and PSK.

### 2.3 Target addresses, `TargetBlock` encoding, and resolution

These rules cover all flow targets, including `OPEN` destinations, multi-target UDP destinations, and downstream reply sources. They exclude `service_id` and HTTP handshake request targets.

#### 2.3.1 Address types and input normalization

1. **Binary addresses and IPv4-mapped IPv6**
   - Encode IPv4 and IPv6 in network byte order using 4 and 16 bytes respectively.
   - Senders MUST accept textual IPv4 literals only as four `.`-separated ASCII decimal components in `0..=255`, and MUST NOT allow leading zeros except for a single `'0'` (applying the same rule to dotted-decimal suffixes in textual IPv6; see [RFC 3986 §7.4]). Nonstandard numeric forms (including abbreviated `127.1`, single-integer `2130706433`, zero-prefixed `0177.0.0.1` or `1.1.1.01`, and hexadecimal `0x7f000001` or `127.0.0.0x1`) MUST be rejected directly at input. When parsing textual IPv6 literals, senders accept only bare [RFC 4291] representations; they MUST reject inputs carrying brackets (e.g., `"[2001:db8::1]"`) or zone identifiers (e.g., `"fe80::1%eth0"`) and MUST NOT strip them implicitly.
   - Senders MUST encode IP literals using the corresponding binary type and MUST NOT put them in a domain field.
   - Before encoding either direction, including reply sources on dual-stack UDP sockets, senders MUST reduce IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) [RFC 4291 §2.5.5.2] to four-byte IPv4. Receivers MUST treat a 16-byte IPv6 field beginning with `00 00 00 00 00 00 00 00 00 00 ff ff` as a protocol error.

2. **Client domain input**
   - Senders MUST reject any Unicode `White_Space` character or general category `Cc` control and MUST NOT trim whitespace implicitly.
   - After excluding IP literals, process domain input in this order.
     1. Replace separators `U+3002`, `U+FF0E`, and `U+FF61` with ASCII `.` (`0x2E`).
     2. Strip at most one trailing root dot `.`; if the resulting name is empty or contains any empty label (including a leading dot, remaining trailing dot, or consecutive dots `..`), the sender MUST reject it locally.
     3. Apply nontransitional [UTS #46] (`Transitional_Processing = false`) `ToASCII` to each label containing non-ASCII bytes with `UseSTD3ASCIIRules = false`, `CheckHyphens = false`, `CheckBidi = true`, `CheckJoiners = true`, and `VerifyDnsLength = false` (length and allowed ASCII characters are checked uniformly in step 4 under §2.3.2); if conversion fails, yields an empty string, or produces `.`, the sender MUST reject it locally. ASCII-only labels need no IDNA conversion.
     4. Lowercase all ASCII capitals and validate byte by byte under §2.3.2. On failure the sender MUST reject locally and MUST NOT send the converted result as an IP address.

#### 2.3.2 Domain syntax on the wire

A domain MUST contain `1..=253` bytes in one or more labels separated by `.`. Without the root dot this is two bytes shorter than DNS wire encoding [RFC 1035 §2.3.4].

- Each label MUST contain `1..=63` bytes drawn exclusively from `[a-z0-9_-]`.
- The rightmost label (including a sole label) MUST NOT match `[0-9]+` or `0x[0-9a-f]*` in full. This excludes even bare `0x`, consistent with the WHATWG URL ends-in-a-number test.
- Receivers MUST use only these byte rules. They MUST NOT rewrite names or reinterpret them as IP addresses. Labels starting with `xn--` undergo the same ASCII checks. Punycode or Unicode decoding MUST NOT influence acceptance. Uppercase, leading or trailing dots, empty labels, and non-ASCII bytes are protocol errors.

#### 2.3.3 Binary `TargetBlock` (`5..=257` bytes)

Wire encodes an address and port in a self-delimiting `TargetBlock`.

```text
TargetBlock = atyp(1) || address(variable) || port(2)
```

| `atyp` | Type | `address` layout and length | Direction and constraints | Total `TargetBlock` size |
| :--- | :--- | :--- | :--- | ---: |
| `0x01` | IPv4 | 4 bytes in network order | Both directions | 7 B |
| `0x02` | Domain | `dom_len(1) \|\| ascii_domain(1..=253)` | Upstream only. MUST NOT encode downstream UDP reply sources | `5..=257` B |
| `0x03` | IPv6 | 16 bytes in network order | Both directions; MUST NOT carry the `::ffff:0:0/96` prefix | 19 B |

- `port` (`u16_be`) is the destination or source port. It MUST be in `1..=65535`, and MUST NOT be `0`.
- The boundary of a single `TargetBlock` is uniquely determined by `atyp` (plus `dom_len` when `atyp = 0x02`) and the trailing two-byte port; parsing within a field whose length is specified separately MUST NOT leave any trailing bytes.

#### 2.3.4 Server resolution and outbound policy

- Servers MUST resolve domains as absolute names by default and MUST NOT append local DNS search suffixes automatically. Exact static host matches are allowed. Only explicitly configured intranet gateways MAY qualify single-label names under administrator policy.
- Before initiating a TCP connection or sending a UDP datagram, the server MUST check the actual selected target IP address and port against outbound policy—whether obtained from a client binary IP literal, local static mapping, DNS cache, or live DNS resolution (checking mapped addresses as restored IPv4); when falling back or rotating to another candidate endpoint, the server MUST re-run the policy check on the new candidate.
- Upon receiving an invalid address encoding violating §§2.3.1–2.3.3, the receiver MUST treat it as `STATUS_PROTOCOL_ERROR` and close the carrier, and MUST NOT resolve the address or contact the target. If resolution of the target domain itself fails, a fixed-target request returns `OPEN_ERROR(STATUS_DNS_FAILED)`. If the failure is confirmed to be an outage of the proxy node's own resolver service, it returns `OPEN_ERROR(STATUS_PROXY_FAILED)`. Multi-target UDP associations discard only the affected datagram per §6.4.

---

## 3. Outer transport, connection authentication, and takeover

### 3.1 Outer TLS 1.3, ALPN, and ECH

- **TLS and certificates.** Both peers MUST use TLS 1.3 [RFC 8446]. By default clients MUST verify the server certificate and identity. Peers MAY resume sessions but MUST NOT use 0-RTT early data.
- **Algorithms.** Outer TLS 1.3 handshakes SHOULD prefer hybrid post-quantum key exchange (such as `X25519MLKEM768`); CA keys in the server certificate chain SHOULD NOT use ECDSA P-256 (P-384 or stronger is recommended).
- **ALPN.** Clients advertise only `"http/1.1"` by default and MAY omit the ALPN extension [RFC 7301]; clients SHOULD advertise only protocols they actually implement. Only when the handshake negotiates `"http/1.1"` or no ALPN may the Wire handshake envelope be sent; if TLS negotiates `"h2"` or any other protocol, the client MUST speak that protocol or close the connection, and MUST NOT send any Wire bytes.
- **ECH.** Outer TLS 1.3 MAY enable Encrypted Client Hello (ECH) [RFC 9849], supporting public-key discovery via DNS `HTTPS` records and retry upon rejection; ECH retries MUST preserve full certificate verification and MUST complete before any application payload is committed.

### 3.2 Context hash and connection keys

After each TLS 1.3 handshake, including resumption, both peers MUST export a 32-byte connection binding `tls_exporter_32B` per [RFC 8446 §7.5] with `label = "EXPORTER-cage-wire-v1"`, `context = ""`, and `length = 32`.

Let `service_id` be a nonempty UTF-8 service identifier configured identically byte for byte (`1..=65,535` bytes), `user_id_16B` a 16-byte binary UUID in network order [RFC 9562 §4], and `psk` a high-entropy random 32-byte pre-shared key. Derive the context digest and connection subkeys from raw bytes as follows.

```text
ctx            = "CWIR-v1-carrier-direct\0" || lp(service_id) || tls_exporter_32B
ctx_hash_32B   = SHA-256(ctx)

uid_mask       = HKDF-SHA256(ikm = tls_exporter_32B, salt = "CWIR-v1-carrier-uid", info = ctx_hash_32B, L = 16)
masked_user_id = user_id_16B XOR uid_mask

user_key       = HKDF-SHA256(ikm = psk, salt = "CWIR-v1-carrier-user", info = user_id_16B, L = 32)
carrier_prk    = HKDF-Extract(salt = tls_exporter_32B, ikm = user_key)

auth_key       = HKDF-Expand(prk = carrier_prk, info = "CWIR1a" || ctx_hash_32B, L = 32)
settings_key   = HKDF-Expand(prk = carrier_prk, info = "CWIR1p" || ctx_hash_32B, L = 32)
early_key      = HKDF-Expand(prk = carrier_prk, info = "CWIR1e" || ctx_hash_32B, L = 32)
```

Generate at most one `AuthHeader` per TLS connection. The server allows one verification on the first request only. Sequential reuse MUST NOT repeat authentication. Reauthentication MUST use a new TLS connection and fresh `tls_exporter_32B`.

### 3.3 `AuthHeader` (36 bytes)

#### 3.3.1 Wire layout

```text
AuthHeader(36) = masked_user_id(16) || auth_ciphertext(4) || auth_tag(16)
AuthMeta(4)    = version(1) || auth_flags(1) || pad_len(2)
```

- Compute `auth_ciphertext || auth_tag = AEAD-Seal(key = auth_key, nonce = 0x00 * 12, aad = ctx_hash_32B || masked_user_id, plaintext = AuthMeta)`. The AAD is exactly 48 bytes.
- In HTTP/1.1 headers, encode `AuthHeader` as unpadded `base64url`, exactly **48 ASCII characters** from `[A-Za-z0-9_-]`.

#### 3.3.2 `AuthMeta` fields

- `version` (1 B) MUST equal `0x01`.
- `auth_flags` (1 B) and `pad_len` (`u16_be`) have the following combinations.
  - `0x00` (`STANDBY`) authenticates and requests standby without an immediate `OPEN`. `pad_len` specifies `0..=2048` random bytes after `\r\n\r\n`. After takeover the server skips and discards them. Verify `CarrierSettings` and obtain positive `idle_ttl_secs` before the first `OPEN`.
  - `0x01` (`INITIAL_OPEN`) opens immediately. `pad_len` MUST equal `0x0000`. The protected sequence in §4.1 follows `\r\n\r\n` immediately.
  - Any other `auth_flags` value (`0x02..=0xFF`) or `pad_len` violating these constraints (such as `> 2048` under `STANDBY`, or nonzero under `INITIAL_OPEN`) MUST be rejected.

#### 3.3.3 User lookup and constant work during rotation

- Compute `user_id_16B = masked_user_id XOR uid_mask` and look up exactly one principal by UUID. If `user_id_16B` identifies multiple principals the server MUST reject the ambiguous credential.
- During rotation a server MAY accept the current PSK and one distinct previous PSK. Deduplicate identical keys. For every attempt the server MUST run equal derivation and `AEAD-Open` work across all supported slots, filling empty slots and unknown UUIDs with local dummy keys. Finish all slots before accepting exactly one real match. Derive `settings_key` and `early_key` from that slot.
- Authentication binds the carrier to one principal. Peers MUST NOT change users during its lifetime.

### 3.4 HTTP/1.1 handshake envelope, routing, and takeover

#### 3.4.1 Request headers and limits

Shared and dedicated listeners use a complete HTTP/1.1 `GET` header section to carry the 48-character `AuthHeader`. Defaults are `/` and `Authorization: Bearer <48-char-base64url>`.

```http
GET / HTTP/1.1\r\n
Host: wire.example.com\r\n
Authorization: Bearer <48-char-base64url>\r\n
\r\n
```

- **Request line, `Host`, and size limits.** The request method MUST be `GET`, the HTTP version MUST be `HTTP/1.1`, and the request MUST contain exactly one nonempty `Host` header field [RFC 9112 §3.2]. Total length from the first byte of the request line through the final byte of `\r\n\r\n` inclusive MUST NOT exceed `8,192` bytes, and the total number of header fields MUST NOT exceed `64` (read-ahead bytes after `\r\n\r\n` in the same network read do not count toward this limit). Servers MUST support both maxima. Clients MUST NOT send an HTTP request body and MUST NOT include `Content-Length` or `Transfer-Encoding` in handshake headers.
- **Exact request-target matching.** The handshake path is the raw `origin-form` request target from the `GET` request line—the raw path starting with `/` plus any optional literal `?` and raw query string (excluding separating spaces and `#` fragment identifiers). The client sends it verbatim as configured, and the server compares the entire byte sequence for an exact match and MUST NOT perform percent-decoding, slash folding, case conversion, or query-parameter splitting or reordering. This path is used solely for ingress routing and does not participate in §3.2 key derivation.
- **Authentication header-name restrictions.** The authentication header name MUST be a nonempty HTTP field name (`token`), compared ASCII case-insensitively. It MUST NOT be `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Proxy-Connection`, `Keep-Alive`, `Upgrade`, `TE`, or `Trailer`. Clients MUST reject noncompliant configurations before initiating a connection. If a server is configured with a noncompliant authentication header name, it MUST treat requests as a route miss and fall back verbatim under §3.4.2 without attempting authentication or takeover.
- **Authentication header encoding and parsing.** Match both the authentication field name and the `Bearer` scheme ASCII case-insensitively. The server MUST require the configured authentication header to appear **exactly once** in the request headers (counting occurrences with undecodable values as well) and prohibit comma-combined multiple values. After stripping HTTP optional whitespace at both ends of the field value: with the default `authorization` header, both sender and receiver MUST use `Bearer <token>`; with a custom header name, the sender transmits bare `<token>` and the receiver MUST accept both bare `<token>` and `Bearer <token>`. Senders write a single ASCII space after the scheme name, while receivers allow one or more consecutive ASCII spaces. The token itself is case-sensitive and prohibits internal whitespace.

#### 3.4.2 Three stages of recognition, local rejection, and takeover

Servers may limit physical connections and unauthenticated handshake resources. Wire and [Cage Cable §3.4](./cage-cable-rfc.md) share three stages. For the first request on a new TLS connection the server MUST apply these boundaries. Neither `Content-Length` nor `Transfer-Encoding` alone may prevent authenticating valid credentials.

1. **Unrecognized traffic**
   - On timeout, premature close, over `8,192` bytes or `64` fields, invalid syntax, version other than `HTTP/1.1`, or missing, repeated or empty `Host`, shared ingress hands all bytes to ordinary HTTP/transport processing. It may return the prefix intact early for non-`GET` methods. Dedicated listeners without fallback close.
   - For parseable HTTP/1.1, apply the following if the request is not first, the method differs from `GET`, the target misses, configured `auth_header` violates §3.4.1, credentials are missing, repeated or malformed, a UUID maps to conflicting principals, or no real configured slot verifies `AuthHeader` with `AEAD-Open`. Dummy matches never count.
     - With subsequent HTTP routes or a fallback site, the server MUST pass original headers and all read-ahead bytes unchanged to ordinary HTTP handling. Charge no Wire quota and emit no Wire error. Subsequent requests remain HTTP.
     - Without a configured fallback site, the server MUST return a standard default HTTP `404` response (including `Date`, `Content-Length: 0`, and `Connection: close`, without `Alt-Svc`), then send TLS `close_notify` (with a brief bounded drain of any in-flight early bytes so a kernel `TCP RST` does not erase the response) and close the connection.
2. **Recognized before takeover**
   - The route matches and one real slot passes `AEAD-Open` but metadata is invalid, or two distinct rotation slots of the same user pass `AEAD-Open` ambiguously. Invalid `AuthMeta` includes `version != 0x01`, unknown `auth_flags` in `0x02..=0xFF`, or `pad_len` violating §3.3.2.
   - Because the server has cryptographic proof that the request carries protocol credentials, the local HTTP handler MUST directly return the same unified standard default HTTP `404` response (with `Connection: close`) and close the connection after sending TLS `close_notify` (with brief bounded draining); it MUST NOT contact any fallback site, MUST NOT forward any request headers or read-ahead bytes, and on shared ingress MUST NOT continue matching subsequent HTTP routes.
3. **After takeover**
   - Successful real-key authentication and `AuthMeta` validation transfer the entire connection to Wire. Connection-specific `tls_exporter_32B` and one authentication per connection provide freshness. No subsequent failure may fall back to HTTP. Never read an HTTP body or apply transfer decoding. Parse all bytes after `\r\n\r\n`, including read-ahead, as Wire.
   - `STANDBY` has no pending flow and may close on admission failure. `INITIAL_OPEN` may already have committed its first `OPEN`. On carrier or flow quota exhaustion or revoked authorization the server SHOULD, within handshake resources and the open deadline, send valid `CarrierSettings` (`idle_ttl_secs = 0`, clear `CAP_FLOW_REUSE`), read and verify the complete first protected `OPEN` without contacting the target, and return `NO_TARGET_ATTEMPT` with `OPEN_ERROR(STATUS_QUOTA_EXCEEDED)` or `OPEN_ERROR(STATUS_AUTH_REVOKED)` as applicable. Finish per §5.3.3. Set `DRAINING` only for actual draining (§3.5.2).
   - Resource exhaustion or read timeout permits closure. First-record authentication or framing failure requires closure, never a business rejection. Settings alone or EOF cannot prove no attempt.
4. **Per-flow admission.** After carrier admission, for each verified valid `OPEN` the server MUST check the user's current authorization status, target policy, concurrency quotas, and node draining state in real time. If credentials verify but user authorization has expired or been revoked, the server MUST return `OPEN_ERROR(STATUS_AUTH_REVOKED)` as a post-takeover flow rejection and MUST NOT fall back to the website.

### 3.5 `CarrierSettings` (once per carrier, `30..=2078` bytes)

After admission the server MUST send exactly one binary `CarrierSettings` without HTTP response headers.
- In `STANDBY` mode, the server first skips and discards `AuthMeta.pad_len` padding bytes after the handshake envelope; if the sent `idle_ttl_secs == 0`, the server closes the carrier directly after sending settings, and upon receiving `idle_ttl_secs == 0` the client MUST also close the carrier and MUST NOT send `OPEN`.
- In `INITIAL_OPEN` mode, the server MUST send `CarrierSettings` immediately and MUST NOT wait to read `OPEN`, early payload, target dial results, or `AEAD_END`; if `OpenResponse` is already ready, the server MAY coalesce the writes with settings first and the open response second.

#### 3.5.1 Wire layout

```text
SettingsBody(14) = version(1) || settings_flags(1) || capabilities(2) ||
                   idle_ttl_secs(2) || max_flows(2) || max_age_secs(4) || pad_len(2)
CarrierSettings  = SettingsBody(14) || settings_mac(16) || padding(pad_len)
```

- `settings_mac` (16 B) is Wire's `ServerProof`, proving key possession and authenticating `SettingsBody`. `OPEN_OK` or `OPEN_ERROR` separately reports target connection status. Take the first 16 bytes of `HMAC-SHA256(key = settings_key, data = AuthHeader_36B || SettingsBody_14B)`.
- The client MUST verify `settings_mac` in constant time before parsing fields in `SettingsBody` and MUST read and discard all `pad_len` trailing padding bytes; MAC verification failure, invalid fields, truncated padding, read errors, or handshake timeout MUST each immediately close the carrier.

#### 3.5.2 Fields and draining invariants

- `version` (1 B) MUST equal `0x01`.
- `settings_flags` (1 B):
  - Bit 0 (`0x01`), `DRAINING`, denies standby and new flows while the node drains.
  - Bits 1–3 (`0x0E`) are critical. v1 senders MUST clear them. Clients MUST close on any unknown set bit here.
  - Bits 4–7 (`0xF0`) are advisory. v1 senders MUST clear them. Clients MUST ignore unknown set bits here.
- `capabilities` (`u16_be`) advertises optional carrier features.
  - `0x0001` (bit 0), `CAP_FLOW_REUSE`, permits reuse after normal `TCP_CHUNKED` completion. Set only when `idle_ttl_secs > 0` and `max_flows >= 2`.
  - Bit 2 is assigned to an optional extension in Appendix A.
  - `0x0008` (bit 3), `CAP_UDP`, supports fixed-target `UDP` associations.
  - `0x0010` (bit 4), `CAP_UDP_MULTI_TARGET`, supports multi-target `UDP_MULTI` independently of `CAP_UDP`.
  - Bit 1 (`0x0002`) and bits 5–15 are reserved. Senders MUST clear them. Clients MUST ignore unknown capabilities and MUST NOT infer permission to request undefined extensions.
- `idle_ttl_secs` (`u16_be`) bounds the maximum idle seconds grantable for initial standby and each `READY`, and MUST satisfy `idle_ttl_secs <= max_age_secs`; `0` disables standby and carrier reuse.
- `max_flows` (`u16_be`) caps total `OPEN` requests accepted on this carrier and MUST be in `1..=65535`.
- `max_age_secs` (`u32_be`) MUST be positive. It limits seconds after authentication during which the carrier accepts new `OPEN`. Expiry leaves admitted flows unaffected.
- `pad_len` (`u16_be`) counts bytes after `settings_mac` in `0..=2048`. Both `settings_mac` and outer TLS authenticate this length. Padding MAY contain zeros or random bytes. Only TLS protects these bytes, excluded from `settings_mac`. Servers SHOULD submit the fixed 30-byte header and `pad_len` bytes together in one buffered TLS write to avoid two recognizable record lengths.
- **Draining (`DRAINING`)**
  - For both `STANDBY` and `INITIAL_OPEN`, if `CarrierSettings` sets `DRAINING = 1`, the server MUST set `CAP_FLOW_REUSE = 0` and `idle_ttl_secs = 0`.
  - In `INITIAL_OPEN`, if the server has already admitted the first flow, it MUST NOT set `DRAINING` in `CarrierSettings` (if draining starts after first-flow admission, `DRAINING` may be set in the subsequent `OpenResponse`). Conversely, if `CarrierSettings` sets `DRAINING = 1`, the server MUST still read and validate the first protected `OPEN` within the open timeout and MUST NOT admit it or contact the target; AEAD or wire-format errors on the first `OPEN` still take precedence and close the carrier as a protocol error, draining nodes need not clear capability bits such as `CAP_UDP` solely due to draining, and for requests passing syntax, authorization, and remaining checks the server MUST return `OPEN_ERROR(STATUS_DRAINING)` with `NO_TARGET_ATTEMPT`. Upon receiving settings with `DRAINING = 1`, the client MUST stop submitting new upstream records and wait directly for the rejection response without sending `AEAD_END`; if it subsequently receives `OPEN_OK`, it MUST treat that as a protocol error; settings alone (for example, settings followed immediately by EOF) do not trigger automatic retry under §7.

Capability advertisement MUST NOT change base framing. Only the base format is mandatory. Extensions must define modes, directions, request and grant mechanisms, effective boundaries, limits, and behavior without authorization. Senders MUST clear unimplemented or unassigned bits. Receivers MUST ignore unknown capabilities without enabling extensions.

---

## 4. Data protection and framing

### 4.1 Protected upstream records and `AEAD_END` during initial setup

Only the first flow on `INITIAL_OPEN` (`flow_seq = 1`) uses this inner AEAD upstream during setup. The first flow on `STANDBY`, all reused flows, and all downstream messages rely directly on outer TLS 1.3 without `early_key` or `AEAD_END`.

#### 4.1.1 Protected record format

```text
length  = u16_be(len(body))
nonce   = 0x00000000 || u64_be(early_seq)
aad     = ctx_hash_32B(32) || AuthHeader(36) || u64_be(early_seq)(8) || length(2)
record  = length(2) || AEAD-Seal(key = early_key, nonce = nonce, aad = aad, plaintext = body)
```

- `length` counts plaintext `body` bytes only (`0..=65,535`). AAD is `78` bytes including raw 36-byte `AuthHeader`. Each record adds `18` bytes (two-byte length and 16-byte tag).
- Both sides track `early_seq` implicitly from `0`, incrementing by `1` per record up to a maximum valid sequence number of `17`. First comes `OPEN`, then at most 16 payload records, plus optionally one separate protected `FIN` or `AEAD_END` record (mutually exclusive). Peers MUST NOT reuse a sequence number under the same `early_key`; on an underlying short write the sender MUST finish writing the same ciphertext, or MUST close the carrier if unable to finish.

| Position | Plaintext `len(body)` | Plaintext `body` and boundaries |
| :--- | ---: | :--- |
| `early_seq = 0` | `10..=265` B (multi-target), `15..=522` B (known fixed target), or `10..=522` B (unknown mode) | Complete §5.1 `OPEN` including padding, `flow_seq = 1`. Length equals `10 + target_len + pad_len` |
| Up to 16 payload records | `1..=65,535` B | Mode-specific early payload (§5.2 budget). Chunks and datagrams MUST NOT cross records. Last chunked record may end in upstream `FIN`. No `RAW_SWITCH` or second `OPEN` |
| Separate protected `FIN` | `4` B | `TCP_CHUNKED` only. Exactly `80 40 00 00` ends upstream and inner protection |
| `AEAD_END` | `0` B | Empty plaintext without type, data, or padding. Exactly `00 00` and a 16-byte tag, 18 bytes total |

Payload records in `TCP_CHUNKED` contain one or more complete `DATA` or `PADDED` blocks and optionally a single final empty upstream `FIN`. `TCP_RAW` carries application bytes. `UDP` and `UDP_MULTI` carry one or more complete datagram frames of the corresponding mode (§4.3). Outer TLS may split or combine protected records freely.

#### 4.1.2 Upstream protection transition

The client MUST first send a complete protected `OPEN` after the handshake envelope. Ready early payload is sealed separately and MAY immediately follow `OPEN` in a single write without flushing or waiting for a response between records. The client MUST NOT wait for not-yet-ready payload merely to coalesce writes. The server MUST verify the authentication tag and internal format of each record before accepting its payload or half-close. `AEAD_END` ends only inner AEAD protection in this direction; outer TLS remains active. `TCP_CHUNKED` continues chunked parsing, and only `RAW_SWITCH` under §5.4.2 upgrades it to raw mode. `TCP_RAW` and both UDP modes continue directly in the ordinary format of the selected mode once inner protection ends.

**On demand.** After fully verifying non-draining `CarrierSettings`, the client MUST NOT seal new protected application payload records and finishes writing already-sealed records in order. Receiving settings or `OPEN_OK` alone MUST NOT trigger `AEAD_END`, and the client MUST NOT trigger switching on a timer. While upstream remains protected, apply the following table.

| Event | Required client action |
| --- | --- |
| Verify non-draining `CarrierSettings` | Switching permitted. Continue pending data within §5.2 budget, otherwise wait for `OPEN_OK` |
| Fully verify `OPEN_OK` | Lift early limits and resume pending writes immediately without awaiting another application write |
| First ordinary data or legal control after permission | Prepend exactly one `AEAD_END`, optionally in the same write. Includes `RAW_SWITCH` and `ABORT` under §6.3.2 |
| Receive peer `RAW_SWITCH` | Coordinate per §5.4.2. Switch back in the opposite direction or half-close even without pending data |
| Normal `TCP_CHUNKED` write close | After all data send protected `FIN` to end upstream and protection without `AEAD_END` |
| Normal `TCP_RAW`, `UDP` or `UDP_MULTI` write close | Send TLS `close_notify` at a record boundary without `AEAD_END`. UDP also requires a datagram boundary |
| Draining settings, rejection, or abort | For draining await rejection (§3.5.2). On rejection or abort stop sending without supplying or awaiting a protection terminator |

**Ordering.** The protection boundary is determined by submission order on the ordered write path; write close must not overtake pending payload. On the normal path without draining settings, rejection, or abort, closing writes does not depend on settings or open results, though the client must still read and verify responses. A sealed protected `FIN` and `AEAD_END` are mutually exclusive. If `AEAD_END` submission has begun, the client must finish writing that ciphertext before handling subsequent writes or half-close in ordinary format, and must not add extra waiting time for coalescing.

**Reception.** If `AEAD_END` arrives before non-draining settings have been committed, the server must close the carrier. Sending settings, `OPEN_OK`, or downstream `RAW_SWITCH` never changes upstream parsing. The server must not switch on `00 00` alone, nor declare a setup timeout after flow open succeeds merely because the protection terminator has not yet arrived. Once the client finishes writing and the server verifies `AEAD_END`, ordinary format begins at the very next byte. Trailing bytes read together are processed once, and receivers must not require the marker and subsequent bytes to arrive simultaneously. Upon receiving a valid protected `FIN`, the server must propagate the half-close to the target immediately after target connection and ordered delivery of preceding data. Upstream closure neither affects downstream nor grants carrier reuse permission.

Only TLS-verified `close_notify` can end protected raw or UDP upstream ([RFC 8446 §6.1](https://www.rfc-editor.org/rfc/rfc8446.html#section-6.1)). Transport EOF without this alert, record truncation, authentication failure, or `close_notify` replacing chunked `FIN` is abnormal and closes the carrier. Preserve padding counters, block order, and early budgets continuously across records and transition points, without retrying under another parser.

### 4.2 Four-byte `TCP_CHUNKED` block header

Each `TCP_CHUNKED` block starts with a four-byte unsigned big-endian `word = (kind << 30) | param`. Receivers MUST handle arbitrary TLS splits and coalescing of headers and bodies and parse headers only at block boundaries. Senders MUST NOT wait for future data to fill blocks.

#### 4.2.1 Block types

| `kind` (top two bits) | Block | Low 30 bits (`param`) | Body |
| :--- | :--- | :--- | :--- |
| `00` | `DATA` | `data_len` in `1..=262,144` (256 KiB) | `data_len` raw TCP bytes |
| `01` | `PADDED` | `(data_len << 15) \| pad_len` with `data_len` in `1..=16,384` and `pad_len` in `0..=2,048` | `data_len` application bytes followed by `pad_len` discarded padding bytes |
| `10` | `CONTROL` | `(opcode << 22) \| (flags << 16) \| body_len` (§4.2.3) | `body_len` control bytes |
| `11` | `RAW_SWITCH` | `0` (word `0xC0000000`) | No body. Unframed `Raw` starts at the next byte in this direction (§5.4) |

#### 4.2.2 Initial `PADDED` padding

- `PADDED` is intrinsic to `TCP_CHUNKED`. Both peers MUST accept valid `PADDED` without negotiation. Sending is independent. Implementations SHOULD default to bounded `PADDED` shaping of small initial blocks both ways to obscure inner handshake lengths. Upstream MAY start during early data (§5.2), downstream only after `OPEN_OK`.
- Counters are tracked independently per flow and per direction: each direction sends at most **8** `PADDED` blocks whose cumulative application payload (`data_len`) MUST NOT exceed **32 KiB** (`32,768` bytes); once a direction sends its first ordinary `DATA` block, it MUST NOT send any further `PADDED` blocks on that flow.
- Record boundaries, `AEAD_END` and `OPEN_OK` neither reset counters nor restore eligibility. Ending padding resumes `DATA` without switching to `Raw`. Exclude padding and headers from payload accounting.

#### 4.2.3 `CONTROL` blocks

All six `flags` bits MUST be zero in v1. Unknown `opcode`, nonzero `flags`, wrong direction, or invalid body length is a protocol error.

| `opcode` | Control | Direction | `flags` | `body_len` and body |
| :--- | :--- | :--- | :---: | :--- |
| `0x01` | `FIN` | Both | `0` | Upstream `0`. Downstream defaults to `0`. Only an explicitly granted per-flow extension may supply a body within `0..=64` B (§6.2.1) |
| `0x02` | `READY` | S2C only | `0` | Fixed `2` B: `idle_ttl_secs` (`u16_be`, value MUST satisfy `0 < idle_ttl_secs <= CarrierSettings.idle_ttl_secs`) |
| `0x03` | `RETIRE` | S2C only | `0` | `1` B, `retire_reason` (below) |
| `0x04` | `ABORT` | Both | `0` | `1` B, nonzero `StatusCode`. Only after `OPEN_OK` on a chunked direction before committing `FIN` or `RAW_SWITCH` (§§5.3.2, 6.3.2) |

The one-byte `RETIRE` field `retire_reason` carries an optional diagnostic. Servers MAY always send `0`. Clients MUST NOT rely on nonzero codes for correctness.
- `0` — Normal completion without reuse.
- `1` — Flow (`max_flows`), age (`max_age_secs`), or byte limit reached.
- `2` — Node draining (`DRAINING`).
- `3` — Idle quota or local policy.
- `4` — Authorization revoked or expired.
- `>= 5` — Unspecified reason; receivers MUST treat these as valid unspecified retirement reasons and complete normal closure, and MUST NOT treat them as protocol errors.

#### 4.2.4 Block examples

| Block | Hex bytes including control bodies | Encoding |
| :--- | :--- | :--- |
| `DATA` (64 B payload) | `00 00 00 40` | `kind = 0`, `data_len = 64` |
| `DATA` (64 KiB payload) | `00 01 00 00` | `kind = 0`, `data_len = 65536` |
| `PADDED` (16 B data + 8 B padding) | `40 08 00 08` | `kind = 1`, `(16 << 15) \| 8 = 0x00080008` |
| `PADDED` (1 B `'a'` + one zero byte) | `40 00 80 01 61 00` | `kind = 1`, `(1 << 15) \| 1 = 0x00008001` |
| Empty `FIN` | `80 40 00 00` | `kind = 2`, `opcode = 1`, `flags = 0`, `len = 0` |
| `READY` (75 seconds idle) | `80 80 00 02 00 4b` | `kind = 2`, `opcode = 2`, `len = 2`, `ttl = 75` |
| `RETIRE` (normal, no reuse, reason 0) | `80 c0 00 01 00` | `kind = 2`, `opcode = 3`, `len = 1`, `reason = 0` |
| `ABORT(STATUS_CANCELLED)` | `81 00 00 01 30` | `kind = 2`, `opcode = 4`, `len = 1`, `code = 0x30` |
| `RAW_SWITCH` | `c0 00 00 00` | `kind = 3`, `param = 0` |

### 4.3 Fixed- and multi-target UDP framing and initial padding

`UDP` (fixed) and `UDP_MULTI` (multiple targets) encode whole datagrams in both directions and in early records. Never split a datagram. Ordinary frames incur no padding overhead. Early datagrams may use a common sentinel wrapper adding four structural bytes.

```text
UDP         = u16_be(dgram_len) || payload(0..=65,507)
UDP_MULTI   = u16_be(dgram_len) || TargetBlock(5..=257 upstream / 7 or 19 downstream) || payload(0..=65,507)
PADDED_UDP  = 0xFFFE || u16_be(pad_len) || OrdinaryDatagram || padding(pad_len)
```

Expanded layouts follow.

```text
Fixed target
  Ordinary: [dgram_len:2][payload]
  Padded:   [FF FE][pad_len:2][dgram_len:2][payload][padding]

Multiple targets
  Ordinary: [dgram_len:2][TargetBlock][payload]
  Padded:   [FF FE][pad_len:2][dgram_len:2][TargetBlock][payload][padding]
```

- **Ordinary frames**
  - `dgram_len` counts only UDP payload, `0..=65,507` (`0x0000..=0xFFE3`), including empty datagrams.
  - Initial two-byte big-endian values `0xFFE4..=0xFFFF` are outside the ordinary frame length range; except for the `PADDED_UDP` sentinel `0xFFFE` assigned here, all other undefined values (`0xFFE4..=0xFFFD` and `0xFFFF`) MUST close the carrier as a protocol error.
  - If a single payload received from a local inbound or external UDP socket exceeds `65,507` bytes (including `65,508..=65,527` bytes carryable over ordinary IPv6), the sender MUST drop the entire packet before encapsulation and MAY report a length error to the local caller. It must not truncate and forward the packet, terminate the association, affect other targets, or count dropped unsent packets toward sequence numbering below. Receive buffers must hold a full datagram or reliably detect truncation. Oversized frames received from the protocol peer remain wire-format errors.
  - `UDP_MULTI` omits `target_len`. Read `u16_be(dgram_len)`, use `atyp`, optional `dom_len` and two port bytes to delimit `TargetBlock` (§2.3.3), then read `dgram_len` payload bytes. Upstream `TargetBlock` specifies the destination (maximum frame `257 + 2 + 65,507 = 65,766` bytes). Downstream `TargetBlock` MUST specify actual source binary IP and port, never a domain (maximum `19 + 2 + 65,507 = 65,528` bytes).
- **Optional initial padding (`PADDED_UDP`)**
  - `PADDED_UDP` requires no negotiation. Both peers MUST accept and validate legal `PADDED_UDP` frames. Each chooses independently whether to send them.
  - Sentinel `0xFFFE` precedes `pad_len` (`u16_be`) in `1..=2,048` bytes. Zero or more than `2,048` is a protocol error.
  - `OrdinaryDatagram` is a complete ordinary `UDP` or `UDP_MULTI` frame for this direction (binary IP only for downstream `UDP_MULTI`). Inner `dgram_len` is restricted to `0..=16,384` bytes, including empty datagrams. Never nest padding. Reject `OrdinaryDatagram` starting with `0xFFFE` or any inner length over `16,384`. Maximum sizes in bytes are `4 + 2 + 16,384 + 2,048 = 18,438` fixed, `4 + 2 + 257 + 16,384 + 2,048 = 18,695` multi-target upstream, and `4 + 2 + 19 + 16,384 + 2,048 = 18,457` multi-target downstream.
  - Trailing `padding` is `pad_len` bytes long; the sender MAY fill it with all zeros or arbitrary random bytes (protected by inner AEAD or outer TLS 1.3), and the receiver MUST read and discard the full padding without checking byte values or delivering it to the application layer. Application traffic accounting still counts only the UDP payload, excluding sentinel, length fields, address block, and padding.
- **Padding window**
  - Only the first **eight** datagrams per association per direction may use `PADDED_UDP`.
    1. Count directions independently. One counter saturating at eight suffices, without a cumulative byte limit.
    2. Count ordinary, padded, and empty datagrams alike.
    3. Interleave ordinary and padded frames freely within the first eight. Unlike `TCP_CHUNKED`, an ordinary frame does not end eligibility and no 32 KiB cap applies.
    4. Datagram nine onward MUST use ordinary framing.
    5. All `UDP_MULTI` targets share the direction counter. Changing targets MUST NOT reset it.
    6. `CarrierSettings`, `AEAD_END`, `OPEN_OK`, protected record boundaries, and TLS fragmentation MUST NOT reset it.
    7. Upstream may send `PADDED_UDP` within the §5.2 early budget. Downstream must wait for `OPEN_OK`.
    8. Exceeding the first-eight-packet padding window, an invalid sentinel, zero padding length, length overflow, nested padding, an invalid `TargetBlock`, or any header/payload/padding truncation MUST close the carrier as a protocol error (a packet with truncated padding MUST NOT have its payload delivered to upper layers).
- During initial setup, if a single ordinary upstream multi-target frame cannot fit in one protected record (plaintext limit `65,535` bytes), the client MUST wait until after sending `AEAD_END` to transmit it whole; if it also exceeds the remaining early-data budget, the client MUST wait until receiving `OPEN_OK`.

### 4.4 Length and quota limits

| Parameter | Range or maximum | Violation |
| :--- | :--- | :--- |
| HTTP/1.1 headers / fields | ≤8,192 B including `\r\n\r\n` / ≤64 | No takeover (§3.4.2). Ordinary HTTP/transport handling or close for invalid headers, default 404 for valid HTTP/1.1 without fallback |
| `service_id` UTF-8 | 1..=65,535 B | Configuration error or authentication mismatch |
| `STANDBY` padding / `CarrierSettings.pad_len` | 0..=2,048 B | Reject authentication or close |
| `OpenHeader.pad_len` / `OpenResponse.pad_len` | 0..=255 B each (response 17..=272 B) | Truncation closes carrier as transport failure |
| Domain / label | 1..=253 / 1..=63 B | Close with `STATUS_PROTOCOL_ERROR` |
| `TargetBlock` / `OPEN` | 5..=257 B (reply IP 7 or 19 B) / fixed 15..=522 B, `UDP_MULTI` 10..=265 B, unknown 10..=522 B (`target_len` 0..=257 B) | Close with `STATUS_PROTOCOL_ERROR` |
| Initial protected sequence / plaintext | `early_seq` 0..=17 (≤16 payload records plus one terminator or switch) / ≤65,535 B | Close |
| Upstream per flow before `OPEN_OK` | ≤65,536 B (64 KiB) and ≤16 units plus one empty 4 B upstream `FIN` | Close |
| `DATA` | 1..=262,144 B (256 KiB) | Close with `STATUS_PROTOCOL_ERROR` |
| `TCP_CHUNKED PADDED` data / padding / directional quota | 1..=16,384 B / 0..=2,048 B / ≤8 blocks and ≤32,768 data bytes | Close with `STATUS_PROTOCOL_ERROR` |
| Logical `FIN` | 0 B upstream or unauthorized downstream, 0..=64 B per authorized extension downstream | Close with `STATUS_PROTOCOL_ERROR` |
| Ordinary UDP `dgram_len` | 0..=65,507 B (0x0000..=0xFFE3, undefined 0xFFE4..=0xFFFD and 0xFFFF) | Close with `STATUS_PROTOCOL_ERROR` |
| `PADDED_UDP` sentinel / payload / padding / eligibility | 0xFFFE / 0..=16,384 B / 1..=2,048 B / first eight per direction only, no nesting | Close with `STATUS_PROTOCOL_ERROR` |

---

## 5. Flow setup, capability negotiation, and raw transfer

### 5.1 `OpenRequest` and capability checks

For initial setup, seal the first `OPEN` (complete `OpenRequest`) with `early_key` inside record `early_seq = 0` (§4.1); the first `OPEN` (complete `OpenRequest`) on a `STANDBY` carrier and subsequent `OPEN` requests on recycled carriers (after verifying `CarrierSettings`) are protected directly by outer TLS 1.3 without inner encryption. At most one pending `OPEN` or one active flow may exist on a carrier at a time; a carrier MUST NOT have two pending `OPEN` requests or two active flows simultaneously.

#### 5.1.1 Wire layout (10-byte fixed header)

```text
OpenHeader(10) = flow_seq(4) || mode(1) || pad_len(1) || open_flags(2) || target_len(2)
OpenRequest    = OpenHeader(10) || TargetBlock(target_len) || padding(pad_len)
```

- `flow_seq` (`u32_be`): MUST be `1` on the first `OPEN`, and strictly increments by `1` on each subsequent reused `OPEN`, with no gaps or wraparound.
- `mode` (1 B) shares numbers with [Cage Cable §5.1.1](./cage-cable-rfc.md).
  - `0x00` — `TCP_CHUNKED` (Wire only)
  - `0x01` — `TCP_RAW` (`TCP` in Cable)
  - `0x02` — `UDP` (fixed, `UDP_FIXED` in Cable)
  - `0x03` — `UDP_MULTI` (multiple targets)
  - `0x04..=0xFF` — Unassigned modes. If `flow_seq` matches, `target_len` lies within valid structural bounds (`0..=257`), and the entire `OpenRequest` (`10 + target_len + pad_len` bytes) has been read in full—skipping `target_len` opaque target bytes and `pad_len` padding bytes without parsing v1 `TargetBlock` syntax, and for initial setup also authenticating the first protected record with an exact length match—the server MUST return `OPEN_ERROR(STATUS_UNSUPPORTED)` with `NO_TARGET_ATTEMPT` before any target operation and finish per §5.3.3; if `target_len > 257`, record length mismatches, or bytes are truncated, close the carrier immediately as a wire-format protocol error.
- `pad_len` (1 B) specifies `0..=255` trailing bytes. Any mode or carrier permits zeros or random bytes. Initial setup authenticates and encrypts padding with header and target in the first record. Standby and reuse use TLS. Read and discard all padding without charging early payload.
- `open_flags` (`u16_be`):
  - Bits 0–7 (`0x00ff`) are optional requests. `0x0002` requests end-of-flow transport telemetry (Appendix A) for `TCP_CHUNKED` only. `0x0001` is used by Cable for H3 Datagram and ignored by Wire. Receivers MUST ignore unknown or inapplicable optional bits without acknowledging them. Any new format depending on an optional capability takes effect only after explicit authorization; otherwise continue the same flow in base format.
  - Bits 8–15 (`0xff00`) are required. `0x0100` (bit 8), `NO_REUSE`, applies only to `TCP_CHUNKED`. Admission guarantees retirement after this flow without separate acknowledgment. Other defined modes already prohibit reuse and treat this bit as a protocol error.
  - Senders must clear undefined bits and request only features applicable to the selected mode. Across initial-open, standby, and recycled carriers, before issuing any `OPEN_ERROR` (including draining, revoked authorization, quota exhaustion, or unsupported capability/mode), the server MUST first read and validate the entire `OpenRequest` (`OpenHeader`, `TargetBlock`, and `padding`); malformed requests in defined modes close the carrier directly and MUST NOT elicit `OPEN_ERROR` carrying `NO_TARGET_ATTEMPT`. For requests passing base format, authentication, and admission checks, the server MUST inspect every required bit before any target operation or handoff, returning `OPEN_ERROR(STATUS_UNSUPPORTED)` with `NO_TARGET_ATTEMPT` when any unknown or unsupported required bit is set rather than opening a flow with that bit ignored. Early data remains restricted to the base formats of §§4.1 and 5.2.
- `target_len` (`u16_be`) gives the byte length of the immediately following target descriptor (excluding padding). When `mode = UDP_MULTI`, `target_len` MUST be `0` and `TargetBlock` is omitted (padding immediately follows the fixed header, so `OPEN` is `10 + pad_len` bytes); for the three known fixed-target modes, `target_len` MUST lie in `5..=257` and strictly equal the encoded length of the single `TargetBlock`; for unassigned modes (`0x04..=0xFF`), `target_len` is permitted in `0..=257` (read without interpreting its contents, returning `STATUS_UNSUPPORTED` after validation).

#### 5.1.2 Matching requests to carrier capabilities

When issuing the initial `OPEN` before `CarrierSettings`, clients MAY request the features below and implemented per-flow extensions. Once `CarrierSettings` is verified, subsequent `OPEN` may request only advertised capabilities. For valid admitted `OPEN` apply the following rules.

| Request | `CarrierSettings` bit | Not advertised | Supported |
| :--- | :--- | :--- | :--- |
| `mode = UDP` | `CAP_UDP` (`0x0008`) | Return `OPEN_ERROR(STATUS_UNSUPPORTED)` before dialing | Resolve and pin endpoint, establish fixed association |
| `mode = UDP_MULTI` | `CAP_UDP_MULTI_TARGET` (`0x0010`) | Reject with `OPEN_ERROR(STATUS_UNSUPPORTED)` before creating association; MUST NOT substitute fixed-target mode | Create association without an initial target |

Servers MAY acknowledge an optional extension only if advertised in `CarrierSettings`, requested in this `OpenRequest`, applicable, and successfully opened. Acknowledgment in `OpenResponse` remains discretionary and expires with the flow. Clients MUST treat invalid grants as protocol errors. Without a grant both sides continue in base format without another round trip or request.

### 5.2 Early data budgets and concurrent I/O

Once a complete `OPEN` has been verified (including initial record authentication) and admitted, the server MUST immediately start target DNS resolution and dialing (or create a targetless multi-target UDP association) and MUST NOT wait for subsequent early payload, `AEAD_END`, or upstream closure. Both peers MUST continuously read and process reverse traffic while sending; exhausting the early-data budget pauses only client payload writes.

- **Bytes and units.** From `OPEN` commitment until full valid `OPEN_OK` receipt allow `65,536` bytes (64 KiB) and `16` units upstream per flow. Count protected plaintext and ordinary payload after `AEAD_END` continuously. Neither verifying `CarrierSettings` nor switching resets budgets.
  - **Bytes.** Include four-byte headers, `PADDED` data and padding, ordinary UDP two-byte lengths and per-packet `TargetBlock` for multiple targets, and entire `PADDED_UDP` frames (`0xFFFE` sentinel, `pad_len`, `dgram_len`, `TargetBlock`, payload and padding). Exclude HTTP envelope, `OPEN`, protected two-byte lengths and 16-byte tags, `AEAD_END` and the sole four-byte empty upstream `FIN`.
  - **Units.** For `TCP_CHUNKED`, each complete `DATA` or `PADDED` block counts as 1 unit, and at most one empty upstream `FIN` is permitted without consuming a unit; in both UDP modes, each complete datagram frame (ordinary or `PADDED_UDP`, including empty datagrams) counts as 1 unit; `TCP_RAW` counts bytes only, independent of write calls or TLS records. Clients MUST NOT split a single block or datagram across protected record boundaries or early-data budget boundaries. Application traffic accounting still counts only application data or UDP payload.
- **Half-close allowance.** In `TCP_CHUNKED` an empty upstream `FIN` costs neither bytes nor units on any carrier. Append to the final protected payload (plaintext ≤65,535 bytes) or send separately even after 16 payload records. After switching but before `OPEN_OK` an ordinary empty upstream `FIN` remains legal. Reserve these extra four bytes exclusively for this control at a block boundary.
- **Server read-ahead and delivery boundaries.** Before committing `OPEN_OK`, the server limits upstream read-ahead to the same budgets; all protected payload records of an initial-open flow MUST still obey these budgets and record-count limits even if they arrive after the server has sent `OPEN_OK`. The server delivers buffered payload in order only after verifying each record in full and establishing the target connection or association; it discards buffered payload on rejection; if a subsequent early-data violation is detected after delivery begins, the server MUST immediately cancel any in-progress dial or close any established target connection and destroy the carrier (prior target access may already have occurred).

### 5.3 `OpenResponse` and status codes

Before sending any downstream application payload, the server MUST return the flow-open outcome in a single `OpenResponse` (`17..=272` bytes). `status == 0x00` indicates `OPEN_OK`, and `status != 0x00` indicates `OPEN_ERROR`. The client MUST validate the entire 17-byte response header and read and discard all `pad_len` padding bytes before accepting the outcome or delivering payload to upper layers; disconnection, timeout, truncated padding, or invalid header fields do not constitute a valid `OPEN_ERROR`.

#### 5.3.1 Wire layout

```text
OpenResponse(17..=272) = flow_seq(4) || status(1) || pad_len(1) || response_flags(2) ||
                         dns_us(4) || connect_us(4) || load_hint(1) || padding(pad_len)
```

- `flow_seq` (`u32_be`) MUST match the corresponding `OPEN` field `flow_seq`.
- `response_flags` (`u16_be`):
  - Bits 0–1 (`0x03`), `resolved_family`, encode the target address family on success or failure: `0` = unknown or inapplicable, `1` = IPv4, `2` = IPv6, `3` = reserved invalid (receiving `3` MUST be treated as a protocol error).
  - Bit 2 (`0x0004`) acknowledges a critical extension (Appendix A). Clients lacking support MUST reject this bit as a protocol error.
  - Bit 3 (`0x08`), `DRAINING`, indicates no new flows. Valid on success and failure, insufficient for retry.
  - Bit 4 (`0x10`), `LOAD_VALID`, validates `load_hint` without negotiation.
  - Bit 5 (`0x20`), `NO_TARGET_ATTEMPT` (§7.2), is permitted only on `OPEN_ERROR`; setting it on `OPEN_OK` MUST be treated as a protocol error.
  - Bit 6 (`0x0040`) is Cable-only `H3_DATAGRAM_ACK` and MUST be treated as a protocol error in Wire. Unknown set bits in reserved critical bits 7–11 (`0x0f80`) must be treated as protocol errors. Receivers must ignore unknown set bits in advisory bits 12–15 (`0xf000`). Senders must clear undefined bits.
- `dns_us` and `connect_us` (each `u32_be`) independently measure server target DNS resolution and TCP connect time excluding DNS, without negotiation.
  - Absent, inapplicable, or unmeasured phases MUST be written as `0xFFFFFFFF`.
  - Floor measured times to microseconds, saturating at `0xFFFFFFFE`. Write `0x00000000` below one microsecond.
  - Failed phases whose elapsed time was measured (for example, TCP refusal after 42 µs) MUST still report the measured value. Timing fields never establish the §7.2 no-attempt guarantee.
- `load_hint` (1 B) hints at active flow slot utilization. Set `LOAD_VALID` only with a known positive limit, using `min(255, floor(255 * admitted / limit))` (including measured `0x00`). Without `LOAD_VALID` the byte MUST equal `0x00`.
- `pad_len` (1 B at zero-based offset 5) counts `0..=255` trailing padding bytes after the 17-byte header; padding bytes MAY be all zeros or arbitrary random bytes protected by outer TLS 1.3, and both `OPEN_OK` and `OPEN_ERROR` may carry padding. Servers SHOULD submit the 17-byte header and `pad_len` padding bytes in a single coalesced write. When an initial-open server coalesces `CarrierSettings` (with padding), `OpenResponse` (with padding), and initial downstream payload into one write, the client MUST consume each segment in order by its declared length independently of outer TLS record boundaries.

#### 5.3.2 Shared `StatusCode` and directional constraints

`OpenResponse.status` and the `ABORT` block's `code` occupy one byte each. Both protocols use `0x00..=0xFF`. Zero indicates open success only.

| Code | Constant | Category | Meaning |
| :--- | :--- | :--- | :--- |
| `0x00` | `STATUS_OK` | Success | Only `OpenResponse.status`, never `OPEN_ERROR` or `ABORT` |
| `0x01` | `STATUS_DNS_FAILED` | Target (`0x01..=0x0F`) | DNS failure |
| `0x02` | `STATUS_UNREACHABLE` | Target (`0x01..=0x0F`) | Network or host unreachable |
| `0x03` | `STATUS_REFUSED` | Target (`0x01..=0x0F`) | Connection refused |
| `0x04` | `STATUS_TIMED_OUT` | Target (`0x01..=0x0F`) | Connect timeout |
| `0x05` | `STATUS_RESET` | Target (`0x01..=0x0F`) | Connection reset |
| `0x10` | `STATUS_POLICY_DENIED` | Admission (`0x10..=0x1F`) | Policy denies target |
| `0x11` | `STATUS_AUTH_REVOKED` | Admission (`0x10..=0x1F`) | Authorization revoked or expired |
| `0x12` | `STATUS_QUOTA_EXCEEDED` | Admission (`0x10..=0x1F`) | User or node quota exceeded |
| `0x13` | `STATUS_DRAINING` | Admission (`0x10..=0x1F`) | Node draining |
| `0x20` | `STATUS_PROTOCOL_ERROR` | Protocol (`0x20..=0x2F`) | Invalid framing, state, or field |
| `0x21` | `STATUS_UNSUPPORTED` | Protocol (`0x20..=0x2F`) | Unsupported capability, transport, or parameter combination |
| `0x30` | `STATUS_CANCELLED` | Cancellation (`0x30..=0x3F`) | Either direction, `ABORT` only. The entire range counts against neither target nor proxy |
| `0x40` | `STATUS_PROXY_FAILED` | Proxy failure (`0x40..=0x4F`) | Proxy cannot open or forward. Downstream `OPEN_ERROR` or `ABORT` only |
| `0x50..=0xFF` | Unassigned extensions | Unspecified | Preserve value and check event and direction |

Use `STATUS_PROXY_FAILED` for local socket exhaustion, failure of the node's own resolver service, or outbound component failure. Faults with clear target-side evidence—such as nonexistent domains or connection refusal—remain in the target range. Fault attribution does not prove whether the target was contacted. Unknown codes in the proxy-failure range inherit its directional and attribution rules and MUST NOT be taken to imply automatic retry eligibility.

Receivers MUST preserve the raw numeric value of unknown nonzero status codes and attribute them by range, applying the following event and directional restrictions uniformly to known and unknown codes (violating any restriction is a protocol error):
- **`OPEN_ERROR` (S2C only)** permits nonzero codes in `0x01..=0xFF` **except `0x30..=0x3F`** (all per-flow extension acknowledgment bits must be `0`). Upon receiving a valid `OPEN_ERROR`, the client MUST terminate the carrier and evaluate whether to retry under §7.
- **Downstream `ABORT` (S2C)** permits all nonzero `0x01..=0xFF`.
- **Upstream `ABORT` (C2S)** permits `0x01..=0xFF` except `0x01..=0x1F`, `0x21` (`STATUS_UNSUPPORTED`), and `0x40..=0x4F`. Unknown `0x30..=0x3F` codes count as cancellation.

#### 5.3.3 Bounded draining after `OPEN_ERROR`

After sending `OPEN_ERROR` the server SHOULD briefly drain outstanding early input within these bounds, then send TLS `close_notify` and close normally.
- **Standby or reused.** From the end of `OpenHeader` (10 bytes) allow `target_len + pad_len + 65,536` bytes plus four for chunked mode, at most `257 + 255 + 65,536 + 4 = 66,052` bytes. Deduct target, padding, and early bytes already read.
- **Initial open.** From the end of protected `OPEN` allow at most `65,536 + 4 + 17 × 18 = 65,846` bytes including overhead for 16 payload records and a separate terminator or switch. Deduct bytes already read.
- Stop draining and close the connection on timeout or peer EOF; the server MUST NOT wait indefinitely for `AEAD_END`.

### 5.4 Direct raw mode (`TCP_RAW`) and mid-flow upgrade (`RAW_SWITCH`)

#### 5.4.1 Direct `TCP_RAW`

Direct `TCP_RAW` (`mode = 0x01`) never uses four-byte block headers or `RAW_SWITCH`.

- Upstream enters a raw byte stream immediately after the complete `OPEN` (including all padding) on a standby or recycled carrier, or after `AEAD_END` on an initial-open carrier; the server MUST deliver upstream payload from protected records in order before delivering subsequent raw bytes. If closed early under §4.1.2, upstream remains closed.
- Downstream raw bytes follow complete `OPEN_OK` including padding. Never reuse this carrier.

#### 5.4.2 Upgrading `TCP_CHUNKED` to raw mode (`RAW_SWITCH`)

Each TCP direction tracks framing and completion independently.

```mermaid
stateDiagram-v2
    [*] --> Chunked
    Chunked --> LogicalFin: Send or receive complete logical FIN
    Chunked --> Raw: Send or receive RAW_SWITCH (0xC0000000)
    Raw --> PhysicalEof: Verified TLS close_notify
    Raw --> Truncated: Unauthenticated EOF or I/O failure
    Chunked --> Truncated: Close before complete logical FIN
    LogicalFin --> [*]
    PhysicalEof --> [*]
    Truncated --> [*]
```

- **Initiation.** For `TCP_CHUNKED` after sending (server) or validating (client) `OPEN_OK`, either direction with no `FIN` commitment, enough cumulative payload to reach its local threshold, and more pending data MAY send one `RAW_SWITCH` (`0xC0000000`) at a block boundary. Unframed `Raw` starts at the next byte. Vary thresholds per flow to avoid a fixed transition point. Receivers do not check them. Entering `Raw` and immediately sending TLS `close_notify` with zero raw bytes is valid.
- **Bidirectional independence.** `RAW_SWITCH` changes framing only in its own direction and needs no peer acknowledgment. Either direction may stream raw bytes immediately after sending `RAW_SWITCH` and MUST NOT require completion of the reverse upgrade first. A receiver MUST NOT pause receiving or delivering raw data in its direction because writing the reverse coordinated upgrade is blocked.
- **Interaction with upstream protection.** The server need not wait for upstream protection to end before upgrading downstream. In-flight protected payload, `FIN`, or `AEAD_END` may still arrive upstream and must continue to be parsed per §4.1.2. If upstream is still protected when the client sends `RAW_SWITCH`, the client MUST finish `AEAD_END` first and must not seal `RAW_SWITCH` inside a protected record.
- **Irreversible retirement and coordination.** Committing or receiving `RAW_SWITCH` permanently disables reuse. On peer `RAW_SWITCH` act immediately according to local write state without waiting for application data.
  1. If logical `FIN` has begun or finished commitment (including a sealed but unfinished protected `FIN`), finish writing the original block or record and then send TLS `close_notify`. The sender MUST NOT append `AEAD_END` or `RAW_SWITCH`.
  2. Finish an in-progress `RAW_SWITCH`. Once in `Raw` or after TLS write closure send no further marker. Even simultaneous switches use one per direction.
  3. Otherwise send `RAW_SWITCH` at the next complete block boundary and continue raw. On protected upstream finish sealed records, then write `AEAD_END` followed by `RAW_SWITCH`. If `AEAD_END` has started, finish that same record before `RAW_SWITCH` without resealing. Coalescing is legal. Verify the 18-byte `AEAD_END` before parsing four-byte `c0 00 00 00`.
  4. After peer logical `FIN`, finish reverse raw transmission and TLS write closure, then continue reading for TLS `close_notify` within the half-close idle timeout. Missing alert or payload after `FIN` is a protocol error.
- **Clean `Raw` EOF.** A `Raw` direction treats only TLS-authenticated `close_notify` as clean EOF; bare TCP `FIN`, `RST`, or truncated records MUST NOT be counted as normal completion.

---

## 6. Flow lifecycle, carrier reuse, and UDP associations

### 6.1 Independent states and carrier state machine

Implementations MUST track **flow state** and **carrier state** separately, together with independent **record-protection state** (`Protected` / `TLS-only`) and **data-framing state** (`Chunked` / `Raw`) for each direction:
- After verifying `CarrierSettings` and sending `AEAD_END` the client can be TLS-only upstream while still awaiting `OPEN_OK` in `Opening`.
- Once the server commits `OPEN_OK` the flow is Established or, after an early `FIN`, HalfClosed. Upstream remains Protected until §4.1.2 ends protection. Downstream may already be raw while upstream is protected and chunked. Early upstream closure persists.

The following states apply to one flow.

| Flow state | Transitions and permitted actions |
| :--- | :--- |
| `Idle` | No active flow. Client commitment of `OPEN` enters `Opening` |
| `Opening` | Await result. `OPEN_OK` enters `Established` or immediately `HalfClosed` if one direction ended. `OPEN_ERROR` enters `Closed` |
| `Established` | Bidirectional transfer. First clean TCP half-close enters `HalfClosed` while reverse traffic continues |
| `HalfClosed` | No payload on the finished direction. Clean reverse half-close enters `Closed` |
| `Closed` | Normal completion or `OPEN_ERROR`. Only §6.2.2 with valid `READY` permits carrier return to `Idle` |
| `Aborted` | Sending or receiving `ABORT`, protocol error or outer transport failure. Close without reuse |

In the carrier state machine, `Raw` covers direct raw mode or an upgrade in either direction. Determine actual boundaries separately per §§4.1.2 and 5.4.

```mermaid
stateDiagram-v2
    [*] --> TlsHandshake
    TlsHandshake --> PreAuth
    PreAuth --> HTTP: Stage 1 site routing or default 404
    HTTP --> [*]
    PreAuth --> Closed: Stage 2 local 404 / invalid headers / timeout
    PreAuth --> Claimed: Stage 3 identity and metadata verified
    Claimed --> Closed: Admission denied or resources exhausted
    Claimed --> Closed: STANDBY and idle_ttl_secs == 0
    Claimed --> Idle: STANDBY and idle_ttl_secs > 0
    Claimed --> Opening: INITIAL_OPEN protected first flow
    Idle --> Opening: Next valid OPEN
    Idle --> Closed: Expiry / revocation / draining / peer close
    Opening --> Closed: OPEN_ERROR or protocol or transport error
    Opening --> Chunked: OPEN_OK (TCP_CHUNKED)
    Opening --> Raw: OPEN_OK (TCP_RAW)
    Opening --> Udp: OPEN_OK (UDP / UDP_MULTI)
    Chunked --> ClosingFlow: First logical FIN complete
    Chunked --> Raw: RAW_SWITCH in either direction
    ClosingFlow --> Raw: RAW_SWITCH in remaining direction
    ClosingFlow --> Idle: Both directions cleaned up and READY sent
    ClosingFlow --> Closed: RETIRE / ABORT / transport error
    Chunked --> Closed: ABORT or transport error
    Raw --> Closed: Both close_notify alerts verified or failure
    Udp --> Closed: Both close_notify alerts verified or failure
    Closed --> [*]
```

### 6.2 TCP logical half-close and carrier disposition

#### 6.2.1 Logical `FIN`

- A logical `FIN` control block ends only the sending direction's application byte stream while the reverse direction may continue. The receiver MUST deliver all data preceding `FIN` in order to the local application or target socket before performing a write half-close on that socket. Once `FIN` is sent, that direction MUST NOT send any further blocks for this flow other than the server's single disposition control block under §6.2.2.
- **Upstream `FIN`**: `body_len` MUST be `0`. Send it immediately after all upstream payload has been sent, unaffected by remaining early-data budget. A protected `FIN` simultaneously ends upstream inner protection. While both directions remain in unupgraded `TCP_CHUNKED`, the client MUST NOT send outer TLS `close_notify` before receiving `RETIRE` (or voluntarily closing an idle carrier after receiving `READY`).
- Once the server observes clean target downstream EOF and flushes preceding downstream payload, it MUST immediately send downstream `FIN` and MUST NOT wait for reverse completion, extension collection, or a disposition decision. Downstream `FIN` has an empty body by default. Only when this flow has received explicit authorization under §5.1.2 may the server send a nonempty body per the extension (total length must not exceed `64` bytes). Receivers MUST validate the block header, body length, and body contents in full before accepting the half-close. An unauthorized nonempty body or invalid body is a protocol error.

#### 6.2.2 Disposition (`READY` / `RETIRE`) and truncation

After clean bidirectional completion of `TCP_CHUNKED` without upgrade, the server MUST follow the complete downstream `FIN` with exactly one separate carrier-wide disposition block.

| Downstream sequence | Result |
| :--- | :--- |
| `FIN` → `READY(idle_ttl_secs)` | Return to `Idle`. Client may send next `OPEN` before expiry |
| `FIN` → `RETIRE(retire_reason)` → TLS `close_notify` | Enter `Retired` and close normally. No further `OPEN` |

1. **Server prerequisites.** Before issuing `READY` or `RETIRE`, the server MUST have received the complete upstream `FIN` (and on initial setup MUST have verified the protected `FIN` or prior `AEAD_END`), delivered all upstream data to the target and completed target write half-close, observed clean target downstream EOF, sent and flushed preceding downstream payload in order, closed the target connection, and released active flow quota. If all prerequisites already hold when sending downstream `FIN`, the server MAY coalesce downstream `FIN` and the disposition block in one write without waiting, acknowledgment, or a separate flush between them; if downstream finishes first, send downstream `FIN` immediately and send the disposition block once all remaining prerequisites are met.
2. **Reuse eligibility.** Only when this `TCP_CHUNKED` flow opened successfully, `CAP_FLOW_REUSE` was advertised, `NO_REUSE` was not requested, neither `CarrierSettings` nor `OpenResponse` set `DRAINING`, neither peer upgraded to raw mode, no premature client TLS `close_notify` arrived after upstream `FIN`, and the server confirms valid user authorization and idle quota, no node draining, and remaining `max_flows` and `max_age_secs` capacity may the server send `READY` (the granted `idle_ttl_secs` SHOULD NOT exceed the carrier's remaining `max_age_secs`, and with less than `2` seconds of remaining lifetime the server SHOULD send `RETIRE(1)` directly rather than granting `idle_ttl_secs = 1`); otherwise the server MUST send `RETIRE` followed by TLS `close_notify` (if the client already sent an early TLS `close_notify`, the server must not occupy an idle-pool slot or send `READY`).
3. **Client pooling checks.** Upon receiving `READY` or `RETIRE`, the client MUST already have received and validated the complete downstream `FIN`, committed upstream `FIN`, and ended upstream protection. On `READY`, the client MUST also verify all observable reuse-eligibility conditions above, `flow_seq < max_flows`, and `0 < idle_ttl_secs <= CarrierSettings.idle_ttl_secs`. Premature, duplicate, or ineligible disposition blocks close the carrier as a protocol error. Only after the preceding flow's payload is delivered and `READY` validates may the carrier enter the idle pool (the client's local idle expiry must likewise be capped by `max_age_secs`; if the client declines pooling due to insufficient local margin or disabled reuse, it MUST close the idle carrier cleanly by sending TLS `close_notify`).
4. **Independent block truncation boundaries.** Receivers judge block boundaries solely from bytes authenticated and delivered by outer TLS. If downstream `FIN` was not delivered in full or its body failed validation, that direction did not finish cleanly. If both logical `FIN` blocks completed and application data was delivered, but the subsequent disposition block is missing or truncated, the client MUST preserve the completed flow outcome while recording a transport failure on the carrier and prohibiting pooling.

### 6.3 Idle closure, aborts, and pooling

#### 6.3.1 Ordering idle closure against a new `OPEN`

- Servers MUST serialize idle closure and acceptance of the next `OPEN`.
  - If closure is decided first (such as idle expiry or active eviction sending `close_notify`), the server MUST discard any late-read `OPEN` and MUST NOT admit it, resolve its target, dial, send packets, or hand it off downstream;
  - If the new `OPEN` is accepted first, the server MUST return `OpenResponse` through the normal flow-setup path and MUST NOT close the carrier as an idle connection.
- When a node enters graceful draining (`DRAINING`), the server SHOULD proactively send TLS `close_notify` to carriers still in `Idle`, including `STANDBY` carriers granted initial standby and recycled carriers granted `READY`, without waiting for the next `OPEN`. During idle periods the server MUST NOT insert the end-of-flow control block `RETIRE`. If a new `OPEN` was already accepted first, when rejecting solely due to draining and able to guarantee that no target access was attempted, the server SHOULD return `OPEN_ERROR(STATUS_DRAINING)` with `NO_TARGET_ATTEMPT` (§7.2). Admitted flows finish under normal rules, and no new idle grants are issued during draining.
- Clients SHOULD monitor connection closure while idle and evict closed carriers immediately. TLS `close_notify` carries no reason of its own. If it crosses a locally sent `OPEN`, the client MUST NOT infer from the alert alone that the server did not contact the target or retry automatically.

#### 6.3.2 Runtime abort (`ABORT`)

An `ABORT(code)` control block is permitted **only** after `OPEN_OK`, sent on a `TCP_CHUNKED` direction that has not yet begun committing logical `FIN` or `RAW_SWITCH` (using a nonzero `StatusCode` permitted for that direction under §5.3.2). Sending or receiving `ABORT` immediately aborts the entire flow and prohibits carrier reuse; if an in-progress block cannot be finished safely, this direction has already ended, raw mode is active, or the flow uses UDP, close the underlying carrier directly and MUST NOT inject a control block into a raw or half-closed direction.

#### 6.3.3 Pooling and resource management (informative)

- Prefer recently recycled carriers in a shared pool, newest first, then preauthenticated `STANDBY` carriers. On a miss start `INITIAL_OPEN` immediately without waiting for replenishment.
- Limit prewarming and retained recycled carriers separately. Recycled carriers count toward idle availability. A high retention ceiling need not drive prewarming.
- Servers measure expiry from sending `CarrierSettings` or `READY`. Clients set expiry when verifying `CarrierSettings` or decoding `READY`, subtracting conservative margin (e.g., 75 seconds server, at most 45 client) and applying local jitter. Replenish lazily and stagger connections. For standby or reused opens without initial payload consider nonzero `OpenRequest.pad_len` to reduce half-open races and periodic or tiny wake-up signatures.
- Limit physical connections, unauthenticated connections, authenticated idle carriers, `Opening`, active flows, and pre-dial buffering separately. On revocation or `DRAINING` promptly reject new `OPEN` and retire carriers.

### 6.4 UDP associations and bilateral closure

- **Fixed target (`UDP`)**: Before returning `OPEN_OK`, the server MUST complete any required domain resolution, outbound policy authorization, and target IP and port selection; on failure it returns the corresponding `OPEN_ERROR` directly and MUST NOT defer handling until the first datagram arrives. Throughout the association it sends only to that selected endpoint and forwards replies only from it, unaffected by external DNS changes (`OPEN_OK` does not guarantee remote reachability).
- **Multiple targets (`UDP_MULTI`)**: `OPEN_OK` confirms only that the association has been created on the server. The server resolves, authorizes, and routes per target; resolution failure, policy denial, or network unreachability for an individual target **drops only the affected packet** without affecting other packets in the association (invalid address or frame encoding still closes the carrier with `STATUS_PROTOCOL_ERROR`). Downstream packets carry the actual reply source's binary IP and port per packet; by default the server MUST forward replies only from endpoints to which this association has already sent packets, unless another source is explicitly permitted by policy.
- **Local ownership.** One association serves one local session with unambiguous reply ownership. Senders indistinguishable by remote address (e.g., two local ports querying one DNS server) MUST NOT share it. Neither mode guarantees a stable public source port.
- **Bilateral TLS `close_notify`**
  - Neither UDP mode uses logical `FIN` or `RAW_SWITCH`. Never reuse the carrier.
  - Client-first TLS `close_notify` at a complete packet boundary ends upstream only; the server MUST continue processing preceding packets and forwarding replies until downstream ends or the association expires due to inactivity.
  - When the server sends TLS `close_notify` first at a complete packet boundary due to idle expiry, the client MUST stop submitting new packets and close its write side promptly after finishing any packet already in progress. The server continues validating and discarding valid in-flight packets under the current format without forwarding them or extending the wait; the draining process MUST bound both time and byte count, and exceeding either permits aborting the connection.
  - Clean completion requires both peers to send TLS `close_notify` at packet boundaries and verify peer `close_notify`. Bare TCP EOF, truncation and authentication failure are abnormal.

---

## 7. Commitment and safe retry

### 7.1 Client submission state

Each attempt advances monotonically.

1. **NotSubmitted** — No `OPEN` bytes handed to the carrier write path. Policy may permit rerouting or retry. If the envelope was sent, regenerate authentication material on the new connection.
2. **PossiblySubmitted** — Enter before the first operation capable of writing `OPEN`. Partial write, timeout, disconnection, lost confirmation, zero downloaded bytes, or peer EOF / `close_notify` cannot exclude target access and MUST NOT trigger replay. Verified `CarrierSettings` alone does not change commitment.
3. **Confirmed** — Complete valid `OPEN_OK` including padding. Automatic replay prohibited.
4. **Rejected (`OPEN_ERROR`)** — End this attempt after validating `CarrierSettings`, matching `flow_seq`, legal `response_flags` and complete padding. Status alone proves nothing about target access. Retry depends on `NO_TARGET_ATTEMPT` under §7.2.

### 7.2 `NO_TARGET_ATTEMPT` guarantee and automatic retries

- **Server guarantee.** `NO_TARGET_ATTEMPT` (`response_flags` bit 5, `0x20`) is permitted only in the `OPEN_ERROR` returned for this attempt. Setting it guarantees that **this attempt has never initiated and will never initiate any external target DNS query, target dial, or target UDP transmission, and has never handed and will never hand the request to any downstream component that might perform such external actions**. Purely local static tables, local policy checks, and in-memory cache lookups do not affect this guarantee; once an external asynchronous refresh is triggered, the request is handed to an outbound executor, parallel work might continue, or execution progress is uncertain, the server MUST clear this bit (task cancellation cannot undo actions already performed). A zero bit provides no guarantee. When rejecting a request and able to provide this guarantee, the server SHOULD set `NO_TARGET_ATTEMPT`.
- **Client retry.** For `PossiblySubmitted` consider automatic retry only after fully validating the matching `OPEN_ERROR` with `NO_TARGET_ATTEMPT == 1`.
  - `STATUS_DRAINING` (`0x13`) MAY select another accepting node.
  - `STATUS_QUOTA_EXCEEDED` (`0x12`) permits backoff or rerouting only when permitted by local authorization and quota policy, and MUST NOT be used to bypass user quotas.
  - `STATUS_UNSUPPORTED` (`0x21`) requires an alternative preserving all mandatory semantics.
  - `STATUS_PROXY_FAILED` (`0x40`) MAY select another healthy node. This excludes unknown codes in the range and `ABORT`.
  - All other codes (including denial, revocation, target and unknown errors), rejection without `NO_TARGET_ATTEMPT`, truncated or invalid responses and `ABORT` MUST NOT trigger automatic replay.
- **Early-payload reconstruction and bounded retries.** Every automatic retry MUST be able to restore the original early payload, ordering, UDP datagram boundaries, and upstream half-close state in full, and MUST abandon retry if restoration is impossible. Total retry count and total retry duration MUST both be bounded; each new attempt tracks submission state independently, re-authenticates, and re-encapsulates, and MUST NOT reuse old ciphertext.

---

## 8. Security and privacy considerations

- **Channel binding and identity.** `AuthHeader`, `CarrierSettings` and `early_key` bind via `ctx_hash_32B` to the TLS 1.3 exporter and `service_id`. Masking removes the plaintext static UUID from the token. A TLS terminator knowing the exporter and `service_id` can recover the UUID by XOR without the PSK. Do not treat `service_id` as secret. Wire requires end-to-end TLS to the Wire server. For layer 7 CDNs use [Cage Cable](./cage-cable-rfc.md).
- **First flow.** `early_key` protects the upstream target and early payload. The `CarrierSettings` MAC proves server possession of the connection key, protecting target and initial plaintext during probing or accidental connection to another TLS server. Clients MUST verify `CarrierSettings` and finish `AEAD_END` before ordinary TLS-only data. `OpenResponse` and later `OPEN` on standby or recycled carriers rely on the same identity-bound TLS connection without additional PSK tags.
- **Shared ingress and trust.** A website may share the port with `http/1.1`. In §3.4.2 stage one, no real key verifies. Preserving headers and read-ahead keeps normal authorization (e.g., `Authorization: Bearer <JWT>`) and HTTP pipelining intact and avoids a credential-shape side channel from stripping headers. Stage two rejects invalid `AuthMeta` locally with 404 after real-key verification. Removed keys, inconsistent rollouts or duplicate authentication fields can still send original requests to fallback in stage one. Operators MUST control and trust fallback backends and SHOULD NOT use untrusted external sites. Prefer a dedicated non-root path or custom authentication header and redact credentials in upstream logs. Lengths, directions and timing remain observable. Handshake, settings, open and response padding, padded TCP chunks and initial UDP padding provide bounded shaping without guarantees of statistical concealment.

---

## 9. Interoperability vectors and conformance cases

These vectors were cross-checked against an independent cryptographic implementation and are solely for interoperability testing; they MUST NOT be used in production.

### 9.1 Derivation, authentication, and initial records

#### 9.1.1 Common inputs and chunked TCP `INITIAL_OPEN`

- **Common inputs**
  - `user_id_16B` = `07070707070707070707070707070707` (16 copies of `0x07`)
  - `psk` = `0909090909090909090909090909090909090909090909090909090909090909` (32 copies of `0x09`)
  - `service_id` = `"test"` (UTF-8, four bytes)
  - `tls_exporter_32B` = `0202020202020202020202020202020202020202020202020202020202020202` (32 copies of `0x02`)

- **Derived digests and keys**
  ```text
  ctx_hash_32B   = 54c62cc94edd3221dd41b4b04e503fd9a87104ad4fc51db74b01ada62b786ab5
  user_key       = 64f715654976d07b8fcfe3a0f66e35b5a5297471f2be743b8fefc9dbce616416
  carrier_prk    = 610301f86a7f459a929a2320ba6cb38493d3f1057768778f7a4297ebe10fd2f3
  auth_key       = ba570cceb4a2ec6bc634b0213273b024a01b3b337061d121bbb21adfe0760b1a
  settings_key   = 5953250613fb58e2c6164f514e55f2f85442e30edbfd266f9734cb036f510304
  early_key      = 66337f838733de8555338137bccb18be4959840342778318b96c72ba7b1bfbef
  uid_mask       = e8f70f2089fe4da7d8368fea1a8d3212
  masked_user_id = eff008278ef94aa0df3188ed1d8a3515
  ```

- **`AuthHeader`** with `AuthMeta` plaintext `01 01 00 00` (`version = 1`, `auth_flags = INITIAL_OPEN (1)`, `pad_len = 0`)
  - 36 bytes in hex — `eff008278ef94aa0df3188ed1d8a3515b72a8a4e1f1f523465595d52fa77d8e1a1ce4078`
  - 48 unpadded Base64URL characters — `7_AIJ475SqDfMYjtHYo1Fbcqik4fH1I0ZVldUvp32OGhzkB4`

- **`CarrierSettings`** with `version = 1`, `settings_flags = 0`, `capabilities = CAP_FLOW_REUSE (0x0001)`, `idle_ttl_secs = 75`, `max_flows = 128`, `max_age_secs = 900`
  - `pad_len = 0`, 14-byte `SettingsBody` — `01000001004b0080000003840000`
  - `pad_len = 0`, complete 30-byte `CarrierSettings` — `01000001004b0080000003840000e2bdbed29447631a3b70b21404d7ba8b`
  - `pad_len = 64`, fixed 30 bytes followed by 64 padding bytes — `01000001004b008000000384004088ce96e9ef2d4d7d0006930eee067a3f`
  - `pad_len = 2048`, fixed 30 bytes followed by 2048 padding bytes — `01000001004b0080000003840800f98d6b8e5fbbd7986ab0050d63455c2f`
  - Draining `CarrierSettings` with the same `AuthHeader`, `settings_flags = 0x01 (DRAINING)`, `capabilities = 0x0000`, `idle_ttl_secs = 0`, `max_flows = 128`, `max_age_secs = 900`, `pad_len = 0` — `0101000000000080000003840000001ff03b5211d38676dec00e0d7fa247`

- **Protected upstream sequence.** Send `flow_seq = 1`, `TCP_CHUNKED`, `open_flags = 0` targeting `1.1.1.1:443` in `OPEN`, then `hello` and `world` in two `DATA` blocks, then `AEAD_END` after success for the next ordinary block. Record sizes are 35, 27, 27 and 18 bytes. For `DATA("!")` append `00 00 00 01 21` immediately.

| `early_seq` | Plaintext `body` (hex) | Complete protected record `length \|\| ciphertext \|\| tag` (hex) |
| ---: | :--- | :--- |
| `0` | `00000001000000000007010101010101bb` | `0011628e41a3db9233d6d31a97e1b10c97417d3a4c8e85f2306fafda7d2ec6b8f7b22e` |
| `1` | `0000000568656c6c6f` | `00092744f3647fdce002be4671c168c3394a492e1e7e44f1426df9` |
| `2` | `00000005776f726c64` | `00095b626354ada85d3c09d3d12f595de09787d9fbda2ba1e8205f` |
| `3` | Empty (0 bytes) | `0000858443a21c66d279e683f61d9bd803bb` |

- **Corresponding `OpenResponse` examples**
  - `OPEN_OK` 17-byte header (`flow_seq = 1`, literal IP skips DNS so `dns_us = 0xFFFFFFFF`, connect under 1 µs so `connect_us = 0`, `pad_len = 255` followed by 255 padding bytes). With the 64-byte padded `CarrierSettings` above, downstream data begins at zero-based offset `30 + 64 + 17 + 255 = 366`.
    `0000000100ff0000ffffffff0000000000`
  - `OPEN_ERROR` complete 17-byte response (`flow_seq = 1`, unknown target status `0x06`, no acknowledgments or padding, both timings absent)
    `0000000106000000ffffffffffffffff00`

#### 9.1.2 Initial `UDP_MULTI` association

On a separate connection change only `tls_exporter_32B` to 32 copies of `0x03`. In `SettingsBody` change only `capabilities` to `0x0010` (`CAP_UDP_MULTI_TARGET`), with `pad_len = 0`. Before verifying settings send a 13-byte multi-target `OPEN` (`pad_len = 3`, padding `aa bb cc`) and a datagram to `1.1.1.1:53` with payload `ab cd`. After success wait until the next datagram to send `AEAD_END`. If repeated, the bytes immediately after the marker are `000201010101010035abcd`.

- `AuthHeader` (36 B): `d607d155fafb031364f3492b346724d9d7401d6c15ae533a95dcd3f2ba24943091f62776`
- `CarrierSettings` (30 B): `01000010004b008000000384000066c1788878767c21338804105e86c6cd`

| `early_seq` | Plaintext `body` (hex) | Complete protected record (hex) |
| ---: | :--- | :--- |
| `0` | `00000001030300000000aabbcc` | `000db722cf159bfa45a1e15e2c459c0c511fbf4064b27c312952c2fbd0cf25` |
| `1` | `000201010101010035abcd` | `000ba48afeed4ece8d6222eca6cfebb37323514a1f266b6ef97dce9d76` |
| `2` | Empty (0 bytes) | `0000bf1959d7af7e6e2295d9bdf1323dbaf8` |

#### 9.1.3 Standard UUID substitution

Change only `user_id_16B` in §9.1.1 to `00112233-4455-4677-8899-aabbccddeeff` (bytes `00112233445546778899aabbccddeeff`). With the same `AuthMeta` (`01 01 00 00`), the 36-byte `AuthHeader` is
`e8e62d13cdab0bd050af2551d650dced5cb87d3db61ac3377df51b4256eb2557f6107a64`

#### 9.1.4 Early half-close in chunked TCP

Change only `tls_exporter_32B` in §9.1.1 to 32 copies of `0x04`. The `AuthHeader` is `d41518039a3bfd9a3eb9f3566df0542d3409a6e7948b82722b4afa689d412cc9115d2e57`. The client finishes `hello` and closes writes before settings. Sequence 2 ends upstream protection. Omit `AEAD_END`.

| `early_seq` | Plaintext `body` (hex) | Complete protected record (hex) |
| ---: | :--- | :--- |
| 0 | `00000001000000000007010101010101bb` | `00114f7a77c9e2ac82e7ef2ae56d6e1c81c2969e2919847098f782e0f40e5cf33ec1f2` |
| 1 | `0000000568656c6c6f` | `00095a92e206654d44f80fdfea5aa110b2e943750815fdfb8171e4` |
| 2 | `80400000` | `00041937d811aeea7bfbc8a397ddb9bcde45f49e5d2f` |

#### 9.1.5 Optional initial padding for UDP and `UDP_MULTI`

- **Standalone UDP frames**
  - Fixed ordinary, unchanged payload `ab cd` — `0002abcd` (4 B)
  - Fixed padded, `ab cd` and four zeros — `fffe00040002abcd00000000` (12 B)
  - Fixed empty, two nonzero bytes `aa bb` — `fffe00020000aabb` (8 B)
  - Multi-target upstream to `1.1.1.1:53`, `ab cd` and three zeros — `fffe0003000201010101010035abcd000000` (18 B)
  - Multi-target downstream empty from `1.1.1.1:53` with padding `55` — `fffe000100000101010101003555` (14 B)

- **Independent protected `INITIAL_OPEN` sequence.** Change only `tls_exporter_32B` in §9.1.1 to 32 copies of `0x05`. Set `SettingsBody` field `capabilities` to `0x0018` (`CAP_UDP | CAP_UDP_MULTI_TARGET`), `pad_len = 0`.
  - `ctx_hash_32B`: `1a459f91c65bc68e104de5a1f2cece5408e02b4792b63f37e1d5c2fe8c3da51f`
  - `AuthHeader` (36 B): `1bfd17db1f338f146e77740668ec6bf442b52f6995ab86b441a1c9b6acc161df2287a3cf`
  - `CarrierSettings` (30 B): `01000018004b00800000038400008d04f4d9bcb227dc4f92bbb7f39f5f29`
  - At `early_seq = 0` send a 10-byte `UDP_MULTI` `OPEN`. At `early_seq = 1` send datagram 1 to `1.1.1.1:53` with `ab cd` and three zeros. At `early_seq = 2` combine ordinary empty datagram 2 to `nas:53` with padded empty datagram 3 to `1.1.1.1:53` (padding `55`). At `early_seq = 3` send `AEAD_END` followed immediately by padded datagram 4, `fffe0002000101010101010035420000` (16 B to `1.1.1.1:53` with `42` and two zeros). Datagram numbering continues to four.

| `early_seq` | Plaintext `body` (hex) | Complete protected record (hex) |
| ---: | :--- | :--- |
| `0` | `00000001030000000000` | `000a1c16fde952b2fbf4bebcfcb09609080e309da9180dc9a476aa6f` |
| `1` | `fffe0003000201010101010035abcd000000` | `0012cbbf28f646304dea89e01b43dc52cba51f3bee13157e1634cded68e64a49bfe816a5` |
| `2` | `000002036e61730035fffe000100000101010101003555` | `00172d0bcef25c8cb94f81e50b24c9df7b7e6fff1f928bb47e9ec09fcaee46ae9bca34d455141bd7d0` |
| `3` | Empty (0 bytes) | `00000fc529c034d6d47564ec849edbad5af5` |

### 9.2 Conformance and negative tests

| Case | Scenario and input | Expected behavior |
| :--- | :--- | :--- |
| `WIRE-CASE-01` | Change `service_id` (e.g., `"other"`) or `tls_exporter_32B`, flip a bit in `masked_user_id`, `SettingsBody`, first `OPEN` or early records, encrypt `AuthMeta.auth_flags = 0x02` with a valid key, or change `SettingsBody.version` to `0x02` and recompute MAC | Key/context/mask mismatch enters stage one (original HTTP or default `404` for valid HTTP/1.1). Real-key `AuthMeta.auth_flags = 0x02` enters stage two, local `404` only. Record or `SettingsBody` failures after takeover close immediately |
| `WIRE-CASE-02` | `GET /` followed by 48 Base64URL characters without complete HTTP/1.1 headers or `\r\n\r\n`. For `/sync?a=%2F&b=1` receive `/sync?b=1&a=%2F` or `/sync?a=%2f&b=1` | MUST NOT take over. Shared ingress hands original request and read-ahead unchanged to the site. Without fallback close non-HTTP input and return default `404` for valid path misses |
| `WIRE-CASE-03` | Initial `OPEN`, non-draining settings, no payload. Read only after `OPEN_OK` then write. Test `00 00` with incomplete or wrong tag, swapped or repeated records, split blocks and payload record 17 | No `AEAD_END` while reading. Send sequence 1 `AEAD_END` before first ordinary block. Close on all invalid variants without reparsing |
| `WIRE-CASE-04` | `CarrierSettings` and `OPEN_OK` arrive together during protected payload write without `FIN`. Test pending ordinary data or earlier `OPEN_ERROR` | On success finish original ciphertext. Stop at boundary if idle. Before new payload send `AEAD_END`. Deliver coalesced bytes once. On rejection send neither marker nor more data |
| `WIRE-CASE-05` | §9.1.1 draining `CarrierSettings` (`0101000000000080000003840000001ff03b5211d38676dec00e0d7fa247`) then (1) `0000000113000020ffffffffffffffff00` (2) `OPEN_OK` (3) EOF | No `AEAD_END` on draining settings. (1) Valid draining rejection with `NO_TARGET_ATTEMPT` permits retrying another node. (2) Protocol error, reject. (3) No guarantee, MUST NOT auto-retry |
| `WIRE-CASE-06` | `OpenResponse` (1) `0000000100000010ffffffffffffffff00` (2) set offset 7 to `40` (`0x40`) or offset 6 to `10` (3) `000000010000000000000000fffffffe00` (4) `0000000103020000ffffffff0000002a00aabb` with and without final `bb` (5) in `0000000113000020ffffffffffffffff00` change offset 7 to `00` or retain `20` and set offset 4 to `00`, or reject quota after external DNS | (1) Missing times, valid zero load. (2) Reject critical, ignore advisory. (3) Zero DNS, saturated connect. (4) `OPEN_ERROR(STATUS_REFUSED)`, DNS absent, refusal after 42 µs, two padding bytes; removing `bb` truncates. (5) Offset 7 `00` loses guarantee; offset 4 `00` (`OPEN_OK` with `NO_TARGET_ATTEMPT`) invalid; rejections after external DNS MUST NOT set the bit |
| `WIRE-CASE-07` | Early `40 00 80 01 61 00` with `open_flags` set to `0000`, `0001`, `0200`. After eight `PADDED` send ninth across `AEAD_END` or `OPEN_OK` | First two deliver only `61` without optional acknowledgment. Third returns `STATUS_UNSUPPORTED` with no attempt before target work. Ninth is protocol error |
| `WIRE-CASE-08` | (1) 17 empty datagrams (2) 16 records of one 4,096 B block each then standalone protected `80 40 00 00` (3) same control after 65,536 ordinary early bytes (4) use termination allowance for data or padding | Reject 1 and 4. Allow immediate close in 2 and 3. In 2 use sequence 17 without `AEAD_END` |
| `WIRE-CASE-09` | (1) Downstream `80 40 00 00` then later upstream `FIN` then separate `80 80 00 02 00 4b` (2) coalesce `80 40 00 00 80 80 00 02 00 4b` (10 B), EOF after 9 or 3 bytes with upstream and delivery complete (3) `80 40 00 00 80 c0 00 01 00` missing final byte (4) `80 41 00 02 00 4b`, `80 42 00 01 00`, `NO_REUSE` followed by `READY`, premature or duplicate disposition | (1) Pool if 75 seconds allowed. (2) Nine preserves result but transport fails without pooling. Three truncates downstream. (3) Complete flow with truncated disposition, no pooling. (4) Protocol errors |
| `WIRE-CASE-10` | No extensions, request `0x0002`, acknowledgment `0x0004`, downstream `FIN` of `80 40 00 00` or `80 40 00 03 7f 01 00` | Ignore request without acknowledgment. Reject unknown critical acknowledgment. Only empty `FIN` accepted even if nonempty structure is valid |
| `WIRE-CASE-11` | Downstream switch while (1) protected read-only client (2) writing `AEAD_END` (3) partial or complete protected `FIN` or committed reused `FIN` (4) simultaneous switches (5) as 1 with `RAW_SWITCH` then `78` while upstream stalls after one byte | Server sends `RAW_SWITCH` and raw bytes immediately while validating old upstream. 1–2 finish one `AEAD_END` then `RAW_SWITCH` without new payload. 3 finish `FIN` then only `close_notify` and drain downstream. 4 one `RAW_SWITCH` each. 5 deliver `78` before upstream unblocks then resume `AEAD_END` and `RAW_SWITCH` once each in order. Never pool |
| `WIRE-CASE-12` | `ABORT` direction (1) `81 00 00 01 00` or `OPEN_ERROR(0x30)` (2) C2S `ABORT` `81 00 00 01 22` (3) replace final byte with `21`, `40` or `4f` | (1) Reject zero and cancellation in `OPEN_ERROR`. (2) `0x22` and cancellation `0x31` legal in C2S `ABORT`. (3) `0x21` and `0x40..=0x4F` violate direction |
| `WIRE-CASE-13` | UDP (1) fixed resolution fails or client closes writes after complete query (2) multi-target `OPEN` `00000001030000000000` with `open_flags` set to `0100` or fixed `OPEN` `00000001020000000000` (`target_len = 0`) (3) upstream `000201010101010035abcd`, downstream `000001010101010035` and maximum `65,766` B upstream | (1) `OPEN_ERROR` during setup for DNS failure. Replies still allowed after half-close. (2) Reject both. (3) Send to `1.1.1.1:53` with `ab cd`, empty reply from same source. Maximum waits for `OPEN_OK` and required switch then sends whole |
| `WIRE-CASE-14` | (1) `BÜCHER.Example.` (2) wire `nas`, `db_01`, `163.com`, `0.pool.ntp.org`, `xn--` and four labels of `'a'` repeated `63, 63, 63, 61` times (`253` B) (3) `Nas`, `nas.`, `a..b`, raw UTF-8 `例子`, 254 B domain, 64 B label or domain `1.1.1.1` (4) inputs `127.1`, `2130706433`, `0177.0.0.1`, `0x7f000001`, `127.0.0.0x1`, `1.1.1.01`, `db.42`, `0x` (5) `nas:53`, longest domain `OPEN` and empty dual-stack reply `[::ffff:1.1.1.1]:53` vs IPv6 `00000000000000000000ffff01010101` | (1) `xn--bcher-kva.example` (2) valid, `nas` defaults to exact static or absolute `nas.` (3) wire errors (4) reject locally (5) `nas:53` encodes `02 03 6e 61 73 00 35`. Maximum `dom_len = fd` (`0xfd`), `target_len = 0101` (`0x0101`), `OPEN` sizes `267` or `522` B with 0 or 255 padding. Encode `::ffff:1.1.1.1` only as IPv4 `01 01 01 01` (empty reply `000001010101010035`). Reject mapped 16-byte IPv6 |
| `WIRE-CASE-15` | Claimed `INITIAL_OPEN` at logical quota, valid first record, wrong tag or half a record | For valid send nonreusable settings and `0000000112000020ffffffffffffffff00`. Never substitute quota rejection for verification in other cases |
| `WIRE-CASE-16` | `0000000140000020ffffffffffffffff00`, status changed to `41`, or guarantee removed | Only original permits automatic rerouting subject to §7.2. All proxy failures |
| `WIRE-CASE-17` | External IPv6 socket receives 65,510 B then small legal packet | Skip first, forward second. Peer declaration of 65,510 B closes with protocol error |
| `WIRE-CASE-18` | Delay settings. After raw or UDP early data send `close_notify`, break TCP, truncate tag before closing, or close chunked without `FIN` | First ends upstream cleanly while result and downstream remain readable. Others abnormal |
| `WIRE-CASE-19` | Verified settings (1) data within budget (2) idle until closing after success (3) pending beyond budget (4) rejection | (1) `AEAD_END` and payload allowed before result. (2) Close per §4.1.2. (3) Immediately send marker and data on verified `OPEN_OK`. (4) Stop. No marker in 2 or 4 |
| `WIRE-CASE-20` | Drain after standby grant or `READY`. Race close against next `OPEN` | Idle TLS `close_notify` without controls. Close first discards late request. Acceptance first requires response. Alert alone cannot authorize retry |
| `WIRE-CASE-21` | Downstream raw, first 17 bytes of upstream `AEAD_END` then last byte plus `c0 00 00 00 61`. Test bad tag or `RAW_SWITCH` inside protected chunk payload | Verify full tag before switching. Deliver `61` only. Both invalid cases close without delivering that record or later bytes |
| `WIRE-CASE-22` | Configure `CoNnEcTiOn` for credentials with matching path and read-ahead | Client rejects configuration. Server skips authentication and takeover, returns intact headers and read-ahead to HTTP |
| `WIRE-CASE-23` | Configure `uSeR-aGeNt` where client normally sends `User-Agent` | One occurrence with bare token succeeds. Duplicate fails |
| `WIRE-CASE-24` | Unknown `mode = 0x05` in `OPEN` with `target_len = 0`, `3`, `257` or `258` on `INITIAL_OPEN` and standby. Known `TCP_CHUNKED` with `target_len = 3` | Unknown `target_len` in `0..=257` fully verified returns `NO_TARGET_ATTEMPT` with `OPEN_ERROR(STATUS_UNSUPPORTED)` before target work then closes. Unknown `target_len = 258` or known `target_len = 3` immediately closes for protocol error without `OPEN_ERROR` |
| `WIRE-CASE-25` | `UDP` and `UDP_MULTI` optional initial padding: (1) mix ordinary, empty, and `PADDED_UDP` through packet eight both ways (including `dgram_len = 16,384 B` + `pad_len = 2,048 B`) across `CarrierSettings`, `AEAD_END`, `OPEN_OK`, and target changes (2) pad eighth vs ninth including after fast first-packet consumption (3) sentinel `0xFFE4`, `0xFFFD`, `0xFFFF`, `pad_len = 0` or `2,049`, padded `dgram_len = 16,385`, nested `0xFFFE`, downstream domain, or missing final padding byte (4) one extra packet after four `16,384 B` encoded padded frames exhaust `65,536 B` early budget or 16 packets (including padded/empty) exhaust unit budget | (1) Independent directional counters; deliver payload and discard padding through packet eight, counting only payload in traffic stats. (2) Eighth padded legal, ninth ordinary legal (up to `65,507 B`); ninth padded always closes carrier as protocol error even across targets, `AEAD_END`, `OPEN_OK`, or fast first-packet consumption. (3) Close carrier without delivering truncated payload. (4) Charge full encoded frame length against `65,536 B` and one unit against `16`; no splitting; overrun is a protocol error |

---

## 10. References

### 10.1 Normative references

- **[RFC 1035]** Mockapetris, P., "Domain names - implementation and specification", STD 13, RFC 1035, November 1987.
- **[RFC 2104]** Krawczyk, H., Bellare, M., and R. Canetti, "HMAC: Keyed-Hashing for Message Authentication", RFC 2104, February 1997.
- **[RFC 2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC 4291]** Hinden, R. and S. Deering, "IP Version 6 Addressing Architecture", RFC 4291, February 2006.
- **[RFC 4648]** Josefsson, S., "The Base16, Base32, and Base64 Data Encodings", RFC 4648, October 2006.
- **[RFC 5869]** Krawczyk, H. and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)", RFC 5869, May 2010.
- **[RFC 7301]** Friedl, S., Popov, A., Langley, A., and E. Stephan, "Transport Layer Security (TLS) Application-Layer Protocol Negotiation Extension", RFC 7301, July 2014.
- **[RFC 8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC 8439]** Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF Protocols", RFC 8439, June 2018.
- **[RFC 8446]** Rescorla, E., "The Transport Layer Security (TLS) Protocol Version 1.3", RFC 8446, August 2018.
- **[RFC 9112]** Fielding, R., Nottingham, M., and J. Reschke, "HTTP/1.1", STD 99, RFC 9112, June 2022.
- **[RFC 9562]** Davis, K., Peabody, B., and P. Leach, "Universally Unique IDentifiers (UUIDs)", RFC 9562, May 2024.
- **[RFC 9849]** Rescorla, E., Oku, K., Sullivan, N., and C. A. Wood, "TLS Encrypted Client Hello", RFC 9849, March 2026.
- **[UTS #46]** Davis, M. and M. Suignard, "Unicode IDNA Compatibility Processing", Unicode Technical Standard #46.
- **[WHATWG URL ends in a number]** WHATWG, "URL Standard — ends in a number checker", <https://url.spec.whatwg.org/#ends-in-a-number-checker>.

### 10.2 Informative references

- **[RFC 3986]** Berners-Lee, T., Fielding, R., and L. Masinter, "Uniform Resource Identifier (URI): Generic Syntax", STD 66, RFC 3986, January 2005.

---

## Appendix A. Optional extension assignments

These assignments prevent collisions. Base-only implementations clear these bits on send and apply field-specific unknown-bit rules on receipt. Extension implementations also follow the relevant specification.

| Extension | `CarrierSettings.capabilities` | `OpenHeader.open_flags` | `OpenResponse.response_flags` | Location |
| :--- | :--- | :--- | :--- | :--- |
| [Flow Trailer](./cage-wire-flow-trailer-rfc.md) | `0x0004` | `0x0002` | `0x0004` (critical) | Downstream `FIN` body |
