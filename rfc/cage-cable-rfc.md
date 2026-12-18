# Cage Cable Protocol Specification (Version 1)

**Version**: `0x01` (Cage Cable v1)\
**Status**: Release Candidate\
**Revision**: RC1

---

## Abstract

This document specifies version 1 of the Cage Cable protocol for carrying TCP byte streams and UDP datagrams, forming a complementary two-protocol suite alongside [Cage Wire](./cage-wire-rfc.md). Cage Cable targets network environments requiring concurrent multiplexing or traversal of layer 7 reverse proxies and CDNs.

Cage Cable runs over bidirectional streaming HTTP/2 and HTTP/3 POST requests, reusing native stream multiplexing and flow control, while also supporting single-flow-per-connection WebSocket over TLS (WSS). The protocol defines two deployment modes: Direct for end-to-end TLS/QUIC connections, supporting TCP raw-stream switching on HTTP/2 and HTTP/3 as well as optional HTTP Datagrams on HTTP/3; and CDN for deployments where an intermediary terminates outer TLS, enforcing bidirectional inner AEAD protection end to end.

---

## 1. Protocol overview and connection model

### 1.1 Design positioning and two deployment modes

Cage Cable is designed for everyday complex networks, lossy mobile links, and deployments traversing layer 7 reverse proxies or CDNs, prioritizing single-connection concurrent flow control and multiplexing over HTTP/2 and HTTP/3. Each request operates in one of two mutually exclusive deployment modes (a single server listening port MAY accept both modes simultaneously, disambiguating each inbound request via its cryptographic context):

1. **Direct mode**: The client connects directly to the server over TLS 1.3 (H2 or WSS) or QUIC (H3). Every POST request or WSS Upgrade binds the current connection's TLS Exporter, and the server uses `ServerProof` (§3.5) to prove possession of the key corresponding to that request. §5.4 specifies separately when reliable upstream ends inner protection and when downstream confirms target connection setup.
2. **CDN mode**: A layer 7 reverse proxy or CDN edge node terminates the client's outer TLS connection. Authentication binds the mutually configured `service_id` and raw request target `path_and_query`, while the server validates the timestamp window and performs atomic replay deduplication per §3.3.3. All Cable records in both upstream and downstream directions MUST use inner AEAD protection throughout the flow, with any downgrade prohibited.

### 1.2 Carriers and connection reuse scope

| Carrier and mode | How two flows are carried | Inner AEAD protection scope | Steady-state TCP format |
| :--- | :--- | :--- | :--- |
| **Direct H2 / H3** | Two concurrent POST streams on one connection | Upstream from `OPEN` through protection end | Raw |
| **Direct WSS** | Two separate WSS connections | Token only; no inner data records | Framed |
| **CDN H2 / H3** | Two concurrent POST streams on one connection | Bidirectional protection for each entire request | Framed |
| **CDN WSS** | Two separate WSS connections | Bidirectional protection for each entire connection | Framed |

### 1.3 Flow establishment (Direct H2/H3 TCP example)

The diagram below illustrates a flow where target dialing finishes after the server identity proof. Request headers, the separately sealed `OPEN`, and ready early payload may be coalesced into one write. After takeover, the server may either send response headers and the proof immediately or coalesce them with the first flow-open result message in the same write round (coalescing by default is recommended to hide fixed-size response echoes and target-dial timing).

```text
Client                                             Server
  |  POST + Token ---------------------------------->| Verify identity and stream ID, take over
  |  AEAD(OPEN) ------------------------------------>| Validate first message, admit, dial immediately
  |  AEAD(DATA) ------------------------------------>| Early data
  |<-------------------------- 200 + x-request-id(*) | May send early, or coalesce with first open result
  |  AEAD_END + upstream raw bytes ----------------->| Continue early data, sharing 64 KiB budget
  |<------------------------------ [OPEN_OK, TIMING] | Target connection established
  |<--------------------------- downstream raw bytes |
  |<=============== TCP byte stream ================>|
```

> `(*)` The default response proof header name is `x-request-id`; peers may configure another valid custom `proof_header` per §3.1.5.

- After verifying the proof, the client sends `AEAD_END` only when it first needs to transmit further upload payload. If upstream finishes earlier, the client directly sends a protected `FIN` and closes the request write side.
- Only after validating the complete success response does the client lift early-data limits, accept capability grants, and treat subsequent downstream bytes as a raw stream. Upstream may still remain in its protected phase at that point.
- On rejection the server returns `OPEN_ERROR` and discards early data. Even if upstream has already switched to raw bytes, the client must not infer connection success or replay automatically.

### 1.4 Design boundaries and non-goals

- **No TLS 1.3 / QUIC 0-RTT Early Data**: All request authentication and early data occur strictly after the outer secure handshake completes.
- Each POST request or successful WSS Upgrade **permits at most one** `OPEN`. Subsequent flows must use a new request.
- **No CONNECT or Extended CONNECT for gRPC carriers**: H2 and H3 use ordinary bidirectional streaming POST requests without a `:protocol` pseudo-header.
- **No in-band events on a raw direction**: Once a direction enters `Raw`, it carries no application `FIN`, `TIMING`, `ABORT`, or other protocol messages.

---

## 2. Conventions, cryptographic primitives, and target addresses

### 2.1 Requirements language and notation

The key words **MUST**, **REQUIRED**, **SHALL**, **MUST NOT**, **SHALL NOT**, **SHOULD**, **RECOMMENDED**, **SHOULD NOT**, **NOT RECOMMENDED**, **MAY**, and **OPTIONAL** in this document are to be interpreted as described in BCP 14 ([RFC 2119], [RFC 8174]) when, and only when, they appear in all capitals, as shown here.

This specification uses the following notation:

- `a || b`: Concatenation of byte sequences `a` and `b` in order.
- `u16_be(n)`, `u32_be(n)`, `u64_be(n)`: 16-, 32-, and 64-bit unsigned integers in big-endian (network) byte order.
- `lp(x)`: 16-bit length-prefixed encoding `u16_be(len(x)) || x` (`len(x) <= 65,535`).
- `base64url(x)`: Canonical URL-safe Base64 encoding per [RFC 4648 §§3.5, 5], **without** `=` padding characters; unused trailing bits MUST be zero (receivers MUST reject noncanonical encodings).
- Local PSK configuration accepts standard Base64 or Base64URL (each with or without padding) or 64 hexadecimal digits, decoding to exactly 32 bytes. Share links use 43 unpadded Base64URL characters. Configuration input allowances do not apply to wire authentication fields.
- `SHA-256(x)`: Standard SHA-256 hash function returning a raw 32-byte digest.
- `HKDF-SHA256(ikm, salt, info, L)` and `HKDF-Expand(prk, info, L)`: SHA-256 key extraction-and-expansion and single-phase expansion on a 32-byte uniform pseudorandom key `prk` per [RFC 5869].
- `AEAD-Seal` / `AEAD-Open`: Authenticated encryption and decryption with `ChaCha20-Poly1305` [RFC 8439] or `AES-256-GCM` [NIST SP 800-38D] (each using a 32-byte key, 12-byte nonce, and 16-byte authentication tag appended to the ciphertext).
- `quic_varint(n)`: Standard QUIC variable-length integer encoding per [RFC 9000 §16] (used for `quarter_stream_id` in §6.2.2 HTTP/3 Datagrams; receivers MUST accept valid nonminimal encodings allowed by RFC 9000).
- `qvarint(n)`: Canonical variable-length integer encoding per [RFC 9000 §16] **restricted to the shortest byte width** (used for §4.3 TLV lengths and Appendix A `TIMING` fields: `0..=63` uses 1 B and `64..=16,383` uses 2 B; nonminimal encodings such as `0x40 0x01` MUST be rejected).
- Double-quoted string literals (such as `"CCBL-v1-user"`) denote exact ASCII byte sequences with no implicit trailing NUL byte; an explicit NUL byte is written `\0` (`0x00`).

### 2.2 Cryptographic primitives and domain separation

- **Hash and KDF**: Fixed to `SHA-256` and `HKDF-SHA256` [RFC 5869].
- **Authentication Token metadata encryption**: Fixed to `ChaCha20-Poly1305` [RFC 8439].
- **Inner record AEAD suites**: Compliant implementations MUST support both `ChaCha20-Poly1305` and `AES-256-GCM` (selected by authenticated `AuthMeta.auth_flags`, with no handshake negotiation or fallback retry; servers MAY provide a local policy switch to disable a non-preferred suite).

HKDF-Expand purpose labels consist of exactly six ASCII bytes. Bytes 1–4 are the protocol identifier `CCBL`, byte 5 is version character `1`, and byte 6 identifies the derivation purpose as listed below. Labels have no trailing `\0`.

| Constant | Value (ASCII / hex) | Size | Purpose |
| :--- | :--- | ---: | :--- |
| `PROTOCOL_VERSION` | `0x01` | 1 B | Cable v1 protocol version byte |
| `EXPORTER_LABEL` | `"EXPORTER-cage-cable-v1"` | 22 B | Direct TLS 1.3 / QUIC Exporter label |
| `USER_KEY_SALT` | `"CCBL-v1-user"` | 12 B | Salt for long-term user master key `user_key` |
| `DIRECT_CTX_DOMAIN` | `"CCBL-v1-direct\0"` | 15 B | Direct H2 / H3 context domain prefix |
| `DIRECT_WS_CTX_DOMAIN` | `"CCBL-v1-direct-ws\0"` | 18 B | Direct WSS context domain prefix |
| `CDN_CTX_DOMAIN` | `"CCBL-v1-cdn\0"` | 12 B | CDN H2 / H3 context domain prefix |
| `CDN_WS_CTX_DOMAIN` | `"CCBL-v1-cdn-ws\0"` | 15 B | CDN WSS context domain prefix |
| `UID_MASK_SALT` | `"CCBL-v1-uid"` | 11 B | Direct UUID mask derivation salt |
| `TAG_INFO_PREFIX` | `"CCBL1t"` | 6 B | CDN `match_tag` info prefix |
| `AUTH_INFO_PREFIX` | `"CCBL1a"` | 6 B | Token `auth_key` info prefix |
| `SERVER_PROOF_INFO_PREFIX` | `"CCBL1p"` | 6 B | Direct server proof key info prefix |
| `C2S_INFO_PREFIX` | `"CCBL1c"` | 6 B | Upstream initial secret `c2s_secret_0` prefix |
| `S2C_INFO_PREFIX` | `"CCBL1s"` | 6 B | Downstream initial secret `s2c_secret_0` prefix |
| `KEY_INFO_PREFIX` | `"CCBL1k"` | 6 B | Per-epoch record working key `aead_key_e` prefix |
| `UPD_INFO_PREFIX` | `"CCBL1u"` | 6 B | Next-epoch secret `secret_{e+1}` update prefix |
| `RECORD_AAD_PREFIX` | `"CCBL-v1-rec\0"` | 12 B | Inner AEAD record associated-data prefix |

### 2.3 Target addresses, `TargetBlock` encoding, and resolution

These rules apply to every `TargetBlock` in `OPEN` and multi-target UDP (including single datagrams, batches, HTTP Datagrams, and downstream reply sources) and match [Cage Wire §2.3](./cage-wire-rfc.md#23-target-addresses-targetblock-encoding-and-resolution) identically. They do not govern `service_id` or the HTTP request target `path_and_query`.

#### 2.3.1 Address types and input normalization

1. **Binary IP addresses and IPv4-mapped IPv6 reduction**:
   - IPv4 and IPv6 addresses use 4-byte and 16-byte network-byte-order binary encodings on the wire, respectively.
   - When recognizing textual IPv4 literals, senders MUST accept only four `.`-separated decimal ASCII numbers with each octet in `0..=255`, and MUST NOT allow leading zeros except for a single `'0'` (dotted-decimal suffixes in textual IPv6 follow the same rule; see [RFC 3986 §7.4]). Nonstandard numeric forms (such as `127.1`, `2130706433`, `0177.0.0.1`, `0x7f000001`, `127.0.0.0x1`, or `1.1.1.01`) MUST be rejected directly at input. When recognizing textual IPv6 literals, senders accept only bare [RFC 4291] textual representations, MUST reject inputs carrying brackets (such as `"[2001:db8::1]"`) or zone identifiers (such as `"fe80::1%eth0"`), and MUST NOT strip them implicitly.
   - All IP literals MUST be transmitted in their corresponding binary address fields and MUST NOT be placed in the domain field.
   - Before encoding in either direction (including reply source addresses received on dual-stack UDP sockets), senders MUST reduce IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) [RFC 4291 §2.5.5.2] to 4-byte IPv4 addresses. Receivers MUST treat any 16-byte IPv6 field whose first 12 bytes are `00 00 00 00 00 00 00 00 00 00 ff ff` as a protocol error.

2. **Client domain input conversion**:
   - Senders MUST reject any input containing Unicode `White_Space` characters or general-category `Cc` control characters and MUST NOT trim whitespace implicitly.
   - After excluding IP literals, senders process domain inputs in sequence:
     1. Replace label separators `U+3002`, `U+FF0E`, and `U+FF61` with ASCII `.` (`0x2E`).
     2. If a trailing `.` is present, strip at most one trailing root dot; if the resulting name is empty or contains an empty label (including a leading dot, remaining trailing dot, or consecutive dots `..`), the sender MUST reject it locally.
     3. For each label containing non-ASCII bytes, apply nontransitional [UTS #46] (`Transitional_Processing = false`) `ToASCII` with fixed parameters `UseSTD3ASCIIRules = false`, `CheckHyphens = false`, `CheckBidi = true`, `CheckJoiners = true`, and `VerifyDnsLength = false` (length and allowed ASCII characters are checked uniformly in step 4 under §2.3.2); if conversion fails, produces an empty result, or yields `.`, the sender MUST reject it locally. Pure ASCII labels need no IDNA conversion.
     4. Convert all ASCII uppercase letters to lowercase and validate wire syntax byte by byte per §2.3.2; on failure the sender MUST reject locally and MUST NOT reinterpret the converted output as an IP address.

#### 2.3.2 Wire domain syntax

A wire-encoded domain (`ascii_domain` inside `TargetBlock`, excluding address type and length byte) MUST have total length `1..=253` bytes [RFC 1035 §2.3.4], consisting of one or more `.`-separated labels satisfying:

- Each label MUST be `1..=63` bytes long and use only bytes from `[a-z0-9_-]`.
- The rightmost label (or the sole label of a single-label name) MUST NOT match `[0-9]+` or `0x[0-9a-f]*` in full (excluding bare `0x` as well; see [WHATWG URL ends in a number]).
- Receivers MUST validate only these wire bytes and MUST NOT rewrite domains implicitly or reinterpret them as IP addresses; labels starting with `xn--` follow the same ASCII syntax checks, and receivers MUST NOT base acceptance on Unicode decoding results. Uppercase letters, leading or trailing dots, empty labels, or non-ASCII bytes on the wire are protocol errors.

#### 2.3.3 Binary `TargetBlock` encoding (`5..=257` bytes)

Fixed-target flow setup and multi-target UDP use the same self-delimiting `TargetBlock` as Cage Wire to encode an address and port:

```text
TargetBlock = atyp(1) || address(variable) || port(2)
```

| `atyp` | Address type | `address` layout and length | Valid directions and constraints | Total `TargetBlock` length |
| :--- | :--- | :--- | :--- | ---: |
| `0x01` | IPv4 | 4-byte network-order binary address | Valid in both directions | 7 B |
| `0x02` | Domain | `dom_len(1) \|\| ascii_domain(1..=253)` | Upstream only; MUST NOT encode downstream UDP reply sources | `5..=257` B |
| `0x03` | IPv6 | 16-byte network-order binary address | Valid in both directions; MUST NOT carry `::ffff:0:0/96` | 19 B |

- `port` (`u16_be`): Port number; MUST be in `1..=65535` (zero is forbidden).
- Multi-target upstream `TargetBlock` is at most `257` bytes; downstream permits binary IP only, so its length is `7` or `19` bytes.
- `atyp`, the address (including `dom_len` for domains), and the trailing two-byte port determine the end of `TargetBlock`. In `OPEN`, remaining bytes are parsed as TLVs. In single-packet multi-target UDP, after stripping declared padding, all bytes following `TargetBlock` form the payload. In batched multi-target UDP, a two-byte payload length precedes each `TargetBlock` (§4.2).

#### 2.3.4 Server domain resolution and outbound policy checks

- By default, servers MUST resolve domains as absolute names and MUST NOT append locally configured DNS search domains automatically; exact matches against local static mappings are permitted. Only when explicitly configured as an intranet gateway MAY a server qualify single-label short names under administrator policy.
- Regardless of whether an endpoint comes from a literal, static mapping, cache, or DNS resolution, the target IP and port actually selected for TCP connection or UDP transmission MUST pass outbound policy checks beforehand (mapped addresses are checked as IPv4); switching to another candidate endpoint MUST re-run the policy check.
- Validate first-message structure and required capabilities per §5.1.2; on invalid address encoding the server MUST abort the flow with `STATUS_PROTOCOL_ERROR` and MUST NOT resolve or contact that address. If resolution of the target domain itself fails, fixed-target requests return `OPEN_ERROR(STATUS_DNS_FAILED)`. If the failure is confirmed to be an outage of the proxy node's own resolver service, return `OPEN_ERROR(STATUS_PROXY_FAILED)`. Multi-target UDP discards only the affected packet per §6.2.

---

## 3. Outer carriers, request authentication, and takeover

### 3.1 Outer secure transport and HTTP/2, HTTP/3, and WSS bindings

#### 3.1.1 Outer TLS / QUIC requirements and ECH

- Clients and Direct servers MUST use TLS 1.3 [RFC 8446] or QUIC v1/v2 ([RFC 9000], [RFC 9369]), clients MUST verify server identity by default, and both peers MUST NOT enable or accept TLS 1.3 / QUIC 0-RTT Early Data.
- Outer TLS 1.3 / QUIC handshakes SHOULD prefer hybrid post-quantum key exchange (such as `X25519MLKEM768`); CA keys in the server certificate chain SHOULD NOT use ECDSA P-256 (P-384 or stronger is recommended).
- Once a Direct handshake completes, both peers MUST export the 32-byte connection binding `tls_exporter_32B` per [RFC 8446 §7.5] (`label = "EXPORTER-cage-cable-v1"`, `context = ""`).
- CDN origin servers and shared-ingress listeners face CDN edge origin-pull nodes and ordinary website visitors: the origin-pull leg SHOULD prefer TLS 1.3, and MAY accept TLS 1.2 under origin compatibility and cover-site policy, or use cleartext HTTP/2 or cleartext WebSocket within an isolated internal origin network; any connection not meeting Direct TLS 1.3 Exporter requirements MUST expose CDN mode only and enforce inner AEAD end to end.
- Direct mode supports ECH [RFC 9849] (including DNS `HTTPS` record discovery and retry on rejection); retries MUST preserve certificate verification and MUST finish before any application data is committed. When a CDN edge terminates ECH, the origin-pull leg follows the rules above with end-to-end inner AEAD throughout.

#### 3.1.2 gRPC (H2 / H3) message encapsulation and header rules

- **Request headers and trailers**: The client sends `:method = POST`, `:scheme = https` (when cleartext HTTP/2 origin pull is used on an isolated network per §3.1.1, the origin also accepts `:scheme = http`), `:authority`, `:path = <path_and_query>`, `content-type: application/grpc` (the server also accepts `application/grpc+*`), `te: trailers` (clients MUST send this on H2 and SHOULD send it on H3 for cross-version origin-pull compatibility [RFC 9114 §4.2]; direct H3 servers do not require it), a standard gRPC `user-agent` (clients SHOULD send a standard gRPC header profile and SHOULD NOT mix in browser-navigation headers), and exactly one authentication header (default `authorization`). Clients MUST NOT send HTTP Request Trailers; if the server receives HTTP Request Trailers attached at request `END_STREAM` by an intermediate layer 7 proxy or cross-version origin-pull translator, it MUST ignore them and MUST NOT treat an inner-authenticated request as abnormally truncated.
- **Response headers and trailers**. After takeover, the server MUST return `:status = 200` and `content-type: application/grpc`. Direct servers MUST also include the §3.5 server proof response header (default `x-request-id`) and MAY advertise `alt-svc`. Clients must tolerate other valid response headers without inferring authentication or capability-negotiation outcomes from them. On clean response completion the server sends a single `grpc-status: 0` in response trailers; clients MUST tolerate other non-`grpc-status` trailer fields while requiring `grpc-status` to appear exactly once with value `"0"`.
- **gRPC message framing**: Uses uncompressed `0x00 || u32_be(body_len) || body` framing (outside raw mode, every message's `body_len` MUST lie in `1..=139,264` bytes; zero-length outer message bodies are forbidden). During inner protection, `body` is one complete protected record (§4.1); during ordinary framing, `body` is one binary message defined in §4.2 (`1..=135,168` bytes); once switched to raw mode per §5.4.2, that direction carries application bytes directly without the 5-byte gRPC message header. Underlying HTTP DATA frame boundaries have no protocol significance.
- **First-message and response-header timing**: After sending request headers, a gRPC client MUST immediately send the first message containing `OPEN` and MUST NOT wait for HTTP 200; after takeover, a Direct server may either send response headers immediately or—as it SHOULD do by default—defer response headers (including the proof header) until the first `OPEN_OK` or `OPEN_ERROR` is ready and coalesce them in the same write round, eliminating fixed-length response-header echoes and target-connect RTT side channels. Clients MUST accept response headers arriving either before or together with the first flow-open result message.
- **CDN cross-HTTP-version origin pull**: In CDN deployments, the client-to-edge and edge-to-origin legs MAY use different HTTP versions (for example, H3 from client to edge and H2 from edge to origin). Intermediaries along the path MUST preserve the raw request target `path_and_query` (§3.2), the authentication header, message bytes and ordering in both directions, and forward response trailers intact (HTTP DATA frame boundaries may be repartitioned across hops).

#### 3.1.3 gRPC bidirectional streaming POST rules

Both Direct and CDN H2/H3 MUST use an independent POST request stream for each flow (at most one `OPEN` per POST, while a single connection may multiplex concurrent requests). Clients MUST NOT use CONNECT or Extended CONNECT, MUST NOT send `:protocol`, and MUST NOT wait for `SETTINGS_ENABLE_CONNECT_PROTOCOL`. Standard HTTP framing, flow control, and multiplexing apply unchanged; raw mode (§5.4.2) and HTTP Datagrams (§6.2.2) apply only to their respective Direct carriers.

- **Prompt server handling of the first message**: Once the server takes over a request per §3.4 and receives the complete first `OPEN` message, it MUST begin validation, admission, and dialing immediately, and MUST NOT wait for subsequent client upstream data, request stream closure, or initial downstream bytes from the target before returning the open result.
- **Continuous response reading during client uploads**: While uploading (including when writes pause upon reaching the §5.2 early-data limit, or while the local application awaits a downstream reply), the client MUST continuously read and process response data. Upstream payload beyond the early-data budget MUST be sent only after validating the complete response message containing `OPEN_OK`; receiving HTTP 200 alone does not lift early-data limits.
- **Immediate request half-close after framed upstream `FIN`**: Once framed upstream finishes writing application `FIN`, the client MUST immediately close the send direction of that request stream (H2 `END_STREAM` or H3 stream FIN) and MUST NOT wait for the open result; a temporary absence of local application data to send MUST NOT be treated as upstream completion. Raw upstream closes per §5.4.2.
- **H3 write-close timing and CDN forwarding requirements**: On H3, when total upstream payload exceeds the early-data budget, even if the local application has supplied all bytes, the client may wait until receiving `OPEN_OK` in the response before sending the remaining bytes and closing the write side (differing from the general write-close expectation for non-CONNECT requests in [RFC 9114 §4.1]). Direct peers guarantee this timing directly; CDN deployments require **true bidirectional streaming across the entire forwarding chain** (reverse proxies must disable request-body buffering, e.g., `proxy_request_buffering off`, and preserve the raw canonical `path_and_query` without edge URL rewriting), forwarding the first message to the origin before the request body finishes and streaming the response body carrying the open result back to the client in real time. Buffering HTTP intermediaries that wait for the entire request body before forwarding or withhold response bodies do not satisfy this specification.

#### 3.1.4 WSS (WebSocket over TLS) message binding

- The client sends an HTTP/1.1 `GET` Upgrade (whose request target is the raw `path_and_query`) with exactly one authentication header; servers support HTTP/1.1 Upgrade header sections of at least `16,384` bytes and `64` header fields (enforcing ordinary HTTP/transport limits beyond that), matching `Upgrade` in `Connection` and `websocket` in `Upgrade` as ASCII case-insensitive comma-separated tokens. Upon verification, the server returns `101 Switching Protocols`, and in Direct mode must include the §3.5 server proof response header (default `x-request-id`). A WSS client MUST verify a valid `101` Upgrade response (including the server proof in Direct mode) before sending its first `OPEN` message. Each WSS connection carries at most one TCP flow or one UDP association; the next flow requires a new connection with a fresh Upgrade and request authentication.
- Each complete WebSocket binary message carries exactly one nonempty `body` (`1..=139,264` bytes, omitting the 5-byte gRPC header). Receivers MUST handle fragmentation and interleaved control frames per [RFC 6455 §5.4], enforce §4.4 length limits cumulatively across the reassembled message, and impose a steady-state continuation-fragment cap (reference bound `<= 128` fragments) or reassembly deadline on any incomplete message to prevent infinite zero-length continuation frames (`0x00 0x00`) from spinning CPU, and MUST NOT decrypt or decode individual fragments separately. WebSocket text messages are protocol errors.
- Neither HTTP status codes, `ServerProof`, nor `grpc-status: 0` substitutes for `OPEN_OK`. CDN clients must also verify downstream AEAD independently.

#### 3.1.5 Authentication request header and response proof header rules

The authentication header name (default `authorization`) MUST be a nonempty HTTP field name (`token`), compared ASCII case-insensitively. It MUST NOT be `Host`, `Content-Length`, `Transfer-Encoding`, `Connection`, `Proxy-Connection`, `Keep-Alive`, `Upgrade`, `TE`, or `Trailer`. On gRPC (H2, H3) it MUST NOT be `Content-Type` or start with `grpc-`. On WSS it MUST NOT start with `Sec-WebSocket-`.

The Direct response proof header name (`proof_header`, default `x-request-id`) MUST likewise be a nonempty HTTP field name (`token`), compared ASCII case-insensitively. Beyond the forbidden names above, it MUST NOT be `Content-Type`, `Alt-Svc`, `Date`, `Server`, or start with `grpc-` or `Sec-WebSocket-`. Clients MUST reject syntactically invalid or carrier-conflicting `auth_header` or `proof_header` configurations before initiating a connection. Servers evaluate configured header names per actual carrier and mode as specified in §3.4.

Match both the authentication header field name and the `Bearer` scheme name ASCII case-insensitively. The configured authentication header MUST appear exactly once in the request (counting occurrences with undecodable values), and comma-combined multiple values are prohibited. After stripping HTTP optional whitespace from both ends of the value:
- Default `authorization` header: both sender and receiver MUST use `Bearer <token>`;
- Custom authentication header: the sender transmits bare `<token>`, and the receiver MUST accept both bare `<token>` and `Bearer <token>`;
- Senders write one ASCII space after the scheme name, while receivers allow one or more consecutive ASCII spaces. Tokens use case-sensitive unpadded `base64url` with no internal whitespace.

### 3.2 Context hash and key derivation

Let `service_id` be a nonempty UTF-8 string identical byte for byte on both peers (`1..=65,535` bytes), `user_id_16B` a 16-byte binary UUID in network byte order [RFC 9562 §4], and `psk` a high-entropy random 32-byte key. All derivations operate on raw binary bytes.

#### 3.2.1 Request context `ctx` and raw request target `path_and_query`

The deployment mode and carrier protocol determine the request context `ctx`, whose digest is `ctx_hash_32B = SHA-256(ctx)`:

```text
Direct H2 / H3 : ctx = "CCBL-v1-direct\0"    || lp(service_id) || tls_exporter_32B
Direct WSS     : ctx = "CCBL-v1-direct-ws\0" || lp(service_id) || tls_exporter_32B
CDN H2 / H3    : ctx = "CCBL-v1-cdn\0"       || lp(service_id) || lp(path_and_query)
CDN WSS        : ctx = "CCBL-v1-cdn-ws\0"    || lp(service_id) || lp(path_and_query)
```

Implementations may precompute and reuse `ctx_hash_32B`—within the same connection, `service_id`, and context domain for Direct, or keyed by `service_id`, full `path_and_query`, and context domain for CDN. Digest reuse does not alter per-request nonce, stream-binding, or replay-protection requirements.

`path_and_query` is the full `:path` pseudo-header value on H2/H3 or the `origin-form` request target on WSS—the raw path starting with `/` plus any optional `?` and raw query string (preserving a trailing `?` on an empty query, parameter ordering, and duplicate parameters; excluding scheme, authority, and fragment). Both peers match the entire byte sequence verbatim as configured and MUST NOT perform percent-decoding, slash folding, case conversion, or query-parameter reordering:
- Direct mode uses these bytes solely for routing;
- CDN mode MUST feed the exact same bytes (up to `65,535` bytes) into `lp(path_and_query)`, and intermediaries along the path MUST preserve them verbatim. Route mismatches or authentication failures fall back per §3.4 and MUST NOT retry alternative normalized forms.

#### 3.2.2 User master key and per-request subkey derivation

Each user's 32-byte master key `user_key` may be precomputed as the `PRK` for `HKDF-Expand`, deriving per-request subkeys from nonces and context:

```text
user_key     = HKDF-SHA256(ikm = psk, salt = "CCBL-v1-user", info = user_id_16B, L = 32)

match_tag    = HKDF-Expand(prk = user_key, info = "CCBL1t" || client_nonce_16B || ctx_hash_32B, L = 16)
auth_key     = HKDF-Expand(prk = user_key, info = "CCBL1a" || client_nonce_16B || ctx_hash_32B, L = 32)
uid_mask     = HKDF-SHA256(ikm = tls_exporter_32B, salt = "CCBL-v1-uid", info = client_nonce_16B || ctx_hash_32B, L = 16)

binding      = version || auth_flags || u64_be(ts_or_stream_id)
c2s_secret_0 = HKDF-Expand(prk = user_key, info = "CCBL1c" || client_nonce_16B || ctx_hash_32B || binding, L = 32)
s2c_secret_0 = HKDF-Expand(prk = user_key, info = "CCBL1s" || client_nonce_16B || server_nonce_16B || ctx_hash_32B || binding, L = 32)
```

`binding` consists of the first 10 plaintext bytes of this request's `AuthMeta`. The client MUST use the exact bytes written when generating the Token, and the server MUST use the bytes authenticated by the Token and validated under §3.3. Both directions retain the raw one-byte `version` and `auth_flags` followed by the full 8-byte big-endian `ts_or_stream_id`.

- **Direct H2/H3** derives only `c2s_secret_0`, bound to the full stream ID of the current request. On H3's initial stream `0`, eight zero bytes are still written.
- **Direct WSS** derives neither data-plane secret.
- **CDN H2/H3/WSS** derives both `c2s_secret_0` and `s2c_secret_0`. Both directions use the UTC Unix-second timestamp carried in the same Token. The client MUST retain that timestamp and derive `s2c_secret_0` once the first downstream record's `server_nonce` arrives. Both peers MUST NOT substitute current wall time, a time-window bucket, or the carrier stream ID.

Stream-ID or timestamp binding does not relax nonce uniqueness (§3.3.1) or deduplication keys (§3.3.3).

### 3.3 Authentication Token format and replay protection

#### 3.3.1 Token and `AuthMeta` wire format

```text
Token(59..=123)   = client_nonce(16) || lookup_field(16) || auth_ciphertext(11..=75) || auth_tag(16)
AuthMeta(11..=75) = version(1) || auth_flags(1) || ts_or_stream_id(8) || pad_len(1) || padding(pad_len)
```

- **Binary length and nonce uniqueness**: The decoded binary Token length MUST lie in `59..=123` bytes (with zero fixed prefix). For every Token generation (including retries), the client MUST draw an independent 16-byte `client_nonce` from a cryptographically secure random number generator (CSPRNG), never reusing it under the same user key and context (`ts_or_stream_id` is excluded from `auth_key` derivation and cannot substitute for nonce uniqueness). For every claimed CDN request that sends protected downstream records (including protected rejection responses), the server MUST likewise draw an independent 16-byte `server_nonce` before sealing the first downstream record. Any CSPRNG failure MUST abort immediately.
- **Lookup field and metadata authenticated encryption**:
  - Direct mode: `lookup_field = user_id_16B XOR uid_mask`;
  - CDN mode: `lookup_field = match_tag`;
  - Sealing formula: `auth_ciphertext || auth_tag = AEAD-Seal(ChaCha20-Poly1305, key = auth_key, nonce = 0x00 * 12, aad = ctx_hash_32B(32) || lookup_field(16), plaintext = AuthMeta)`, with a 48-byte AAD.
- **`AuthMeta` field definitions**:
  - `version` (1 B): MUST equal `0x01`.
  - `auth_flags` (1 B). Bits 0, 1, 2, and 3 are `FLAG_MODE_CDN`, `FLAG_INNER_AEAD`, `FLAG_INNER_AES256_GCM`, and `FLAG_SERVER_PROOF`, respectively. Bit 1 enables data-plane inner records covering the directions in §4.1. The Token itself always uses the §3.3.1 AEAD. Receivers permit only the combinations below, treating every other value as an authentication failure.
    - Direct H2/H3 permits only `0x0a` (ChaCha20-Poly1305) or `0x0e` (AES-256-GCM). Direct WSS permits only `0x08`. Direct flag combinations lacking `FLAG_SERVER_PROOF` (such as `0x02` or `0x06`) MUST be rejected.
    - CDN mode permits only `0x03` (`ChaCha20-Poly1305`) and `0x07` (`AES-256-GCM`).
    - The mode bit MUST match the actual authentication context; invalid combinations (such as `0x01`), disabled suites, or mode mismatches MUST be rejected without falling back to another decoding mode or downgrading.
  - `ts_or_stream_id` (`u64_be`):
    - **Direct H2**: Actual HTTP/2 stream ID carrying this request ([RFC 9113 §5.1.1] client-initiated odd stream ID `1 <= stream_id <= 2^31 - 1`);
    - **Direct H3**: Actual QUIC bidirectional request stream ID carrying this request ([RFC 9000 §2.1], [RFC 9114 §6.1] client-initiated multiple of 4, `0 <= stream_id <= 2^62 - 4`, where initial stream `0` is valid; MUST use the full `stream_id` and MUST NOT use the HTTP Datagram quarter stream ID `stream_id / 4`);
    - **Direct WSS**: Fixed to `1` (v1 uses HTTP/1.1 `Upgrade` only, claiming at most one upgrade per TLS connection);
    - **CDN (H2 / H3 / WSS)**: Client UTC Unix timestamp in seconds.
  - `pad_len` (1 B): Value in `0..=64`, which MUST satisfy `11 + pad_len == len(AuthMeta)`.

#### 3.3.2 Direct constant-work authentication and stream-ID verification

1. **Equal work across dual key slots**: A Direct server unmasks the UUID and looks up the principal (if one UUID maps to multiple principals, it MUST reject), executing exactly one `HKDF-Expand` and `AEAD-Open` for the principal's current PSK and one for its distinct previous PSK (deduplicating identical configured slots to a single slot and filling unknown UUIDs or empty slots with local dummy keys, which never count as a real match), deciding the outcome only after both finish. A mixed listener accepting both Direct and CDN may scan the CDN table **only when no real Direct key slot passes `AEAD-Open` (Stage 1 unrecognized)**; once any real Direct key slot passes `AEAD-Open` (regardless of whether `AuthMeta`, cipher policy, or stream ID is valid), any subsequent validation failure directly returns local `404` under §3.4 Stage 2 and MUST NOT fall through to try CDN.
2. **Stream-ID check and single takeover**: Before reading the request body or sending HTTP `200` / `101`, a Direct H2/H3 server MUST verify across the matching rotation slot that decrypted `ts_or_stream_id` equals the actual full `stream_id` of the carrying request stream (Direct WSS verifies `ts_or_stream_id == 1`), claiming each H2/H3 request stream and each Direct WSS connection at most once. Direct maintains no connection-wide sequence counter or sliding bitmap.

#### 3.3.3 CDN constant-work scan, timestamp window, and atomic deduplication

1. **Constant-work table scan**: A CDN server performs a constant-work `match_tag` scan across all deduplicated configured candidate keys (a principal's current and previous rotation slots must hold distinct PSKs), followed by one `HKDF-Expand` and `AEAD-Open`, accepting only a unique valid match whose mode is CDN.
2. **Time-window check and atomic claim**: Before reading the request body or sending HTTP `101` / `200`, the CDN server MUST atomically check `|now - ts| <= max_skew` (default `max_skew = 120` seconds) and claim the deduplication key `(service_id, user_id, client_nonce)` for the first time against the same authoritative clock. An entry may be evicted only once `now > ts + max_skew`; admission denial or transport failure MUST NOT roll back a claimed entry. When deduplication storage is full or unavailable, the server MUST refuse takeover. If a clock rollback or window adjustment could make previously evicted tokens valid again, the server MUST suspend takeover until that risk has passed.
3. **Replay-protection scope**: Throughout continuous execution of a single instance, listeners sharing the same `service_id` MUST share deduplication state and MUST preserve active claims across hot reloads or listener rebuilds. An instance may accept requests immediately after restart; if claims are lost across a restart or separate instances deduplicate independently, a valid token within the time window could be accepted more than once.

### 3.4 Three-stage credential recognition, local rejection, and takeover boundary

The server matches routes by host, HTTP method, raw request target `path_and_query` (§3.2), and the applicable gRPC `content-type` or WSS `Upgrade` conditions. If the server's configured `auth_header` for that carrier (or `proof_header` when Direct is enabled) violates §3.1.5, the server MUST treat the request as a route miss even when all other conditions match. Cable and [Cage Wire §3.4.2](./cage-wire-rfc.md) share a unified **three-stage takeover and HTTP fallback model** (Stages 1 and 2 MUST complete before reading the request body or sending HTTP `101` / `200`):

1. **Stage 1 (Unrecognized traffic)**:
   - If the request misses the route, carries no matching `auth_header`, carries duplicate or malformed `auth_header` fields, hits a conflicting UUID principal configuration, or **no real configured key slot passes Token `AEAD-Open` verification** (dummy keys never match, and multi-user matching performs constant work):
   - The server MUST hand the original request headers, request body, and any read-ahead bytes **unmodified in full to ordinary HTTP processing** (continuing across subsequent HTTP routes on shared ingress and ultimately forwarding to the fallback backend; it MUST NOT strip the authentication header, truncate the request body, or block subsequent requests on the same HTTP/1.1 connection).
   - When no fallback backend is configured, valid HTTP/1.1, H2, and H3 requests MUST uniformly receive a standard default HTTP `404` response (carrying `Date` and `Content-Length: 0`, plus `Connection: close` on HTTP/1.1, with no `Alt-Svc` and no silent hanging on any HTTP version; malformed HTTP syntax, oversized headers, or handshake timeouts follow ordinary HTTP or transport rules).
2. **Stage 2 (Recognized, not taken over)**:
   - When the request matches the route and **passes Token `AEAD-Open` under a real configured key slot** (or matches multiple real key slots ambiguously), but fails pre-takeover validation—including invalid decrypted `AuthMeta` (`version`, `auth_flags`, `pad_len`), mode-bit mismatch against the authentication context, a selected inner cipher disabled by local server policy, Direct `ts_or_stream_id` mismatch against the actual request stream ID (or WSS `1`), or CDN timestamp out of window, already-claimed deduplication key, or full/unavailable deduplication storage:
   - Because the server has cryptographic proof that the request carries protocol credentials, the local HTTP handler MUST directly return the unified standard default HTTP `404` response above, **without contacting any fallback site or forwarding any request headers or body**; on a mixed listener it MUST NOT fall through to try CDN, and on shared ingress it MUST NOT continue matching subsequent HTTP routes. On HTTP/2 and HTTP/3, after writing the complete `404` response (`END_STREAM`), if request upstream is still open the server should stop receiving the remaining request body with `NO_ERROR` / `H3_NO_ERROR` without disturbing other streams on the connection; on HTTP/1.1, after writing `404` (`Connection: close`), send TLS `close_notify` (with brief bounded draining) and close the connection.
3. **Stage 3 (Taken over)**:
   - Once real-key authentication, protocol metadata, and freshness checks (including atomic CDN claim) all succeed, the server formally takes over the request. **Thereafter it must never revoke takeover, roll back the deduplication claim, or fall back to HTTP**. Before reading a valid `OPEN`, if node resources are insufficient to receive the first message, the server may abort the H2/H3 request stream or close the WSS connection directly, but MUST NOT mark a claimed request as transport-level "unprocessed" (§7.3).
4. **Per-flow business admission**: Validate the first message per §5.1.2, checking user authorization, target policy, quotas, and draining state in real time for every valid `OPEN`. When denying admission, the server MUST NOT initiate dialing and MUST return `OPEN_ERROR` (for example, a principal whose key still verifies but whose authorization was revoked receives `OPEN_ERROR(STATUS_AUTH_REVOKED)` only on a fresh request reaching Stage 3 takeover, whereas replayed CDN tokens or mismatched stream IDs receive local `404` in Stage 2).

### 3.5 Direct server identity proof

Once a Direct server completes §3.4 authentication and freshness checks and takes over the request, it MUST generate a proof using the actual matched key slot. This shares the truncated HMAC-SHA256 construction with `settings_mac` in [Wire §3.5](./cage-wire-rfc.md), while each protocol derives distinct keys and inputs so proofs cannot be reused across protocols.

```text
proof_key   = HKDF-Expand(prk = user_key, info = "CCBL1p" || ctx_hash_32B, L = 32)
ServerProof = HMAC-SHA256(key = proof_key, data = Token || u16_be(status))[0..16]
proof_value = base64url(ServerProof)
```

- `Token` is the exact complete binary token transmitted in the request—including `client_nonce`, masked UUID, ciphertext, and tag, preserving original padding—never Base64URL text or a regenerated token. `status` is `200` (`00 c8`) on H2/H3 and `101` (`00 65`) on WSS. `ctx_hash_32B` binds `service_id`, carrier context, and the current TLS Exporter per §3.2.
- Carry the proof only in the initial headers of the final response for this request. The field name is the agreed `proof_header` (default `x-request-id`, subject to §3.1.5), matched ASCII case-insensitively, and MUST appear exactly once. Its value is 22 unpadded canonical Base64URL characters (`proof_value`). Never combine multiple values or place the proof in trailers. Implementations should avoid indexing or logging proof values.
- The client verifies the corresponding HTTP response, strictly decodes the value per §2.1, and compares the 16-byte proof in constant time. If the proof is missing, duplicated, wrong, noncanonical, or mismatched in context, the client MUST terminate the request stream or WSS connection, never reading flow outcomes, switching to outer-only protection, or downgrading to a proofless mode. On H2/H3 the client may send protected `OPEN` and early-data records before receiving the proof; on WSS the client must not send any protocol messages before verification completes.
- The proof confirms peer identity and binding to this request only; integrity of the response body, capabilities, status codes, and trailers relies on the same end-to-end TLS/QUIC connection. CDN mode omits this field, and even if an intermediary injects a same-named header, a CDN client must not alter record protection or trust state.

---

## 4. Data-plane record protection and framing

### 4.1 Inner AEAD record protection and epoch key rotation

Each protected record occupies exactly one outer message defined in §3.1 (excluding the outer message header). The table below summarizes data-plane inner AEAD coverage. Direct downstream relies on outer TLS/QUIC protection starting from the very first open-response message.

| Deployment mode | Upstream (C2S) protection scope | Downstream (S2C) protection scope |
| :--- | :--- | :--- |
| **Direct H2/H3** | From `OPEN` through protected `FIN`, `ABORT`, or `AEAD_END` (may end early on rejection) | None |
| **Direct WSS** | None | None |
| **CDN** | All messages throughout | All messages throughout |

#### 4.1.1 Record encryption and per-epoch rotation

Upstream and downstream count independently starting from `epoch = 0`, `seq = 0`. The one-byte `direction` reflects actual wire direction: `0x00` for client-to-server (C2S) and `0x01` for server-to-client (S2C). Derive each epoch's working key and next-epoch secret as follows:

```text
aead_key_e   = HKDF-Expand(prk = secret_e, info = "CCBL1k" || u64_be(e), L = 32)
secret_{e+1} = HKDF-Expand(prk = secret_e, info = "CCBL1u" || u64_be(e), L = 32)

body         = empty byte string (AEAD_END) or kind(1) || payload (all other records)
nonce        = 0x00000000 || u64_be(seq)
record_aad   = "CCBL-v1-rec\0" || direction(1) || u64_be(epoch)(8) || u64_be(seq)(8)
prefix       = server_nonce_16B   (only when direction == 0x01 and epoch == 0 and seq == 0; empty otherwise)
record       = prefix || AEAD-Seal(suite, key = aead_key_e, nonce = nonce,
                                   aad = record_aad || prefix, plaintext = body)
```

- **First downstream nonce prefix**: Only the CDN S2C record at `(epoch, seq) = (0, 0)` begins on the wire with the 16-byte plaintext `server_nonce` and appends that nonce to the 29-byte base `record_aad` (`45`-byte AAD total); every other record begins directly with ciphertext and uses the `29`-byte AAD. Each ciphertext carries a trailing 16-byte authentication tag.
- **Automatic quota-based epoch rotation**: Every sealed or verified record consumes one `seq` (including `AEAD_END`). Per-epoch limits are `2^20` (`1,048,576`) records for `AES-256-GCM` and `2^32` (`4,294,967,296`) records for `ChaCha20-Poly1305`. Reaching the limit derives the next epoch's key, erases the old working key and secret, and continues at `epoch + 1`, `seq = 0`; exhausting the final epoch `u64::MAX` MUST terminate the flow without wraparound.
- **Short writes and verification failures**: On an underlying short write, the sender may only finish writing the exact same ciphertext; abandoning a sealed record MUST terminate the flow and MUST NOT re-encrypt other plaintext under the same sequence number. Any record authentication failure immediately invalidates that direction's receiver (without advancing counters) and aborts the stream or connection.

#### 4.1.2 Protected records and ordinary messages

Each outer message during framed transfer holds either one protected record or one ordinary message. Both use the plaintext syntax of §4.2; when protected, the entire message is encrypted as `body` in §4.1.1, with no extra record type, event list, or inner total length. Implementations must never select protection mode by trial decryption or inspecting the first byte.

Only Direct H2/H3 upstream may use empty-plaintext `AEAD_END` per §5.4.1. It occupies its own protected record whose wire body is solely the 16-byte authentication tag. Empty plaintext is forbidden in the first record, in CDN records, and in ordinary messages. An empty UDP datagram still retains its message `kind` byte.

### 4.2 Binary message format

Every message begins with a one-byte `kind` followed by the fields listed below. Parentheses give byte lengths; multi-byte fixed-width integers are big-endian. Square brackets denote mode-dependent presence, `*` zero or more occurrences, and `+` one or more occurrences. Each message performs at most one primary operation. Receivers MUST reject unknown types, truncation, out-of-range fields, invalid combinations, and trailing bytes unconsumed by the message grammar.

| `kind` | Message | Fields in transmission order | Applicability |
| :--- | :--- | :--- | :--- |
| `0x01` | `OPEN` | `mode(1) open_flags(2) [TargetBlock] TLV*` | First upstream message |
| `0x02` | `OPEN_RESPONSE` | `status(1) response_flags(2) TLV*` | Downstream open result (§5.3) |
| `0x03` | `FIN` | `TLV*` | Normal half-close on a framed direction |
| `0x04` | `ABORT` | `code(1) TLV*` | Abnormal abort with nonzero status code |
| `0x05` | `CONTROL` | `TLV+` | Post-open standalone timing or padding |
| `0x10` | `DATA` | `payload` | TCP |
| `0x11` | `PADDED_DATA` | `pad_len(2) payload padding(pad_len)` | TCP |
| `0x12` | `DATAGRAM` | `payload` | Fixed-target UDP |
| `0x13` | `PADDED_DATAGRAM` | `pad_len(2) payload padding(pad_len)` | Fixed-target UDP |
| `0x14` | `MULTI_DATAGRAM` | `TargetBlock payload` | Multi-target UDP |
| `0x15` | `PADDED_MULTI_DATAGRAM` | `pad_len(2) TargetBlock payload padding(pad_len)` | Multi-target UDP |
| `0x16` | `DATAGRAM_BATCH` | `(len(2) payload(len))` repeated 2 to 16 times | Fixed-target UDP |
| `0x17` | `MULTI_DATAGRAM_BATCH` | `(len(2) TargetBlock payload(len))` repeated 2 to 16 times | Multi-target UDP |

- **Single-payload messages**. There is no separate payload-length field. Deduct the header and any declared trailing padding from the outer message boundary, plus the complete `TargetBlock` for multi-target UDP; all remaining bytes constitute the payload. TCP payloads cannot be empty, whereas UDP allows zero-byte datagrams.
- **Batched datagrams**. `len` counts only that entry's UDP payload. Parse entries sequentially to the end of the message, with no entry count, padding, or TLVs. Every entry must be complete, and an empty datagram occupies one entry. Directional address constraints follow §6.2.1. Deliver datagrams in order only after the entire message passes length, mode, direction, and per-entry checks; if any entry is invalid, receivers MUST NOT deliver any datagram from that message.
- **Message boundaries**. `DATA`, datagrams, `OPEN`, `OPEN_RESPONSE`, and `FIN` are each standalone messages. Adjacent messages may share an HTTP DATA frame, each carrying its own 5-byte gRPC header; WSS delimits by reassembled binary message. Receivers must never interpret payload bytes as protocol messages.

### 4.3 TLV extensions

`TLV = type(1) || qvarint(value_len) || value(value_len)`, where `value_len` counts only `value`. `qvarint` encodes per [RFC 9000 §16]: the top two bits `00`, `01`, `10`, `11` select 1, 2, 4, or 8 bytes, and the remaining bits hold the big-endian unsigned integer. Both `value_len` and Appendix A timing values MUST use the shortest encoding capable of representing the value—for example, `63` encodes as `3f`, `64` as `40 40`, and `40 01` is invalid.

| Type | Name | Value length | Permitted messages |
| :--- | :--- | :--- | :--- |
| `0x10` | `LOAD_HINT` | 1 B | `OPEN_RESPONSE` (both success and failure) |
| `0x11` | `TIMING` | 1 to 49 B, per Appendix A | Downstream `OPEN_RESPONSE`, `FIN`, `ABORT`, `CONTROL` only |
| `0x7f` | `PADDING` | 0 to 4,096 B, contents ignored | `OPEN`, `OPEN_RESPONSE`, `ABORT`, `CONTROL` |

1. TLV ordering within a message is unconstrained. Each type—including any unknown type—may appear at most once per message. Type `0x00`, duplicate types, truncated headers, nonminimal lengths, value overruns, and known types in disallowed messages are protocol errors.
2. Skip unknown optional types in `0x01..=0x7f`: an individual `value_len` MUST NOT exceed `4,096` bytes, and in `FIN` messages (where `PADDING` is forbidden) the sum of **full encoded lengths** (`type(1) + qvarint(value_len) + value_len` per entry) across all unknown optional TLVs MUST NOT exceed `64` bytes (for instance, one unknown optional TLV with `value_len <= 62` bytes, or up to `32` zero-length optional TLVs). Types `0x80..=0xff` are critical extensions: unknown critical types in the first `OPEN` follow §5.1.2, and in any other message are protocol errors. A `CONTROL` message containing only unknown optional TLVs is ignored, whereas an empty `CONTROL` message is invalid.
3. Validate the complete message before acting on open results, load hints, timings, or retry guarantees. Skipped unknown optional TLVs count by their **full encoded length** (including type and length bytes) toward single-message plaintext limits and §5.2 early padding/extension budgets.

### 4.4 Summary of length and quota limits

All limits below apply simultaneously. Senders must check them before encapsulation, and receivers observing any overrun must abort the flow with a protocol error.

| Item | Valid range |
| :--- | :--- |
| gRPC message body or reassembled WSS binary message | 1 to 139,264 B |
| Single message plaintext, including `kind`, fields, lengths, and padding | 1 to 135,168 B |
| Direct H2/H3 upstream `AEAD_END` | 0 B plaintext, 16 B with tag |
| Framed TCP payload | 1 to 131,072 B |
| Single UDP datagram payload | 0 to 65,507 B |
| `TargetBlock` | 5 to 257 B upstream, 7 or 19 B downstream |
| UDP batch entry count | 2 to 16 |
| Single padding item (`PADDING` value, `pad_len`, or one unknown optional TLV `value_len`) | 0 to 4,096 B (`FIN` unknown optional TLVs ≤ 64 B total encoded length) |
| `TIMING` value | 1 to 49 B, matching bitmap exactly |
| Per-flow upstream early data | 65,536 B payload, 16 payload units, 16,384 B (`PADDING` values + `PADDED_*` trailing padding + full encoded unknown optional TLVs) |
| Cumulative early encoded plaintext | ≤ 262,128 B across non-terminal messages, ≤ 262,144 B including terminal message |

---

## 5. Flow establishment, capability negotiation, and direction switching

### 5.1 Flow modes and per-flow capability negotiation

#### 5.1.1 Modes and request flags

`OPEN` shares the 1-byte `mode` numbering and 16-bit `open_flags` partitioning with Cage Wire. Each request negotiates independently without inheriting grants from other flows.

| `mode` | Service | `TargetBlock` |
| :--- | :--- | :--- |
| `0x00` | `TCP_CHUNKED` (Wire only) | Parsed as fixed-target structure; rejected as unsupported in Cable |
| `0x01` | `TCP` (corresponds to Wire `TCP_RAW`); carrier determines raw switching | Required (one target) |
| `0x02` | `UDP_FIXED` (corresponds to Wire fixed-target `UDP`) | Required (one target) |
| `0x03` | `UDP_MULTI` | Omitted; TLVs begin immediately after `open_flags` |

- Low 8 bits (`0x00ff`) carry optional requests. `0x0001` is `H3_DATAGRAM`, applicable only to Direct H3 UDP. Unknown or inapplicable optional bits (including Wire's `0x0002`) must be ignored without acknowledgment; without authorization, continue on the reliable stream.
- High 8 bits (`0xff00`) carry required requests. Cable v1 assigns no required bits, and Wire's `NO_REUSE` does not apply. Clients MUST NOT submit requests with unsupported required bits, clear required bits and proceed, or accept a success response for them.
- Senders must clear undefined bits. Multi-target UDP is selected by `mode` without an extra flag bit. Receivers validate `response_flags` per §5.3.1 rather than echoing `open_flags`.

#### 5.1.2 Server first-message checks

1. The first upstream message must be `OPEN` with at least its 4-byte fixed header. Unknown modes lack a known target layout and are rejected directly as unsupported.
2. For defined modes, validate the complete target and all TLVs per §§2.3 and 4.3 first. Even when unknown required bits or critical TLVs are present, structural errors remain `STATUS_PROTOCOL_ERROR` and must not be turned into retryable capability rejections.
3. When structure is valid but the mode is unsupported, multi-target UDP is disabled, or unsupported required bits or unknown critical TLVs are present, the server MUST return `OPEN_ERROR(STATUS_UNSUPPORTED)` with `NO_TARGET_ATTEMPT` before any target operation—never resolving domains, dialing, sending packets, or handing off traffic.
4. Requests passing these checks proceed to §3.4 admission. Clients cannot infer admission from HTTP response headers or `ServerProof` alone.

#### 5.1.3 Standalone `OPEN` record

On Direct WSS the first binary message carries `OPEN` directly; on all other carriers the first upstream message must be a protected `OPEN`. Within the §5.2 budgets, the client may immediately follow it with ready early payload. Framed directions send a separate `FIN` on write close, whereas raw directions close per §5.4.2. Each protected record uses its own sequence number and authentication tag.

Once the server validates the first message and completes admission, it must immediately start target resolution and dialing or establish the UDP association—even if the same read delivered only part of the next record, without waiting for remaining bytes. Subsequent payloads are delivered only after each passes authentication and validation individually. Any later violation must cancel an in-progress dial or close an established target connection, though target contact may already have occurred.

### 5.2 Early-data budgets and flow control

Each request meters independently starting from `OPEN`. Verifying `ServerProof`, switching upstream format, or splitting HTTP frames never resets budgets. Before validating a complete `OPEN_OK`, the client must obey all limits below.

1. **Application data**. All TCP bytes, UDP payloads, and multi-target UDP `TargetBlock` fields total at most 65,536 bytes. Each framed TCP payload message counts as one unit, and UDP counts per packet (including empty packets and every entry inside a batch), up to 16 units total. Raw streams count bytes only. When budget is insufficient, pause application writes without splitting datagrams. If only the framed unit budget is exhausted, Direct TCP may use its remaining raw byte budget once `ServerProof` is verified.
2. **Padding and message count**. `OPEN`, control fields, padding, outer message headers, and authentication tags do not count toward application data budgets. `PADDING` (`0x7f`) values, `PADDED_*` trailing padding (`pad_len`), and the full encoded lengths (`type(1) + qvarint(value_len) + value_len` per item) of all unknown optional TLVs total at most 16,384 bytes. Pre-sending `CONTROL` is forbidden. One `OPEN`, at most 16 payload units, and at most one `FIN` or `ABORT` yield at most 18 messages. A standalone `AEAD_END` is handled separately under §5.4.1.
3. **Cumulative encoded plaintext**. Metered per complete message, including `kind`, lengths, padding, and unknown extensions, while excluding outer message headers, authentication tags, raw stream bytes, and `AEAD_END`. Non-terminal messages total at most 262,128 bytes, and total plaintext including a final `FIN` or `ABORT` is at most 262,144 bytes. Send extensionless `FIN` (`03`) or `ABORT` (e.g., `04 30`) when needed to fit.
4. **Server read-ahead**. Before committing `OPEN_OK`, the server enforces the same budgets on read-ahead. Protected Direct H2/H3 upstream messages count against early-data budgets whenever they arrive, up to the §5.4.1 protection terminator. A client finishing with a protected `FIN` or `ABORT` even after validating a success response must still obey these limits.
5. **Flow control**. Once open is confirmed, either peer may send padding-only `CONTROL` messages on a still-writable framed direction (on Direct H2/H3 upstream, only after finishing `AEAD_END`), with at most 4,096 bytes of padding per message and rate-limited frequency. Both peers must keep processing reverse traffic while writing and release HTTP receive flow-control credits promptly when reading messages spanning flow-control windows.

### 5.3 Open responses, status codes, and basic timing

#### 5.3.1 Open outcome and response flags

The first downstream message MUST be `OPEN_RESPONSE` or `ABORT` (when the client aborts early, there may be no downstream message; see §6.4). In `OPEN_RESPONSE`, `status = 0` denotes `OPEN_OK` and nonzero denotes `OPEN_ERROR`. The rules below apply across all modes and carriers.

| `response_flags` mask | Meaning | Reception rule |
| :--- | :--- | :--- |
| `0x0003` | `resolved_family` | Allowed on success or failure: `0` unknown/inapplicable, `1` IPv4, `2` IPv6, `3` invalid |
| `0x0004` | Wire Flow Trailer grant | Forbidden in Cable |
| `0x0008` | `DRAINING` | Allowed on success or failure; advises choosing another node for new requests |
| `0x0010` | Wire `LOAD_VALID` | Forbidden in Cable; load is carried by `LOAD_HINT` |
| `0x0020` | `NO_TARGET_ATTEMPT` | `OPEN_ERROR` only; absent bit gives no guarantee (§7.2) |
| `0x0040` | `H3_DATAGRAM_ACK` | Success response on Direct H3 UDP requesting `H3_DATAGRAM` only |
| `0x0f80` | Reserved critical bits | Any set bit is a protocol error |
| `0xf000` | Reserved advisory bits | Ignore unknown advisory bits |

Senders must clear undefined bits. Clients MUST reject forbidden bits, invalid address family `3`, unrequested or inapplicable grants, and any grant on a failure response. Neither `resolved_family` nor `DRAINING` alters the status code or authorizes automatic retry. For example, `02 13 00 28` signals node draining with the no-target-attempt guarantee, whereas `02 12 00 0a` signals quota rejection with draining advice and IPv6 family without that guarantee.

Both success and failure responses may carry `LOAD_HINT`, computed from admitted node flows and node flow capacity as `min(255, floor(255 * admitted / limit))`. Omit it when no reliable sample exists or capacity is unknown or zero; an explicit `0` indicates utilization below `1/255`. User-quota rejections still report actual node utilization. Load hints neither change fault attribution nor authorize automatic retry. For example, `02 12 00 20 10 01 ff` reports quota rejection with the no-target-attempt guarantee and node load `255`.

Success responses may carry TLVs permitted by §4.3. Once validated in full, the client confirms flow open and lifts early-data limits without waiting for application bytes. Ready initial downstream payload may be coalesced immediately after the response—as a separate message when framed, or directly as raw bytes on Direct H2/H3 TCP—without delaying the response to coalesce.

#### 5.3.2 Shared `StatusCode` and directional constraints

Wire and Cable both use a 1-byte unsigned status code. Zero denotes open success only; `OPEN_ERROR` and `ABORT` codes must be nonzero and obey the directional rules below.

| Code | Constant | Attribution range | Meaning |
| :--- | :--- | :--- | :--- |
| `0x00` | `STATUS_OK` | Success | Success (forbidden in `OPEN_ERROR` and `ABORT`) |
| `0x01` | `STATUS_DNS_FAILED` | Target (`0x01..=0x0F`) | Target domain resolution failed |
| `0x02` | `STATUS_UNREACHABLE` | Target (`0x01..=0x0F`) | Target network or host unreachable |
| `0x03` | `STATUS_REFUSED` | Target (`0x01..=0x0F`) | Target refused connection |
| `0x04` | `STATUS_TIMED_OUT` | Target (`0x01..=0x0F`) | Target connection timed out |
| `0x05` | `STATUS_RESET` | Target (`0x01..=0x0F`) | Target connection reset |
| `0x10` | `STATUS_POLICY_DENIED` | Admission & auth (`0x10..=0x1F`) | Proxy policy denied target |
| `0x11` | `STATUS_AUTH_REVOKED` | Admission & auth (`0x10..=0x1F`) | Authorization revoked or expired |
| `0x12` | `STATUS_QUOTA_EXCEEDED` | Admission & auth (`0x10..=0x1F`) | User or node quota exceeded |
| `0x13` | `STATUS_DRAINING` | Admission & auth (`0x10..=0x1F`) | Node is draining |
| `0x20` | `STATUS_PROTOCOL_ERROR` | Protocol & negotiation (`0x20..=0x2F`) | Invalid framing, state, or field |
| `0x21` | `STATUS_UNSUPPORTED` | Protocol & negotiation (`0x20..=0x2F`) | Unsupported capability, transport, or parameter combination |
| `0x30` | `STATUS_CANCELLED` | Active cancellation (`0x30..=0x3F`) | Either direction, `ABORT` only; entire range counts against neither target nor proxy |
| `0x40` | `STATUS_PROXY_FAILED` | Proxy internal failure (`0x40..=0x4F`) | Proxy node itself failed to open or forward; downstream `OPEN_ERROR` or `ABORT` only |
| `0x50..=0xFF` | Unassigned extension range | Unspecified error | Preserve raw value; check message and direction |

Use `STATUS_PROXY_FAILED` for local socket exhaustion or failures of the node's own resolver or outbound components. Faults with explicit target-side evidence—such as nonexistent target domains or target connection refusals—remain target-attributed. Fault attribution does not prove whether the target was contacted. Unknown codes in the proxy-failure range inherit its directional and attribution rules and MUST NOT be taken to imply automatic retry eligibility.

Receivers MUST preserve the raw numeric value of unknown nonzero codes and attribute them by range, enforcing the message and directional rules below uniformly across known and unknown codes (any violation is a protocol error):
- **`OPEN_ERROR` (S2C only)**: Permits nonzero codes in `1..=0xFF` **except `0x30..=0x3F`**;
- **Downstream `ABORT` (S2C)**: Permits all nonzero codes in `1..=0xFF`;
- **Upstream `ABORT` (C2S)**: Permits all nonzero codes in `0x01..=0xFF` except `0x01..=0x1F`, `0x21` (`STATUS_UNSUPPORTED`), and `0x40..=0x4F`. Unknown codes in `0x30..=0x3F` are treated as active cancellation.

#### 5.3.3 Basic timing (`TIMING`)

Only the server may send `TIMING` on a framed downstream direction. Timing requires no negotiation, and clients must not delay flow confirmation or completion waiting for timing. Servers should attach already-collected samples to `OPEN_RESPONSE` without waiting for extra measurements or initial target bytes.

Receivers validate the complete message before using any sample. The target address family is taken uniformly from `response_flags & 0x0003` on `OPEN_RESPONSE` and retained across subsequent timing samples on the same flow; if `ABORT` arrives directly before `OPEN_RESPONSE`, the address family is unknown. Once Direct H2/H3 TCP succeeds, downstream switches immediately to raw mode with no further timing. Still-framed downstream directions may report further samples via `CONTROL` and attach a final sample on `FIN` or `ABORT`. Appendix A defines the encoding.

### 5.4 Direct setup-protection transition and TCP raw mode

#### 5.4.1 Direct setup-protection transition steps

1. **Send the request immediately.** Direct H2/H3 clients immediately send a standalone protected `OPEN` and may follow with protected early-data records. Even if the proof arrives early, the first `OPEN` must be protected. After validating the first message and completing admission, the server dials immediately without waiting for a second record, switch marker, or request completion.
2. **Verify the server.** Verifying `200` and the §3.5 proof grants permission to switch reliable upstream. The proof itself neither triggers switching, lifts §5.2 early-data limits, nor authorizes H3 Datagrams. After sending the proof, the server continues reading in-flight records in protected format.
3. **Switch on demand.** Finish writing already-sealed records in order. When subsequent budget-permitted reliable payload is first ready to send, the client sends one `AEAD_END` followed immediately by that payload (coalescing permitted), without waiting for `OPEN_OK` and never sending the marker merely because a response arrived or a timer expired. Maintain backpressure when budget is exhausted and resume immediately once budget lifts. H3 HTTP Datagrams follow §6.2.2.
4. **Upstream boundary.** Once the server verifies the complete marker, it parses from the very next byte per §5.4.2 and MUST permit target dialing to still be in progress. TCP enters raw mode, while the reliable UDP channel switches to §4.2 ordinary framing. Never parse raw bytes as control records or require simultaneous arrival of marker and payload. Framed directions never switch again.
5. **Clean write close.** To close writes before committing the marker, the client sends a protected `FIN`, immediately closes the request send direction, and continues reading the response—both before and after `OPEN_OK`. Write close must not overtake pending payload. Protected `FIN` and `AEAD_END` are mutually exclusive, and short writes finish only the original record; once marker transmission has started, finish writing it and close writes under the post-switch format. Clean EOF during the protected phase cannot substitute for a protection terminator.
6. **Downstream confirmation.** The first Direct downstream message uses §4.2 plain framing with its `kind` byte and no inner nonce or tag. Only after validating the complete success response—fields, extensions, and grants—does the client confirm target connection, lift early-data limits, and process subsequent bytes per §5.4.2. Upstream and downstream transitions do not depend on each other.
7. **Rejection and abort.** Even after receiving upstream raw bytes, the server may still return `OPEN_ERROR` and discard early data. After receiving rejection or abort, neither send nor await a switch marker. Framed directions send `ABORT` in their current format; raw directions use HTTP stream cancellation. Corrupted records, authentication failures, truncation, or timeouts terminate the request without retrying another parser, canceling any pending dial or closing any established target connection.
8. **Direct WSS.** Once the client verifies `101` and the proof, both peers use §4.2 ordinary framing from the very first message—including `OPEN`, early payload, open result, and `FIN`—with no `AEAD_END`. All CDN carriers use bidirectional inner AEAD throughout and never switch.

#### 5.4.2 Post-switch data formats and Direct H2/H3 TCP teardown

Both peers MUST determine data format strictly from carrier and flow mode, never from leading payload bytes, optional capability bits, or local preference. Direct H2/H3 TCP uses raw mode; Direct H2/H3 reliable UDP and Direct WSS remain framed; CDN remains protected and framed throughout. Direct H3 UDP HTTP Datagrams still negotiate per §6.2.2.

The following rules govern Direct H2/H3 TCP:

- The success response is framed independently per §5.3.1. Once the server writes and the client validates that complete response, downstream carries raw application bytes starting from the next byte. Ready initial target bytes may share the same HTTP DATA frame immediately after the response.
- While upstream remains open, once the client writes and the server verifies protected `AEAD_END`, upstream carries raw application bytes starting from the next byte. An upstream direction already closed by protected `FIN` stays closed while downstream switches normally. If a single read spans the switch boundary in either direction, deliver the trailing bytes once in raw order.
- Raw directions MUST NOT insert gRPC message headers, record headers, `DATA`, `FIN`, `ABORT`, `PADDING`, `TIMING`, or any other protocol messages; even bytes coinciding with a valid message syntax are delivered verbatim. Raw payloads are unconstrained by §4.4 single-message size limits while obeying HTTP flow control and multiplexing.
- Zero raw bytes are valid: receivers must not reject clean half-close merely because no raw bytes followed the switch boundary. Clean half-close is signaled by closing that HTTP stream direction (H2 `END_STREAM` or H3 stream FIN). On clean downstream completion, the server MUST send a single `grpc-status: 0` trailer and finish the response without waiting for upstream closure. The client may keep uploading and must validate downstream trailers, treating missing or nonzero `grpc-status` as abnormal.
- Abnormal termination uses native HTTP stream cancellation—H2 `RST_STREAM` or H3 `STOP_SENDING` / `RESET_STREAM` on open directions—never appending error codes to raw bytes or reverting to framing. Missing protection terminators on normal paths or truncated protected messages are likewise abnormal.

---

## 6. Flow lifecycle, UDP associations, and carrier teardown

### 6.1 Multi-dimensional state model and flow state machine

Each flow tracks flow state, record protection, and framing independently. CDN is `Protected` both ways throughout. Direct downstream and Direct WSS upstream are always `TLS-only`, while Direct H2/H3 upstream transitions from `Protected` to `TLS-only`. Only Direct H2/H3 TCP enters `Raw`, bounded upstream by `AEAD_END` and downstream by the complete success response; neither direction blocks waiting for the other to switch.

| Flow state | Permitted operations and transitions |
| :--- | :--- |
| `Init` | Initial state of a new request. Only the client may send the first message starting with `OPEN` to enter `Opening`. No state returns to `Init` |
| `Opening` | Client may send early data within §5.2 budgets and half-close early (framed `FIN` or raw HTTP half-close). Server returns outcome before downstream payload: `OPEN_OK` enters `Established` (or `HalfClosed` if one side already ended), delivering buffered data in order and honoring any early `FIN`; `OPEN_ERROR` discards buffered data and enters `Closed` |
| `Established` | Bidirectional transfer in the format determined by §§1.2 and 5.4. Clean half-close in either direction (framed `FIN` or raw HTTP stream half-close) enters `HalfClosed` |
| `HalfClosed` | The closed direction MUST NOT send further payload or duplicate `FIN`; the receiver delivers preceding bytes in order and half-closes the TCP socket write side while reverse traffic continues. Clean half-close of the remaining direction enters `Closed` |
| `Closed` | Clean bidirectional completion or open rejection; perform carrier teardown only. Rejections require no application `FIN` |
| `Aborted` | Aborted upon sending or receiving `ABORT`, protocol error, or transport failure; no further payload transfer permitted |

Only after a message (including all TLVs, batch entries, and padding) passes validation in full may an endpoint accept an open result, deliver payload, or apply `FIN`.
- TCP sends `OPEN_OK` only after the target TCP connection is established; UDP `OPEN_OK` confirms association setup without guaranteeing remote reachability.
- After sending `FIN` in a direction, that sender MUST NOT transmit any further payload or control message for this flow, including `ABORT` and `CONTROL`, and must never append `AEAD_END` after a protected upstream `FIN`.

### 6.2 UDP associations and Direct H3 HTTP Datagrams

#### 6.2.1 Fixed-target and multi-target UDP associations

`OPEN.mode` uniquely determines the association type; mixing packet formats of the two modes is a protocol error.

- **Fixed target (`0x02`)**: `OPEN` carries one `TargetBlock`; the reliable channel uses `0x12`, `0x13`, or `0x16`, carrying `0..=65,507` payload bytes per packet. Before `OPEN_OK`, the server MUST complete any required domain resolution, authorization, and target IP/port selection, returning the appropriate `OPEN_ERROR` on failure, and MUST NOT wait for the first datagram; throughout the association it sends only to and forwards replies only from that pinned endpoint regardless of subsequent DNS changes.
- **Multiple targets (`0x03`)**: `OPEN` MUST omit `TargetBlock`; `OPEN_OK` confirms only association setup. The reliable channel uses `0x14`, `0x15`, or `0x17` (`TargetBlock` per §2.3.3: destination on C2S, actual reply source binary IP and port on S2C, never a domain). The server resolves, authorizes, and routes per target; resolution failure, policy denial, or unreachability **drops only the affected packet** without disturbing other targets in the association. By default, the server MUST forward replies only from endpoints to which this association has already sent packets unless explicitly permitted by policy.

Receivers validate wire framing across the entire message before applying per-packet target policy: in multi-target downstream, even if only the last entry encodes a domain source, reject the entire message without delivering earlier entries, whereas upstream resolution or policy failures on syntactically valid domains remain per-packet drops.

**Reliable-stream batching**. Senders may batch adjacent datagrams already committed to the reliable stream while preserving packet order and boundaries and never crossing control messages. The reference implementation batches queued adjacent datagrams only after open confirmation without adding batching delay, capping each batch at 16 packets and 65,536 plaintext bytes and dropping individual queued packets older than 250 ms; these sender policies do not narrow §4.4 receiver limits.
If a single payload received from a local inbound or external UDP socket exceeds `65,507` bytes (including `65,508..=65,527` bytes carryable over ordinary IPv6), the sender MUST drop the entire packet before encapsulation and MAY report a length error to the local caller, without truncating and forwarding, terminating the association, or affecting other targets. Receive buffers must hold a complete datagram or detect truncation reliably; oversized packets from the protocol peer remain wire-format errors.


#### 6.2.2 Direct H3 HTTP Datagram extension binding

This section specifies HTTP Datagram semantics on Direct H3 UDP POST streams [RFC 9297 §2]. Sending HTTP Datagrams is permitted only when all three hold simultaneously: (1) the QUIC peer advertised `max_datagram_frame_size > 0`; (2) both peers sent and received `SETTINGS_H3_DATAGRAM = 1`; and (3) this flow's `OPEN.open_flags` set `0x0001` and its success `response_flags` set `0x0040` (unnegotiated POST streams have no datagram semantics):

```text
fixed = quic_varint(stream_id / 4) || udp_payload(0..=65,507)
multi = quic_varint(stream_id / 4) || TargetBlock || udp_payload(0..=65,507)
```

- **Dual-path switching and dispatch**: The server MUST commit `OPEN_OK` carrying the grant on the reliable stream first; the client uses the reliable channel until validating that complete `OPEN_OK` response, and prefers HTTP Datagrams thereafter. Neither sending nor receiving HTTP Datagrams triggers `AEAD_END` or alters reliable-stream parser state. If a post-grant datagram first falls back to the reliable stream while upstream is still protected, send `AEAD_END` first; if all post-grant datagrams use HTTP Datagrams and no other ordinary message is sent, reliable upstream finishes directly with a protected `FIN`. Senders MUST NOT retransmit an already-submitted datagram across paths, and cross-path delivery order is unordered.
- **Queueing during negotiation**. Flow confirmation and Datagram authorization take effect atomically for the sender. Before authorization is known, process only the current packet as a standalone reliable packet; once authorized, evaluate every queued packet—including packets queued during negotiation—individually for HTTP Datagram eligibility rather than flushing undecided queued packets onto the reliable stream alongside the first packet.
- **Oversized datagrams**: Both directions check available QUIC DATAGRAM payload capacity against the actual encoded `quarter_stream_id`, `TargetBlock` (in multi-target mode), and full UDP payload. Packets exceeding available capacity SHOULD be dropped (optionally reporting a local length error or Packet Too Big to the source) without aborting the association; apply the same rule if path MTU shrinks before transmission.
- **Reliable-channel fallback exception**: When an application explicitly requires reliable delivery, or available QUIC DATAGRAM payload cannot fit the 1,200-byte packet required by inner QUIC, a sender MAY by local policy route an unsubmitted packet over the same request's reliable stream. For packets too large for QUIC DATAGRAM encapsulation, the reference implementation falls back to the reliable stream only when the UDP payload itself does not exceed 1,200 bytes (excluding `TargetBlock`), continuing on the reliable stream when unnegotiated or ungranted. This avoids inspecting encrypted path probes while preventing unconditional reliable fallback of larger packets from inflating inner path-MTU discovery or causing persistent head-of-line blocking; see [RFC 9298 §6.1](https://www.rfc-editor.org/rfc/rfc9298.html#section-6.1) and [RFC 9000 §14](https://www.rfc-editor.org/rfc/rfc9000.html#section-14).
- **Error-scope isolation (connection vs. stream)**:
  - If `quarter_stream_id` (`stream_id / 4`) cannot be decoded or exceeds `2^60 - 1`, the receiver MUST close the QUIC connection with connection-level `H3_DATAGRAM_ERROR (0x33)`;
  - Send only while the corresponding send direction remains open; late datagrams for a closed receive direction MUST be silently discarded; datagrams arriving before stream creation or grant confirmation may be dropped or briefly buffered, and MUST NOT be delivered before confirmation; open request streams confirmed not to use Datagrams abort with stream-level `H3_DATAGRAM_ERROR` per [RFC 9297 §2];
  - On an **authorized association whose receive direction remains open**, an invalid `TargetBlock` inside an HTTP Datagram (such as port `0`, a domain source downstream, or mapped IPv6) or a UDP payload exceeding `65,507` bytes in either mode MUST abort **only that flow** as a protocol error and MUST NOT close the entire QUIC connection.

#### 6.2.3 UDP half-close and server idle reclamation

Client-first `FIN` ends upstream only while replies continue downstream. When the server sends downstream `FIN` first for idle reclamation: the client MUST stop submitting new packets and promptly send any unsent upstream `FIN` in the reliable stream's current protection state without switching format solely to close; until that upstream `FIN` arrives, the server silently drops valid in-flight datagrams (without forwarding, reviving the association, or extending the deadline) while continuing to parse framing, verify records under current protection state, and advance sequence numbers on the reliable channel. This teardown wait MUST bound both time and byte count (aborting the carrier on overrun), and normal idle reclamation MUST NOT be recorded as a target timeout; authentication failures, corrupted records, or upstream payload after reliable upstream `FIN` remain protocol errors.

### 6.3 WSS single-flow lifecycle and closing handshake

Direct and CDN WSS share the same request lifecycle for both TCP and UDP:

1. After each Upgrade, the client MUST send a standalone `OPEN` message per §5.1.3, and `OPEN` MUST NOT appear in any subsequent message. A receiver observing a second `OPEN` MUST terminate the connection with a protocol error without resolving, dialing, or sending packets for it.
2. On the normal path, each direction MUST send application `FIN` immediately upon finishing payload transmission without waiting for the reverse direction. After one-way `FIN`, continue processing reverse payload and WebSocket control frames; UDP idle reclamation follows §6.2.3.
3. Once bidirectional `FIN` has completed and the final message is flushed, the server MUST initiate WebSocket `Close(1000)`, to which the client responds with a Close frame. Both peers may initiate Close simultaneously once these conditions hold without sending duplicate Close frames, enforcing a bounded close-handshake timeout.
4. `Close` never substitutes for application `FIN`; an empty zero-byte `Close` frame lacking the 2-byte status code does not satisfy clean `Close(1000)` completion, and non-UTF-8 close reason text is a protocol error. A message carrying `FIN` takes effect only after full reassembly and validation. Receiving `Close` before bidirectional `FIN` on the normal path, missing `Close(1000)`, or message truncation is abnormal; open rejections and aborts tear down per §6.4.

### 6.4 Open rejection, abnormal abort, and per-carrier teardown

- **Termination messages**. In `Opening`, `Established`, or `HalfClosed`, either peer may send `ABORT` on a still-writable framed direction to abort the entire flow; concurrent cross-direction aborts count as one. If the send direction already sent `FIN` or entered raw mode, cancel the HTTP stream or close the WSS connection directly and discard late dial results. `OPEN_ERROR` and `ABORT` may carry only TLVs permitted by §4.3, take effect only after full validation, and prohibit any subsequent payload or control messages.
- **Per-carrier teardown**: When the framed direction remains writable, the peer initiating rejection or abort finishes writing the termination message promptly; upon sending or validating a complete termination message, stop submitting payload, discard in-flight payload, and close the request stream or WSS connection (if client `ABORT` arrives before the server sends an open result, the server need not send `OPEN_OK` / `OPEN_ERROR`; neither peer waits for extra payload, `FIN`, or `AEAD_END`, aborting the carrier if the current message cannot finish safely or teardown exceeds a bounded deadline):
  - **gRPC (H2 / H3)**: After sending or receiving a complete termination message, if the request send direction is still writable, the client MUST close it immediately (H2 `END_STREAM` or H3 stream FIN) to release concurrent stream quota, MUST NOT append application `FIN`, and MUST NOT wait passively for server cancellation. Normal framed responses never send trailers early merely because downstream finished first (raw downstream follows §5.4.2); after sending or receiving a termination message, if the response direction is still writable, the server MUST send `grpc-status: 0` trailers and close the response cleanly—**only after writing the complete response and trailers** MAY the server stop receiving remaining request bytes via H2 `RST_STREAM(NO_ERROR)` or H3 `STOP_SENDING(H3_NO_ERROR)`; even if H3 `STOP_SENDING` arrives first, the client MUST still read and validate the complete response.
  - **WSS**: After writing and flushing the termination message, the sender immediately initiates `Close(1000)`, and both peers discard in-flight payload and complete the close handshake within bounded time and byte limits, aborting the underlying connection on overrun.
- **Truncation and abnormal EOF**: Message truncation, EOF on a framed direction before application `FIN` on the normal path, incomplete WSS close handshakes (§6.3), or missing `grpc-status: 0` trailers on gRPC responses are transport errors (neither HTTP `200`, trailers, nor WSS `Close` substitutes for framed application `FIN`, whereas `OPEN_ERROR` and runtime `ABORT` require no application `FIN`).

---

## 7. Submission state and safe retry

### 7.1 Client request submission states

- **`NotSubmitted`**: No write operation capable of transmitting `OPEN` has been submitted yet, allowing carrier or node reselection; however, even submitting HTTP authentication headers alone may already have consumed the Token, so any retry MUST generate a fresh nonce and Token.
- **`PossiblySubmitted`**: Entered immediately before the first operation that may write `OPEN`. Thereafter, partial writes, timeouts, disconnections, lost confirmations, or zero received application bytes (including H3-to-H2 fallback transitions) MUST NOT trigger automatic replay.
- **`Confirmed`**: Entered upon validating a complete `OPEN_OK`; automatic replay is prohibited.
- **Open rejection (`OPEN_ERROR`)**: Validating a complete rejection response matching this request and flow (including required record authentication, all fields, and trailing padding) ends this attempt; a subsequent outer teardown failure is logged as a transport error without revoking an already-validated rejection guarantee, while clean outer closure never repairs a truncated rejection response.

### 7.2 `NO_TARGET_ATTEMPT` guarantee boundary and automatic retry

`NO_TARGET_ATTEMPT` (`response_flags & 0x0020 != 0`) is permitted solely on `OPEN_ERROR` for the current attempt. Its guarantee semantics, mandatory clearing conditions, server `SHOULD`-set recommendation, the four retry-eligible status codes (`STATUS_DRAINING`, `STATUS_QUOTA_EXCEEDED`, `STATUS_UNSUPPORTED`, `STATUS_PROXY_FAILED`), and full early-payload reconstruction plus fresh re-authentication requirements match [Cage Wire §7.2](./cage-wire-rfc.md#72-no_target_attempt-guarantee-and-automatic-retries) identically.

### 7.3 Direct H2/H3 transport-level unprocessed proof and `GOAWAY` ordering

Beyond application-layer `NO_TARGET_ATTEMPT`, **solely on Direct H2/H3 carriers before receiving any server proof or application-layer result**, if the direct peer proves via standard HTTP mechanisms that the request stream was left unprocessed, the client MAY generate a fresh Token and retry automatically:
- **HTTP/2**: Receiving `GOAWAY` with `stream_id > last_stream_id`, or `RST_STREAM(REFUSED_STREAM)` for that stream [RFC 9113 §§6.8, 8.7];
- **HTTP/3**: Receiving `GOAWAY` with `stream_id >= goaway_id`, or `H3_REQUEST_REJECTED` for that stream [RFC 9114 §§4.1.1, 5.2];
- **Scope restriction**: Direct WSS and **all CDN carriers (including CDN H2/H3)** have no such transport-layer exception because stream refusal or `GOAWAY` from an intermediary cannot prove that the origin left the request unprocessed.

**Server ordering between request processing and `GOAWAY`**: The server MUST coordinate the boundary between starting request processing (at latest upon §3.4 takeover) and emitting every `GOAWAY`:
- Once processing or takeover begins for a request, the server MUST NOT emit `REFUSED_STREAM` or `H3_REQUEST_REJECTED` on that stream, and every subsequent H2 `GOAWAY` MUST satisfy `last_stream_id >= stream_id` while every subsequent H3 `GOAWAY` MUST satisfy `goaway_id > stream_id`;
- Conversely, for any stream already marked unprocessed by those refusal codes or any previously emitted `GOAWAY`, the server MUST NOT parse, take over, claim deduplication state, or dial targets for it.

---

## 8. Security and privacy considerations

- **Direct trust boundary**. `ServerProof` binds the exact request Token and current end-to-end TLS connection. H2/H3 clients hand upstream bytes to outer-only protection only after verifying the proof; WSS clients verify the proof before sending the target. The proof does not authenticate subsequent response bodies. Whenever an untrusted intermediary terminates outer TLS, deployments MUST use CDN mode.
- **CDN trust boundary and symmetric-key scope**: In CDN mode, HTTP status codes, response headers, trailers, and WSS control frames sit outside inner AEAD protection, so clients MUST verify inner authenticated records and protocol state transitions before confirming flow open or clean completion (intermediaries can still delay, drop, or sever connections). Version 1 uses symmetric pre-shared keys: inner AEAD protects payloads from intermediary inspection and tampering, whereas future compromise of a long-term PSK would permit decrypting recorded CDN traffic; automatic per-epoch key rotation bounds per-key encryption volume and erases prior working secrets in memory.
- **Identity unlinkability, mixed-ingress cost, and fallback trust boundary**: Direct UUID masking binds per-request `client_nonce` and the connection exporter so wire fields do not link requests across a connection (the direct TLS terminator knowing `service_id` and the exporter recovers the UUID). CDN uses randomized `match_tag` values to hide static user indices from TLS-terminating edges; on a mixed Direct+CDN listener, an unauthenticated request incurs at worst one `O(N)` CDN candidate scan. Under the §3.4 three-stage model, Stage 1 (no real key verified) passes unmodified headers and body to ordinary HTTP routing, whereas Stage 2 (real key verified, pre-takeover check failed) returns local `404` without contacting fallback. Because duplicate authentication headers, edge URL rewrites, or unsynchronized multi-instance key rollouts can still cause genuine credentials to enter Stage 1 and reach fallback, **operators MUST keep `fallback` backends inside their own controlled trust boundary and SHOULD NOT configure untrusted third-party external sites as fallback upstreams**.

---

## 9. Interoperability test vectors and conformance cases

The vectors below use fixed test inputs solely for interoperability verification; these keys and nonces MUST NOT be reused in production.

### 9.1 Authentication Tokens and context-hash vectors

- **Common baseline inputs**:
  - `psk`: 32 bytes of `0x42`; `user_id_16B`: 16 bytes of `0x11`; `tls_exporter_32B`: 32 bytes of `0x22`; `client_nonce`: 16 bytes of `0x33`;
  - `service_id = "edge.example.com"`, `path_and_query = "/api.v1.SyncService/Stream"`;
  - Direct H2/H3 uses `auth_flags = 0x0a` (ChaCha20-Poly1305) and Direct WSS uses `0x08`, unpadded (`pad_len = 0`).
  - CDN uses timestamp `ts = 1700000000` and `auth_flags = 0x07` (AES-256-GCM), unpadded (`pad_len = 0`).

| Scenario and parameters | 59-byte binary Token (hex) |
| :--- | :--- |
| Direct H2 (first stream `stream_id = 1`) | `33333333333333333333333333333333b091909169a060042682f4effb10c62ce615444a3186eaa6e8bf365b9fef89d5d1c5ef59586ba2cca198d9` |
| Direct H3 (first stream `stream_id = 0`) | `33333333333333333333333333333333b091909169a060042682f4effb10c62ce615444a3186eaa6e8be3607cf83706a949d55fd505f9a231e6876` |
| Direct H3 (second request stream `stream_id = 4`) | `33333333333333333333333333333333b091909169a060042682f4effb10c62ce615444a3186eaa6e8ba36bc8dd40abe9efcec8a332f7a7f0fa6e9` |
| Direct WSS (fixed `1`) | `33333333333333333333333333333333f061823021aefb256383c4d6ee8619bf64fbc4043cd3cff0e4722e81c73393a8997e73e56f17071b873c57` |
| CDN H2 / H3 | `33333333333333333333333333333333c0a22ce4fd607504d38e74f7f4f0315ab58bf04913650d0bd9baf8624514216db35286d06af5b3b301184e` |
| CDN WSS | `33333333333333333333333333333333a9be63fbf1cad8e38f69c71b90fba6f891f034954e642edf4c17ba72226589955cf64d262fb55e6842c577` |
| Direct H2 (`stream_id = 1`, replacing only UUID with `00112233-4455-4677-8899-aabbccddeeff`, input bytes `00112233445546778899aabbccddeeff`) | `33333333333333333333333333333333a191a3b33ce43762bf0a4f4526dc39c23ff89350d5c04a2ee13a4897f305db231e54be303b3e3a44804733` |

Corresponding Direct server proof header values (default `x-request-id`, in table order above, skipping CDN):

| Carrier | Status | Proof |
| :--- | ---: | :--- |
| H2 stream 1 | 200 | `GaCGXqqThGa7TnkUpkm63Q` |
| H3 stream 0 | 200 | `9WflOcSTNuu4AClB2-_k1w` |
| H3 stream 4 | 200 | `YrwJvd7S3KWk6psB4YmuRQ` |
| WSS | 101 | `zj2yszseLJpt-njcOT9QIg` |
| H2 stream 1, replaced UUID | 200 | `v3ermzvmO2A6p-_nDNHMpQ` |


- **CDN raw query-string context-hash vector**: Changing the CDN H2/H3 request target above to `/sync?a=%2F&b=1` yields `lp(path_and_query) = 000f2f73796e633f613d25324626623d31` and `ctx_hash_32B = 959c64b0053cf9bd8b202e7938019f1d4e27dcbd17ee01c766bc0dbf5cad7a6c` (changing `%2F` to `%2f`, reordering query parameters, or comparing `/sync` against `/sync?` produces a mismatch).

### 9.2 Data-plane inner AEAD records and epoch-rotation vectors

All tables below omit the outer 5-byte gRPC message header. Only the CDN downstream `(epoch, seq) = (0, 0)` record includes the 16-byte plaintext `server_nonce` prefix. Empty plaintext is written "Empty" and encodes zero bytes.

#### 9.2.1 Direct H2/H3 TCP setup and switch to raw mode

Using §9.1 Direct H2 first-stream inputs (`stream_id = 1`, `u64_be(stream_id) = 0000000000000001`), `epoch = 0`, target TCP `1.1.1.1:443`, early payload `hello`, and `open_flags = 0`: after verifying `200` and the proof, the client sends `AEAD_END` once the next upstream `hello` is ready.

| Direction and sequence | Message plaintext (hex) | Wire message body (hex, without gRPC header) |
| :--- | :--- | :--- |
| C2S `(0, 0)` · `OPEN` | `01010000010101010101bb` | `8e3d18da529f4f44c8178cab88362157af3efa5d2dc206249e7f65` |
| C2S `(0, 1)` · `DATA("hello")` | `1068656c6c6f` | `9cb43526a5b97cdafffff1abb91b971471546a213c03` |
| S2C · `OPEN_OK` | `02000000` | `02000000` |
| C2S `(0, 2)` · `AEAD_END` | Empty | `4871a482cadbe1cafbb998d79479cd72` |

Even if `OPEN_OK` arrives later, `AEAD_END` above retains the exact same encoding. When coalesced with the first raw chunk, the HTTP DATA payload contains `00 00 00 00 10`, the 16-byte tag above, and `68 65 6c 6c 6f`—placing the first raw byte at zero-based offset 21—followed directly by closing the request send direction without an application `FIN`.

For the same `OPEN` plaintext on Direct H3 request streams, the complete C2S `(0, 0)` record is:

| `stream_id` | Wire message body (hex, without gRPC header) |
| :--- | :--- |
| `0` | `bc6d959dbf2ebef23f3ab8f1dcc3d24c483f7a0d1a5ff0d2e2e467` |
| `4` | `02cd59cc6ec696dfa22899565362de449d1e9f05e8490a27a18478` |

#### 9.2.2 Three independent Direct H2 setup vectors

The three independent Direct H2 requests below share §9.1 common inputs, `stream_id = 1`, and `epoch = 0`, varying `auth_flags` and `client_nonce`:

1. **Empty-plaintext `AEAD_END` (AES-256-GCM)**. `auth_flags = 0x0e`, `client_nonce` = 16 bytes of `0x55`, Direct proof header value `ajrzg--Wk1TSlFTbuhSjag`. With no early payload, upon verifying the server proof and having initial raw bytes to send, the client transmits `C2S (0, 1)` with gRPC header `00 00 00 00 10`.

| Message and sequence | Record plaintext (hex) | Token or wire record (hex) |
| :--- | :--- | :--- |
| Token | — | `55555555555555555555555555555555bc58ec0bc9986bc3691d2aa375f32271909412ec69daba1dc5b10c82c47ec84df01e562c9ff58e4ccbc226` |
| C2S `(0, 0)` · `OPEN` | `01010000010101010101bb` | `7b0ce36caa92ef0c03f42c9bbb866f5bd816f7a7db4be7089566c8` |
| S2C · `OPEN_OK` | `02000000` | `02000000` |
| C2S `(0, 1)` · `AEAD_END` | Empty | `deaf27b492d69e49b82655a4e6bdc08f` |

2. **Rejection response with trailing padding** (`auth_flags = 0x0a`, `client_nonce` = 16 bytes of `0x77`, Direct proof header value `CSaTIiDlGhvPrd7YZAwJRw`; server returns `STATUS_REFUSED` plus 1 byte of padding, client sends no `AEAD_END`):

| Message and sequence | Record plaintext (hex) | Token or wire record (hex) |
| :--- | :--- | :--- |
| Token | — | `777777777777777777777777777777773898b00b64c050b66d78517f249ff022704189c633b9d373520a8d559bed9909473949f3222592702d036f` |
| C2S `(0, 0)` · `OPEN` | `01010000010101010101bb` | `2d405f0d2e04a90f36b0f8ebeb9687f326de673511d2b09be2edbe` |
| S2C · `OPEN_ERROR` padded | `020300007f0100` | `020300007f0100` |

3. **Three coalesced protected records** (`auth_flags = 0x0a`, `client_nonce` = 16 bytes of `0x99`, Direct proof header value `nE-dwVIGz_BvJT2HjX72ng`). The client submits three gRPC messages in one write—`OPEN`, `DATA("hello")`, and `FIN`—with gRPC headers `00 00 00 00 1b`, `00 00 00 00 16`, and `00 00 00 00 11`, immediately closing the request write side without `AEAD_END`. After writing the success response, the server may stream raw application bytes or send clean trailers directly while upstream stays closed.

| Message and sequence | Record plaintext (hex) | Token or wire record (hex) |
| :--- | :--- | :--- |
| Token | — | `9999999999999999999999999999999958902669e8aaf138e5d6690216dfff635668e9bea3b892af96e496bc99e7c9d85e2284cff0a5f7f20d2318` |
| C2S `(0, 0)` · `OPEN` | `01010000010101010101bb` | `57a7ffc2d57c4b48dcdf2d931b13f635ee9ca51514fea064b3fa45` |
| C2S `(0, 1)` · `DATA("hello")` | `1068656c6c6f` | `981aa740534ae920a66ffff21959a49b61ea5ec7dadd` |
| C2S `(0, 2)` · `FIN` | `03` | `b813f730144867a4011f8d595201aa30f1` |
| S2C · `OPEN_OK` | `02000000` | `02000000` |

#### 9.2.3 CDN dual-suite records and epoch-rotation vectors

- **First CDN upstream and downstream records** (using §9.1 CDN H2/H3 inputs, `ts = 1700000000`, `version = 0x01`, `auth_flags = 0x03` for ChaCha20-Poly1305 and `0x07` for AES-256-GCM; upstream plaintext `01010000010101010101bb`; downstream `server_nonce` = 16 bytes of `0x44`, plaintext `02000000`):

| Record suite | C2S `(0, 0)` wire record (hex) | S2C `(0, 0)` wire record (hex, with 16B `server_nonce`) |
| :--- | :--- | :--- |
| `ChaCha20-Poly1305` | `2f3cba3bece83b7d4ee28415dcf00836b3ab250e83ee49461315f6` | `44444444444444444444444444444444688f20194833be0cfcb85f025e8797f1d6fc691b` |
| `AES-256-GCM` | `9556971a7d46d02363acddb96b8f0f808dfd04ef6cf3272c0aaaa6` | `44444444444444444444444444444444a7cce2e1d5e7cf4cc381b2360281e2eb8d93d030` |

- **Epoch-rotation vectors** (keeping `version`, `ts`, and both `auth_flags` values above, with `user_key` = 32 bytes of `0x01`, `client_nonce` = 16 bytes of `0x02`, `server_nonce` = 16 bytes of `0x03`, `ctx_hash_32B` = 32 bytes of `0x04`, and a test quota of 2 records per epoch; sealing downstream `S2C (epoch = 1, seq = 0)` plaintext `0202020202`, without a nonce prefix):
  - `ChaCha20-Poly1305` (`auth_flags = 0x03`): `f63c68893e859cbe08976b018956c0e8427b81b689`
  - `AES-256-GCM` (`auth_flags = 0x07`): `fb550b1d719ffdaa0f3e5b408db3c7a92fa4a2b4f5`

### 9.3 Conformance and negative test cases

| Case ID | Scenario and input construction | Expected behavior |
| :--- | :--- | :--- |
| `CABLE-CASE-01` | Auth, stream ID, and replay boundaries: (1) valid key with `auth_flags = 0x01`; (2) Direct H3 second request stream (`stream_id = 4`) encoding quarter stream ID `1`, or copying a valid `stream_id = 4` token onto H3 stream `0` or H2 stream `1`; (3) principal with valid key but revoked authorization replaying a claimed CDN token, copying a Direct token across streams, or sending a fresh request; (4) CDN with `max_skew = 120` accepting `ts = 1120` at `1000` s, replayed after hot reload vs. after empty-table restart | (1)–(2) No takeover; both enter Stage 2 (real key verified, metadata or stream ID invalid), returning local `404` before reading body without contacting fallback (mixed listeners must not fall through to CDN); (3) claimed replay or stream-ID mismatch returns Stage 2 local `404`, while fresh request enters Stage 3 takeover and receives `OPEN_ERROR(STATUS_AUTH_REVOKED)`; (4) at `1240` s, hot reload still rejects replay with Stage 2 local `404`, empty-table restart may accept once; at `1241` s token is expired and rejected in Stage 2 even with an empty table |
| `CABLE-CASE-02` | `GOAWAY` lower bounds after taking over Direct H2 stream `5` or Direct H3 request stream `4` | Every subsequent server H2 `GOAWAY` has lower bound `5` (`last_stream_id >= 5`), and H3 `GOAWAY` has lower bound `8` (`goaway_id > 4`) |
| `CABLE-CASE-03` | `01 03 00 80`, `01 03 80 00`, `01 03 80 00 7f 02 00`; also Direct H2 TCP requesting `0x0001` and receiving `02 00 00 40` | Respectively: ignore optional bit, return `02 21 00 20` before target operations, and abort truncated padding as protocol error. Clients must not send the second case or accept inapplicable grants |
| `CABLE-CASE-04` | `02 13 00 28`, `02 12 00 0a`, `02 13 f0 28`; also `response_flags` `0003`, `0004`, `0010`, `0080`, `0020` on success, or `0040` on failure | First three preserve status code and draining hint; cases 1 and 3 carry the no-target-attempt guarantee, case 2 reports IPv6 without guarantee. Reject all remaining cases |
| `CABLE-CASE-05` | (1) `02 03 00 00 7f 01 00`, `04 30`, `04 00`; (2) upstream `04 22`, `04 31`, `04 21`, `04 40`, `04 4f`; (3) rejection on H2 with concurrency limit 1, or H3 receiving `STOP_SENDING(H3_NO_ERROR)` first | (1) Padded rejection and cancellation valid; zero-code abort invalid. (2) Only first two valid upstream. (3) H2 client closes request send direction without `FIN`; H3 client still reads and validates complete response |
| `CABLE-CASE-06` | Pre-send `OPEN`, 16 empty UDP packets, and `FIN`; also test 17th packet, padding-only `CONTROL`, cumulative padding 16,385 B, `03 7f 00`, and `03` after 262,128 B early plaintext | First case valid, counting empty batch entries individually. Packet 17, early padding-only `CONTROL`, excess padding, and padded `FIN` invalid. Final case totals 262,129 B and succeeds using terminal allowance |
| `CABLE-CASE-07` | H3 bidirectional streaming POST boundary (`65,536` B vs. `65,537` B): ample outer flow control, local app submits all upload bytes and closes writes while response is withheld; client sends `OPEN` plus 16 × `4,096` B protected `DATA` records: (1) Direct H3 TCP `65,536` B vs. `65,537` B; (2) CDN client on H3 stream `0` through edge H2 stream `1` origin pull for both sizes | (1) `65,536` B immediately sends protected `FIN` and closes request direction; `65,537` B receives HTTP 200 while request remains open, client waits for complete `OPEN_OK` (not even 1 extra byte sent early), sends `AEAD_END`, sends final raw byte, and closes request direction with no message header or `FIN` (on valid `OPEN_ERROR`, withholds final byte and tears down per §6.4); (2) CDN uses inner AEAD throughout without `AEAD_END` or second `OPEN`; forwarding HTTP 200 while buffering response body fails the `65,537` B case |
| `CABLE-CASE-08` | Coalesced read of Direct H2/H3 TCP success response and downstream raw bytes; upstream per §9.2.1 delivers first 20 bytes of marker write, then byte 21 plus `hello`; also test bad tag, truncation, protected plaintext `05` or `05aabb`, and success response carrying invalid TLV `00 00` | Valid case delivers raw bytes once in each direction without switching before full upstream tag verification. All negative cases abort without parser fallback |
| `CABLE-CASE-09` | Direct and CDN WSS first plaintext `01 01 00 00 01 01 01 01 01 01 bb`; Direct flow receives downstream fragments `02 02 03 11`, `80 02 01 40`; also test `Close(1000)` after one-way `FIN` or duplicate `OPEN` | Opens one TCP flow to `1.1.1.1:443`; reassembles into `FIN` carrying final timing while upstream stays writable. Premature `Close(1000)` is truncation; duplicate `OPEN` is a protocol error |
| `CABLE-CASE-10` | Framed downstream `02 00 00 02 11 07 07 43 e8 40 c8 42 ee`, `03 11 01 40`; also standalone `TIMING` values `0a 00 00`, `80`, `02`, `01 40 00`, `00 00` | Success reports IPv6 with open, DNS, and connect times 1,000, 200, and 750 µs; second message is `FIN` with final sample retaining IPv6. First standalone value reports measured zero for DNS and first upload; remaining four invalid |
| `CABLE-CASE-11` | UDP, multi-target, and H3 Datagrams: (1) fixed-target DNS failure, fixed-target datagram on multi-target flow, multi-target A failing DNS while B replies; (2) idle-reclaim downstream `FIN` → in-flight upstream datagram → upstream `FIN` vs. client query + upstream `FIN` first; (3) Direct H3 multi-target stream `4` receiving `01 01 01 01 01 01 00 35` vs. final byte `00` vs. single byte `40` | (1) Fixed DNS failure rejects during open, mixed format aborts association, multi-target drops only A while B reply carries binary source IP and port; (2) idle reclaim drops in-flight packet and closes cleanly, client-first half-close still receives reply; (3) `01 01 01 01 01 01 00 35` is empty payload for `1.1.1.1:53`, port `0` aborts only that flow, single byte `40` closes QUIC connection with `H3_DATAGRAM_ERROR` |
| `CABLE-CASE-12` | Target address normalization and encoding: (1) input `BÜCHER.Example.`; (2) wire domains `nas`, `db_01`, `163.com`, `0.pool.ntp.org`, `xn--`, and `63+63+63+61` lowercase `'a'` labels plus 3 dots (`253` B); (3) wire `Nas`, `nas.`, `a..b`, raw UTF-8 `例子`, 254 B domain, 64 B label, or domain `1.1.1.1`; (4) inputs `127.1`, `2130706433`, `0177.0.0.1`, `0x7f000001`, `127.0.0.0x1`, `1.1.1.01`, `db.42`, `0x`; (5) TCP `OPEN` `0101000002036e61730035` and dual-stack empty reply from `[::ffff:1.1.1.1]:53` as `1401010101010035` vs. 16B IPv6 `00000000000000000000ffff01010101` | (1) Encodes as `xn--bcher-kva.example`; (2) all pass wire syntax (`nas` resolves only exact static mapping or absolute `nas.` by default); (3) all wire protocol errors; (4) all rejected at input; (5) `0101000002036e61730035` targets `nas:53`, `::ffff:1.1.1.1` encodes solely as IPv4 `01 01 01 01` (`1401010101010035`), and 16B mapped IPv6 aborts the flow as a protocol error |
| `CABLE-CASE-13` | (1) Multi-target `OPEN` `01 03 00 00` followed by `06 00`, `81 00`, `00 00`, `06 00 06 00`, `7f 40 01 00`, `10 01 01`; (2) `FIN` (`03`) carrying one unknown optional TLV (`value_len = 62` vs. `63`) or `33` zero-length unknown optional TLVs; (3) early `OPEN` with `4,096` B `PADDING` (`0x7f`) + three payloads each carrying `4,096` B padding vs. changing `0x7f` in `OPEN` to an unknown optional TLV (`0x20`) of the same value length | (1) Skip unknown optional, unknown critical returns guaranteed `STATUS_UNSUPPORTED` before target work, and type zero, duplicate, nonminimal length, or disallowed known TLV are protocol errors; (2) `value_len = 62` (`64` B encoded) accepted, `value_len = 63` (`65` B) and `33` zero-length TLVs (`66` B) rejected; (3) former totals `16,384` B and succeeds, latter counts full encoded `4,099` B (`16,387` B total) and fails |
| `CABLE-CASE-14` | `OPEN_ERROR` `02 40 00 20`, `02 41 00 20`, `02 40 00 00` | Only the first permits bounded rerouting under §7.2; all three attribute to the proxy node, and the second preserves raw code `0x41` |
| `CABLE-CASE-15` | Authorized H3 Datagram with 1,300 B available QUIC capacity, 1 B `quarter_stream_id`, and 7 B multi-target IPv4 block sending 1,292 B vs. 1,293 B payload; plus external IPv6 socket delivering a 65,510 B UDP packet | 1,292 B fits exactly, 1,293 B drops by default (outside §6.2.2 exception), and 65,510 B drops before encapsulation; subsequent small valid packets proceed unaffected |
| `CABLE-CASE-16` | Direct H2/H3 client verifies `200` and proof while idle, followed respectively by write close, first ordinary write, or pre-switch abort; also `OPEN_OK` arriving mid-write of protected `FIN` | Proof verification alone sends no marker; write close sends protected `FIN` (short write finishes original ciphertext); ordinary write prepends exactly one `AEAD_END`; abort uses current format `ABORT` or stream cancel; only ordinary write switches |
| `CABLE-CASE-17` | Authorized Direct H3 UDP using only HTTP Datagrams both ways when client closes writes or server idle-reclaims first; vs. routing one unsubmitted post-grant packet onto reliable upstream | First two finish reliable upstream with protected `FIN` and immediate stream half-close with zero `AEAD_END`; third sends `AEAD_END`, ordinary datagram message, and later ordinary `FIN`, submitting each packet at most once |
| `CABLE-CASE-18` | Back-to-back padded `OPEN` and separate payload message withholding final byte of second message; also first message `DATA` or `FIN`, or second `OPEN` | Complete admitted first `OPEN` starts dialing immediately while second message delivers once fully validated; non-`OPEN` first message never contacts target, and duplicate `OPEN` never dials again |
| `CABLE-CASE-19` | Coalesced success response (carrying `TIMING` and `PADDING`) plus initial payload across carriers; also truncated `02 00 00 00 7f 01` and `02 12 00 28 7f 01` | Complete response confirms open; Direct H2/H3 TCP delivers trailing raw bytes directly while other carriers validate message boundaries. Both truncated responses fail without confirming open, hints, or retry guarantees |
| `CABLE-CASE-20` | Empty plaintext with valid tag in first record, CDN record, or after protected upstream `FIN`; also zero-length outer body and protected plaintext `12` | Reject all three empty-plaintext cases and zero-length outer bodies. Fixed-target UDP `12` is a valid empty datagram consuming one payload unit without changing protection state |
| `CABLE-CASE-21` | `02 ff 00 00`, `02 30 00 00`, `04`, `05`, `02 00 00 00 10 02 00 ff` | Preserve unknown status `0xff`; reject remaining four for cancellation code in `OPEN_ERROR`, missing abort code, empty `CONTROL`, and invalid `LOAD_HINT` length |
| `CABLE-CASE-22` | Configure gRPC `Content-Type` or WSS `Sec-WebSocket-Key` as `auth_header` (or `grpc-status` / `Date` as Direct `proof_header`) in mixed case with path-matching ordinary request; also compare valid header name with missing/unknown-key token vs. real-key token failing metadata, expiry, or replay | Client rejects invalid header config; server treats invalid header config, missing header, and unknown-key token as §3.4 Stage 1, handing original headers, body, and read-ahead unchanged to HTTP fallback (or default `404`); real-key token failing takeover checks returns §3.4 Stage 2 local default `404` without contacting fallback or forwarding any content |
| `CABLE-CASE-23` | Direct proof missing, duplicated, nonzero unused trailing bits, computed over another stream's Token, wrong status code, or Direct `auth_flags` lacking `FLAG_SERVER_PROOF` (`0x02`, `0x06`) | Forbid downgrade or accepting results; WSS sends no `OPEN`; H2/H3 sends no raw bytes; CDN never switches on a same-named header |
| `CABLE-CASE-24` | Withhold `OPEN_OK`, receive sixteen 1-byte protected TCP payloads, then send `200` and valid proof | Client may send `AEAD_END` plus 65,520 raw bytes, pausing before the next byte until complete `OPEN_OK`; early half-close remains legal and server may still reject |
| `CABLE-CASE-25` | Pre-send 1 byte, switch, and deliver 65,536 raw bytes before server commits `OPEN_OK` | Cumulative overrun aborts the request; H3 must not treat a protocol error as clean upload completion |
| `CABLE-CASE-26` | Fixed-target batch `16 00 00 00 01 41`; also `16 00 00`, `16 00 00 00 02 41`, and a 17-empty-packet batch | First delivers empty packet then `41` in order; remaining three reject the entire message without delivering the first packet |
| `CABLE-CASE-27` | Multi-target batch `17 00 01 01 01 01 01 01 00 35 41 00 00 02 03 6e 61 73 00 35` sent upstream vs. downstream | Upstream targets `1.1.1.1:53` and `nas:53`; downstream rejects entire batch due to domain source on entry 2 without delivering entry 1 |
| `CABLE-CASE-28` | During Direct H3 UDP negotiation, queue holds a small packet plus a 2,500 B payload with 1,300 B QUIC DATAGRAM capacity; return `02 00 00 40` vs. `02 00 00 00` | Do not pre-batch before grant outcome; under reference policy, grant evaluates queued packets individually and drops the 2,500 B packet, whereas no-grant sends both over the reliable stream |
| `CABLE-CASE-29` | Direct H3 with 4 KiB upstream stream window: client coalesces `OPEN` + 64 KiB early data; server reads only `OPEN`, sends valid proof, `02 13 00 28`, and clean trailers, then stops receiving with `STOP_SENDING(H3_NO_ERROR)` arriving first (and variant without stopping receive) | Client still reads and validates complete response in both cases, retaining draining state and `NO_TARGET_ATTEMPT`; `STOP_SENDING` or truncated rejection alone never authorizes retry; missing trailers after complete rejection logs transport error without voiding the validated guarantee |
| `CABLE-CASE-30` | Direct H3 UDP request approved while reliable stream temporarily cannot write `02 00 00 40` and an early packet's reply arrives; test reliable stream recovery vs. write failure | Before committing the grant, server neither sends HTTP Datagrams nor delivers received HTTP Datagrams; once committed, bidirectional Datagrams activate without awaiting client ACK, whereas commit failure never activates them |
| `CABLE-CASE-31` | Route enabling both Direct and CDN with `proof_header` set to `dAtE` receives matching authenticated request with body; repeat with CDN-only | Mixed route misses completely, preserving original headers, body, and read-ahead; CDN-only ignores `proof_header` and authenticates normally |
| `CABLE-CASE-32` | WSS sets `auth_header` to `uSeR-aGeNt` or `Origin`, where clients normally send a header of that name | Request carries that field once containing the bare token and authenticates; adding a second field of the same name fails authentication |
| `CABLE-CASE-33` | Receive `01 03 00 81`, `02 00 f0 48`, `02 13 f0 28`, where the success response corresponds to a Direct H3 UDP stream requesting HTTP Datagrams | Ignore unknown optional and advisory bits; senders expressing the same semantics encode `01 03 00 01`, `02 00 00 48`, and `02 13 00 28` |
| `CABLE-CASE-34` | Receive `02 12 00 20`, `02 12 00 20 10 01 00`, `02 12 00 20 10 01 ff`; also `02 12 00 20 10 02 00 ff` and `05 10 01 00` | First three are quota rejections with `NO_TARGET_ATTEMPT` and load missing, `0`, and `255` respectively; wrong length and `LOAD_HINT` inside `CONTROL` are rejected |
| `CABLE-CASE-35` | Test both cipher suites on CDN H2/H3 and WSS: fix user key, context, and both nonces while incrementing `ts` by `1` and by `2^32` in record-key derivation, verifying original first upstream record and first downstream record carrying original `server_nonce` | Initial secrets in both directions change and both original records fail authentication; live requests and retries must still generate fresh nonces |

---

## 10. References

### 10.1 Normative references

- **[NIST SP 800-38D]** Dworkin, M., "Recommendation for Block Cipher Modes of Operation: Galois/Counter Mode (GCM) and GMAC", NIST Special Publication 800-38D, November 2007.
- **[RFC 1035]** Mockapetris, P., "Domain names - implementation and specification", STD 13, RFC 1035, November 1987.
- **[RFC 2119]** Bradner, S., "Key words for use in RFCs to Indicate Requirement Levels", BCP 14, RFC 2119, March 1997.
- **[RFC 4291]** Hinden, R. and S. Deering, "IP Version 6 Addressing Architecture", RFC 4291, February 2006.
- **[RFC 4648]** Josefsson, S., "The Base16, Base32, and Base64 Data Encodings", RFC 4648, October 2006.
- **[RFC 5869]** Krawczyk, H. and P. Eronen, "HMAC-based Extract-and-Expand Key Derivation Function (HKDF)", RFC 5869, May 2010.
- **[RFC 6455]** Fette, I. and A. Melnikov, "The WebSocket Protocol", RFC 6455, December 2011.
- **[RFC 8174]** Leiba, B., "Ambiguity of Uppercase vs Lowercase in RFC 2119 Key Words", BCP 14, RFC 8174, May 2017.
- **[RFC 8439]** Nir, Y. and A. Langley, "ChaCha20 and Poly1305 for IETF Protocols", RFC 8439, June 2018.
- **[RFC 8446]** Rescorla, E., "The Transport Layer Security (TLS) Protocol Version 1.3", RFC 8446, August 2018.
- **[RFC 9000]** Iyengar, J. and M. Thomson, "QUIC: A UDP-Based Multiplexed and Secure Transport", RFC 9000, May 2021.
- **[RFC 9113]** Thomson, M. and C. Benfield, "HTTP/2", RFC 9113, June 2022.
- **[RFC 9114]** Bishop, M., "HTTP/3", RFC 9114, June 2022.
- **[RFC 9297]** Schinazi, D. and L. Pardue, "HTTP Datagrams and the Capsule Protocol", RFC 9297, August 2022.
- **[RFC 9369]** Duke, M., "QUIC Version 2", RFC 9369, May 2023.
- **[RFC 9562]** Davis, K., Peabody, B., and P. Leach, "Universally Unique IDentifiers (UUIDs)", RFC 9562, May 2024.
- **[RFC 9849]** Rescorla, E., Oku, K., Sullivan, N., and C. A. Wood, "TLS Encrypted Client Hello", RFC 9849, March 2026.
- **[UTS #46]** Davis, M. and M. Suignard, "Unicode IDNA Compatibility Processing", Unicode Technical Standard #46.
- **[WHATWG URL ends in a number]** WHATWG, "URL Standard — ends in a number checker", <https://url.spec.whatwg.org/#ends-in-a-number-checker>.

### 10.2 Informative references

- **[RFC 3986]** Berners-Lee, T., Fielding, R., and L. Masinter, "Uniform Resource Identifier (URI): Generic Syntax", STD 66, RFC 3986, January 2005.

---

## Appendix A. Basic timing (`TIMING`)

A `TIMING` value consists of `header(1)` followed by elapsed-time integers ordered from least significant bit upward (bit 0 first). Every duration uses the minimal `qvarint` of §4.3 in microseconds, saturating at its maximum representable value `2^62 - 1`.

| Bit | Field | Meaning |
| :--- | :--- | :--- |
| 0 | `open_us` | Total elapsed time until the open outcome is determined |
| 1 | `dns_us` | Elapsed time of the DNS resolution phase |
| 2 | `connect_us` | Target TCP connect phase excluding DNS; phases may overlap, so their sum cannot replace `open_us` |
| 3 | `first_upload_us` | Elapsed time until the first upstream application payload is observed, excluding `OPEN` and padding |
| 4 | `first_download_us` | Elapsed time until the first downstream application payload is observed |
| 5 | `total_us` | Elapsed time until this sample is taken |
| 6 | `is_final` | Marks the final sample; does not substitute for `FIN` or stream closure |
| 7 | Reserved | Must be zero |

For each set bit among bits 0–5, append one `qvarint` after `header` in ascending bit order. Phases that did not occur or were not measured clear their bit and omit the value; a measured duration under one microsecond sets its bit and encodes `00`. Except for `dns_us` and `connect_us`, durations are measured from when the server accepts this `OPEN`. Bit 6 appends no integer.

Receivers must reject truncated headers, a set reserved bit, missing integers, nonminimal encodings, and trailing bytes. A sample with no measurements and no flag encodes as `00`, yielding the complete TLV `11 01 00`.
