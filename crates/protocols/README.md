# Protocol Implementations

Cage's native protocols are `cage-cable` and `cage-wire`. Both share auth headers, target addressing, status codes, flow limits, and unified 3-stage credential recognition / HTTP fallback semantics through `cage-proto`; with the `crypto` feature enabled, they also share key derivation, rotating PSK slot verification, and server proofs (URI parsing requires no cryptographic dependencies).

## Cage Cable

Cage Cable v1 carries flows over HTTP requests. H2 and H3 multiplex concurrently on a single carrier connection, while WebSocket upgrades one flow per connection. Direct mode verifies the server proof in response headers and switches TCP streams to zero-tag raw transfer, whereas CDN mode uses bidirectional inner AEAD (`ChaCha20-Poly1305` and `AES-256-GCM`) end to end.

- **Specification**: [Cage Cable v1 RFC](../../rfc/cage-cable-rfc.md) ([简体中文](../../rfc/cage-cable-rfc.zh-CN.md), see [rfc/README.md](../../rfc/README.md))
- **Standalone & shared-ingress inbound**: `type: "cage-cable"`, `serviceId`, `access` (`"direct"`, `"cdn"`, or `["direct", "cdn"]`), `users` (`uuid`, `psk`, optional `previousPsk` for zero-downtime rotation), `path`, optional `fallback`, and TLS credentials (0-RTT disabled). Unrecognized traffic passes unmodified to HTTP routing/fallback (or unified default `404`), while recognized-but-unaccepted tokens are rejected locally with `404`.
- **Outbound**: `type: "cage-cable"`, `server`, `port`, `uuid`, `psk`, `mode` (`"direct"` or `"cdn"`), `carrier` (`"auto"`, `"h2"`, `"h3"`, or `"ws"`), and `path` (`serviceId` defaults to `tls.sni`, falling back to `server`).

## Cage Wire

Cage Wire v1 is a sequentially reused TCP + TLS 1.3 proxy protocol. Each authenticated carrier carries one stream at a time and returns to the pool only after bidirectional completion and an explicit `READY` signal. Short streams use chunked framing; large streams irreversibly escalate to raw mode by default after 1 MiB sent in a direction. UDP associations are single-use.

- **Specifications**: [Cage Wire v1 RFC](../../rfc/cage-wire-rfc.md) ([简体中文](../../rfc/cage-wire-rfc.zh-CN.md)) · [Flow Trailer Extension](../../rfc/cage-wire-flow-trailer-rfc.md) ([简体中文](../../rfc/cage-wire-flow-trailer-rfc.zh-CN.md))

- **Standalone inbound**: `type: "cage-wire"`, `serviceId`, `users` (`uuid`, `psk`, optional `previousPsk` for rotation), `listen`, and TLS credentials. Clients advertise `http/1.1` by default (ALPN may also be omitted; `h2` is disallowed). Shared ingress uses auth-first 3-stage recognition and supports HTTP website fallback.
- **Outbound**: `type: "cage-wire"`, `server`, `port`, `uuid`, `psk` (`serviceId` defaults to `tls.sni`, falling back to `server`). Transparent inbounds support async confirmation with up to 64 KiB pre-dial upload buffering; synchronous inbounds preserve exact error reporting.
- **Pooling & prewarming**: Sequential reuse (pool-first with async prewarm fallback) is enabled by default. `prewarm.enabled: false` disables background pre-dialing without disabling reuse; `reuse: false` disables post-flow carrier recycling on the client (`reuse.enabled: false` on the server). Clients obey server-advertised idle TTL, carrier lifetime, and max-flow limits.
- **Framing & padding**: `tcp.mode: "raw"` starts directly in raw mode; `tcp.rawEscalationBytes: null` keeps chunked framing for the entire stream. Initial padding is enabled by default (`tcp.initialPadding: "auto"`), using randomized bucket shaping on both uplink and downlink; Flow Trailer delivers end-of-stream feedback.
- **Linux kTLS**: `ktls.enabled: true` requests kernel `kTLS + splice` handover once raw-mode safety invariants are satisfied; omitting `ktls` or setting `ktls.enabled: false` keeps forwarding in userspace. `ktls.pipeSizeKiB` defaults to 256 (range 4–512).
- **Benchmarks & tests**:
  - `cage bench --protocols cage-wire,cage-wire-no-prewarm,cage-wire-raw,cage-wire-chunked,cage-wire-ktls,cage-wire-ktls-client,cage-wire-ktls-server --json`
  - `cargo test -p cage-wire -p transport -p server --lib -- --test-threads=1`
