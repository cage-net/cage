# Stream Transport

Provides logical byte streams for proxy protocols over TCP, TCP + TLS, WebSocket, WebSocket + TLS, gRPC, and gRPC + TLS.

- `src/lib.rs`: Transport configuration, validation, and client dialing (`Client::connect` returns a `BoxStream` without writing protocol payloads).
- `src/prewarm.rs`: Activity-windowed single-use TCP + TLS standby connection pool (including Vision support), explicitly opted into by protocols.
- `src/server.rs`: Accepts connections, performs transport handshakes under shared deadlines, and yields logical streams with peer/local addresses.
- `src/grpc.rs`: HTTP/2 session multiplexing, bidirectional `Tun` stream, gRPC message framing, and protobuf `Hunk` encoding.
- `src/ws.rs`: Internal WebSocket upgrade, framing, and byte-stream adapter.
- `tests/streams.rs`: Protocol-independent byte-stream round-trip, redial, and listener shutdown tests.

Dependency direction: protocol crates → `transport` → `outbound` / `tls`.

## gRPC

Implemented directly on `h2`, `http`, `bytes`, and `prost` without `tonic`, build-time codegen, or `protoc`.

- Clients multiplex logical streams over HTTP/2 sessions keyed by egress attributes and respect upstream `dialer` chains.
- Standard path is `/<serviceName>/Tun` carrying `Hunk { bytes data = 1; }` (default service name `GunService`, uncompressed, 4 MiB max receive size, 16 KiB send chunks).
- With TLS, ALPN defaults to and enforces `h2`; without TLS, plaintext HTTP/2 (h2c) is used.

```json
{
  "network": "grpc",
  "grpcServiceName": "proxy"
}
```

## TLS key exchange

Default TLS and QUIC connections use P-384 and X25519, with X25519MLKEM768 preferred when available. Peers that require P-256 for key exchange cannot connect. This also applies to ECH without an explicit fingerprint. WARP and explicitly selected browser profiles retain their own group lists. Certificate signature verification still accepts ECDSA P-256.

## Encrypted Client Hello

Build the CLI with `cargo build --locked -p cli --no-default-features --features serve,ech` to enable TCP and QUIC ECH, including client diagnostics. Listeners use rustls with AWS-LC for HPKE. The listener holds the keys and terminates TLS in shared mode. The public certificate, inner certificate source and ECH key files keep their existing formats.

Clients use rustls unless the build also enables `tls-fingerprint`. Fingerprint builds retain the BoringSSL client, including the implicit Chromium profile when ECH is enabled without a named profile.

## Outbound TLS Handshake Fingerprinting

The `tls-fingerprint` feature (off by default) enables BoringSSL-backed ClientHello emulation for VLESS (plain TLS), Trojan, AnyTLS, Hysteria2, TUIC, and Cage Cable via the node `fingerprint` field (`fp=<profile>` in share URIs, `client-fingerprint: <profile>` in Mihomo subscriptions). Unsupported combinations fall back to the default handshake while preserving the configured value.

| Profile | Reference Browser / Stack |
| --- | --- |
| `chrome` | Chrome 131 |
| `firefox` | Firefox 135 |
| `safari` | Safari 26 |
| `okhttp` | OkHttp 4.9 |
| `edge` | Edge 148 |
| `opera` | Opera 131 |

133 versioned profile names are supported across 22 underlying handshake profiles (e.g. `chrome_124`, `edge_148`, `opera_131`, `firefox_private_136`, `safari_ios_26.2`, `okhttp_4.12`). See [src/fingerprint_profile.rs](src/fingerprint_profile.rs) and the upstream reference in [wreq-util](https://github.com/0x676e67/wreq-util/blob/917d2581d6761a94db66466caa6c2eb4d4cdbd43/src/emulate.rs).

- Profiles that require signature algorithms or cipher suites absent in the pinned BoringSSL (e.g. `chrome_150`–`chrome_154`, `okhttp_3.13`) fall back to the default handshake.
- Hysteria2 and TUIC QUIC outbounds default to QUIC v1 and accept `"quicVersion": "v2"` (`quic_version=v2` in share URIs).
- Build CLI with `cargo build -p cli --features tls-fingerprint` (or set `CAGE_FEATURES=tls-fingerprint` when running `scripts/dev/install-macos.sh`).

## Inbound TLS Handshake Diagnostics

Set `RUST_LOG=cage::tls_fingerprint=debug` on a CLI server to log peer address (`peer`) and [JA4](https://github.com/FoxIO-LLC/ja4/blob/main/technical_details/JA4.md) fingerprints for the outer TLS/QUIC ClientHello.

## Network Tunnel Boundary

IP-packet tunnels such as WireGuard and WARP belong to `crates/endpoint` rather than stream transports; proxy protocols ride over them via the endpoint dialer.

## Verification

```sh
cargo test -p transport
# Local sing-box gRPC / VLESS prewarm interop tests:
CAGE_SING_BOX=/path/to/sing-box cargo test -p cli grpc_interoperates -- --ignored --nocapture
CAGE_SING_BOX=/path/to/sing-box cargo test -p vless prewarmed_vless_and_vision_interoperate_with_sing_box -- --ignored --nocapture
```
