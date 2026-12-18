# Hysteria2

Hysteria 2 client supporting HTTP/3 authentication, multiplexed TCP streams, bidirectional UDP sessions with fragmentation, and optional Salamander obfuscation. TLS certificate verification is enabled by default; congestion control uses BBR and sends `Hysteria-CC-RX: 0` during authentication to request server-managed congestion control.

```json
{
  "proxies": [{
    "name": "hy",
    "type": "hysteria2",
    "server": "hy.example.com",
    "port": 443,
    "password": "your-password",
    "sni": "hy.example.com"
  }],
  "rules": ["MATCH,hy"]
}
```

`type` also accepts `hy2` and normalizes to `hysteria2` on save. `password` is sent verbatim (use `username:password` for userpass auth). `sni` defaults to `server`; `skipCertVerify` defaults to `false`. Set `obfsPassword` (at least 4 bytes) when the server uses Salamander. `dialer` can chain through any UDP-capable proxy or endpoint, maintaining separate connections per egress.

## Port Hopping

`port` accepts standard port ranges/lists such as `"20000-50000"` or `"443,8443-8450"`. Port hopping activates whenever two or more ports are configured; `hopInterval` (seconds) defaults to 30 and must be at least 5.

```json
{ "name": "hy", "type": "hysteria2", "server": "hy.example.com", "port": "20000-50000", "hopInterval": 30, "password": "your-password" }
```

The client picks a random port on connect and periodically switches to a fresh local UDP socket targeting another port via Quinn's `Endpoint::rebind_abstract` (migrating connection IDs and keeping the previous socket alive until the new socket receives its first packet so in-flight streams and UDP sessions stay uninterrupted).

Servers continue listening on a single port with firewall redirection from the hop range (e.g. `iptables`/`ip6tables` `REDIRECT` rules on Linux) and connection migration enabled.

Brutal congestion control, Gecko obfuscation, certificate fingerprint pinning, and Hysteria 2 server inbounds are not currently implemented.

Protocol reference: [Hysteria 2 Protocol Specification](https://v2.hysteria.network/docs/developers/Protocol).

## Verification

```sh
cargo test -p hysteria2
cargo test -p engine hysteria2_configuration
cd apps/desktop && bun test tests/hysteria2.test.ts
```

Interop tests run against a local `sing-box` binary with QUIC support (or the path in `CAGE_SING_BOX`) and are skipped when unavailable.
