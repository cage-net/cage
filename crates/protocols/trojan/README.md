# Trojan

Supports Trojan TCP `CONNECT` and `UDP ASSOCIATE` for both client and server, sharing the common stream transport layer (TLS, WebSocket + TLS, and gRPC + TLS). TLS is required and client certificate verification is enabled by default. Upstream proxy chaining (`dialer`) and interface binding are supported.

Wire format follows the [Trojan protocol specification](https://trojan-gfw.github.io/trojan/protocol.html): SHA-224 hex password authentication and per-datagram IPv4/IPv6/domain UDP framing supporting multiple targets over one UDP session. Connections failing authentication or framing validation are closed immediately (no HTTP fallback).

## Client Example

```json
{
  "proxies": [
    {
      "name": "trojan-server",
      "type": "trojan",
      "server": "proxy.example.com",
      "port": 443,
      "password": "replace-with-your-password",
      "sni": "proxy.example.com"
    }
  ],
  "rules": ["MATCH,trojan-server"]
}
```

## Server Example

```json
{
  "inbounds": [
    {
      "name": "trojan-server",
      "type": "trojan",
      "listen": "0.0.0.0:443",
      "users": [{ "password": "replace-with-your-password" }],
      "tls": {
        "certificate": "/path/to/fullchain.pem",
        "privateKey": "/path/to/private-key.pem"
      }
    }
  ],
  "rules": ["MATCH,DIRECT"]
}
```

Transport defaults to `"network": "tcp"`. For WebSocket, set `"network": "ws"` and `"wsPath": "/proxy"` on both sides (plus optional `wsHost` on the client). For gRPC, set `"network": "grpc"` and `"grpcServiceName": "proxy"` on both sides (TLS ALPN defaults to `h2`). Passwords are kept verbatim without trimming whitespace.

## Verification

```sh
cargo test -p trojan
cargo test -p engine trojan
cargo test -p cli trojan
# Local sing-box interop test for TLS / WebSocket / gRPC TCP & UDP:
cargo test -p cli trojan_interoperates -- --ignored
```
