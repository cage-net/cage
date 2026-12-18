# SOCKS5

Cage's `socks5` outbound and standalone inbound support `CONNECT`, `BIND`, and `UDP ASSOCIATE` with domain, IPv4, and IPv6 target addresses. Unauthenticated plaintext remains supported; the `mixed` inbound continues to detect plaintext HTTP and SOCKS5 on the same port.

## Outbound

```json
{
  "proxies": [
    {
      "name": "socks5-proxy",
      "type": "socks5",
      "server": "proxy.example.com",
      "port": 1080,
      "tls": true,
      "username": "alice",
      "password": "replace-with-your-password"
    }
  ]
}
```

- `username` and `password` must be provided together (1–255 bytes each); omit both for no authentication.
- `tls` defaults to `false`. When enabled, `sni`, `tlsVerifyName`, and `fingerprint` are supported, and server certificates are verified by default.
- `udp` defaults to `true` in plaintext mode and `false` over TLS (set `"udp": true` explicitly to allow UDP associations alongside TLS). TLS protects authentication, the TCP control connection, and TCP streams; raw UDP datagrams travel over a separate UDP socket.
- Share URI example: `socks5://alice:password@proxy.example.com:1080?tls=1#SOCKS5` (percent-encode reserved characters in credentials).

## Inbound

```json
{
  "inbounds": [
    {
      "name": "socks",
      "type": "socks5",
      "listen": "127.0.0.1:1080",
      "users": [{"username": "alice", "password": "replace-with-your-password"}],
      "tls": {"certificate": "cert.pem", "privateKey": "key.pem"}
    }
  ],
  "rules": ["MATCH,DIRECT"]
}
```

- Omitting `tls` listens for plaintext SOCKS5; configuring `users` enforces username/password authentication.
- UDP enablement matches outbound rules and ties UDP association lifetime to the TCP control connection. SOCKS5 UDP fragments are dropped per RFC 1928.
- `BIND` is allowed for `DIRECT` or `PASS` rules: the first reply returns the ephemeral listen address and the second returns the accepted peer address after verifying target/rule constraints.
