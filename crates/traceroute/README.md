# traceroute

Standalone native ICMP traceroute, ping, and path-MTU discovery library supporting IPv4 and IPv6. Does not shell out to `ping`, `traceroute`, or `tracert.exe` and has no dependency on Cage UI, configuration, DNS, or metrics crates.

## Platform Backends

| Platform | Implementation | Privilege & Execution Boundary |
| --- | --- | --- |
| macOS | ICMP / ICMPv6 datagram sockets with Tokio `AsyncFd` | No root raw-socket privilege required; still subject to Network Extension sandbox and network entitlements |
| Linux | ICMP / ICMPv6 raw sockets with Tokio `AsyncFd` | Requires root or `CAP_NET_RAW`; returns the raw OS error without auto-elevation |
| Windows | IP Helper (`IcmpSendEcho`, `Icmp6SendEcho2`) | Native Win32 ICMP API with per-request handles; never spawns console processes |

On Windows, blocking ICMP calls run in bounded tasks (at most 2 in-flight calls per process) that retain handles and request/reply buffers until the kernel call returns so caller cancellation never frees memory still referenced by the kernel.

## Traceroute API

```rust
use std::{io, net::IpAddr};
use traceroute::{Options, Summary};

async fn inspect(destination: IpAddr) -> io::Result<Summary> {
    traceroute::trace(destination, Options::default(), |hop| {
        // Invoked as each probe completes with the cumulative snapshot for that TTL.
        println!("{}: {:?}", hop.ttl, hop.probes);
    }).await
}
```

- Takes a pre-resolved `IpAddr` so target IP cannot drift across probes.
- Defaults: start TTL 1, max 30 hops (hard cap 64), 3 probes per hop, 1 s per-probe timeout (hard cap 10 s), 100 ms interval, 180 s total budget.
- `Hop` records responder address, RTT (monotonic clock on Unix, millisecond API precision on Windows), and probe status; timeouts and deadline expiration are never represented as zero latency.
- `trace_with_socket_setup` on Unix allows configuring egress interface, DSCP, and bypass mark before the first packet.

## Ping

`ping(destination, PingOptions, on_event)` (and `ping_with_socket_setup` on Unix) reuses the platform backends with Hop Limit 64 (default 10 probes, 2 s timeout, 1 s spacing, 8-byte random payload nonce). Emits `PingEvent::Sending` followed by `PingEvent::Result`.

## Path MTU Discovery

`path_mtu(destination, PathMtuOptions, on_event)` (and `path_mtu_with_socket_setup` on Unix) sends variable-sized DF (`IPV6_DONTFRAG` / `IP_FLAG_DF`) ICMP Echo probes to converge on the path MTU within bounded bounds (default 68 B IPv4 / 1280 B IPv6 up to 1500 B, max 9000 B, max 32 steps, 60 s default budget). Uses router-advertised Next-Hop MTU when present and falls back to binary search on `EMSGSIZE` or silent blackholes; fails explicitly if DF cannot be enabled.

## Isolation & Packet Validation

Unix encodes ICMP Echo packets directly with random per-trace identifier, starting sequence number, and nonce, validating source family, target, identifier, sequence, and nonce on replies and quoted ICMP errors (handling variable IPv4 header lengths, bounded IPv6 extension chains, and Darwin's byte-order quirks on quoted headers). Windows delegates matching to the ICMP handle and additionally validates responder address, payload bounds, and nonce.

## Verification

```sh
# Local packet & parameter tests (no network traffic):
cargo test -p traceroute --lib

# Manual public-network trace to 1.1.1.1 (requires ICMP permission):
cargo test -p traceroute trace_public_target_1_1_1_1 -- --ignored --nocapture
```

## References

- [Apple SimplePing](https://developer.apple.com/library/archive/samplecode/SimplePing/Introduction/Intro.html)
- [Apple XNU ICMP datagram sockets](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/netinet/ip_icmp.c)
- [Microsoft IcmpSendEcho](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmpsendecho)
- [Microsoft Icmp6SendEcho2](https://learn.microsoft.com/en-us/windows/win32/api/icmpapi/nf-icmpapi-icmp6sendecho2)
