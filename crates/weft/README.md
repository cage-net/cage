# Weft

`weft` is Cage's native userspace TCP/IP stack implementing TCP state machines, send/receive buffers, out-of-order reassembly, SACK, retransmissions, Reno/CUBIC congestion control, UDP demultiplexing, and an async Tokio driver. IP/TCP/UDP/ICMP packet codecs, IPv6 extension headers, and checksums are implemented directly. Tests use `etherparse` for independent packet and checksum checks.

## Integration

Call `runtime::Stack::new` inside a Tokio runtime with IPv4/IPv6 settings, TCP options, and resource limits to obtain a `Stack` and `PacketIo`:

- Write raw IP packets from a TUN/VPN device into `PacketIo.incoming` and read outbound IP packets from `PacketIo.outgoing`.
- `Stack::connect` returns an `AsyncRead + AsyncWrite` TCP stream; `listen` / `accept` handle inbound TCP connections.
- `udp_socket` / `bind_udp` provide bound UDP sockets preserving datagram boundaries and empty payloads, along with credential-verified ICMP error delivery (`take_error` / `recv_error`) and per-destination `path_mtu`.
- Transparent capture enables `transparent` + `capture_udp`, receiving unbound datagrams from `PacketIo.datagrams` and replying via `datagram_sender` while preserving original addresses, ICMP errors, and path MTU (`crates/packet` wires `UdpSession` / `UdpReplier` onto this interface).
- `runtime::Config::packet_pool_capacity` (default `0`) enables a cross-thread raw packet buffer pool (`Stack::packet_pool()`).
- Directed broadcast uses `runtime::Config::ipv4_prefixes` (`PacketBackend::with_ipv4_prefixes`); `/31` and `/32` do not emit broadcast addresses.

## Protocol & Resource Highlights

- **Event-driven scheduling**: Only ready connections are polled; global logical TCP buffering is bounded by `Limits::buffer_bytes` and in-flight/RACK/SACK tracking by `Limits::transmission_records` (default 131,072).
- **Congestion & recovery**: Reno, CUBIC, or `None` (default Reno); Limited Transmit, RACK-TLP, PRR-SSRB, NextSeg with RescueRxt, classic ECN (`ecn` on by default), delayed ACK (`ack_delay` default 40 ms), optional pacing, TSO-style batched segment encoding (up to 32 segments), and consecutive-RTO PMTU blackhole fallback (`pmtu_blackhole` on by default).
- **IP & UDP**: Zero-copy borrow for plain packets; bounded IPv4/IPv6 fragment reassembly with overlap rejection; IPv6 Hop-by-Hop, Destination Options, zero-Segments-Left Routing, and Fragment headers; source UDP fragmentation up to 65,507 B (IPv4) / 65,527 B (IPv6); bounded ICMP error generation with independent rate limiting.

## Verification

```sh
cargo test -p weft -p packet -p endpoint -p packet-relay --lib --tests
```
