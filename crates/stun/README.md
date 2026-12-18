# stun

Standalone UDP STUN Binding and RFC 5780 NAT mapping/filtering behavior probe. Basic Binding queries support IPv4 and IPv6; NAT behavior classification currently supports IPv4. Requires no background tasks, shell commands, or privileged sockets.

Call `run(server, options, bind, progress)` with a resolved `SocketAddr`; the caller supplies fresh unconnected UDP sockets via `bind` so egress interface, bypass marks, and DSCP stay consistent (Cage uses `outbound::bind_udp`). Dropping the future cancels remaining probes while preserving published snapshots.

## Probe Sequence

1. Basic Binding request to collect mapped address, `RESPONSE-ORIGIN`, and `OTHER-ADDRESS`.
2. Contact only the primary endpoint to request replies from alternate IP+port and same IP+alternate port (filtering tests run before touching any alternate endpoint so NAT state is not polluted).
3. Re-query the primary endpoint to confirm reachability and mapping stability.
4. From the same local socket/port, query alternate IP + primary port, alternate IP + alternate port, and primary IP + alternate port to compare mapped addresses.
5. Re-check missing change-request replies after contacting alternate endpoints to distinguish server capability gaps from NAT filtering.

The state machine records mapping and filtering behavior independently and derives classic cone/symmetric labels from the pair. Identical local and mapped addresses are reported as no NAT detected.

## Bounds

- Up to 3 transmissions per transaction reusing the same 96-bit random transaction ID; backoff counts toward the per-step timeout (200–15,000 ms).
- Basic queries allow 1–10 attempts; NAT probing runs once (at most 9 steps) under an outer task deadline.
- Validates magic cookie, transaction ID, frame length, attribute bounds, address family, and actual responder address; supports `XOR-MAPPED-ADDRESS`, `MAPPED-ADDRESS`, `OTHER-ADDRESS`, `RESPONSE-ORIGIN`, and STUN error codes.
- Rejects redirections from public servers to private addresses (custom private servers remain allowed for LAN diagnostics).
- Does not implement TURN, relaying, hole punching, mapping lifetime probing, or hairpin detection.

## Verification

```sh
cargo test -p stun

# Manual public-network probes (not run in default tests):
cargo run -p stun --example probe -- stun.miwifi.com 3478 nat
cargo run -p stun --example probe -- stun.epygi.com 3478 nat
```
