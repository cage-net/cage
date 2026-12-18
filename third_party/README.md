# Third-Party Patched Crates

These directories hold crates.io releases with local patches applied via `[patch.crates-io]` in the workspace root `Cargo.toml`. Retained `Cargo.toml.orig` files come from the upstream crate packages.

| Directory | Baseline | Upstream Commit | Purpose |
| --- | --- | --- | --- |
| `h3/` | h3 0.0.8 | see `.cargo_vcs_info.json` | Backports standard `CONNECT` pseudo-header fix ([hyperium/h3#322](https://github.com/hyperium/h3/pull/322)). Adds `send_request_with_id` so Cage Cable receives the allocated stream ID before QPACK encoding. |
| `h3-quinn/` | h3-quinn 0.0.10 | `2dc3412bdf6083451920d5bfd7a9484d054c1859` | Quinn adapter for HTTP/3; patches `STOP_SENDING` handling when reads/writes are pending. |
| `quinn-proto/` | quinn-proto 0.11.19 | see `.cargo_vcs_info.json` | QUIC state machine; patches ACK scheduling, PTO/PMTU handling, congestion control hooks, and BBR. |
| `quinn/` | Quinn 0.11.12 | `eaec0db4bcb698f76df736d89938743c88a2ad5f` | QUIC runtime; patches DSCP support, experimental `lock-free-udp`, and per-stream `abort_bi` for HTTP Datagrams. |
| `quinn-udp/` | quinn-udp 0.5.16 | `8192ed399a26a6e8f0aba43d10ec8badaa5b905e` | UDP I/O; patches DSCP, Apple batch send/recv, PTB handling, and transmit counters. |
| `rustls/` | rustls 0.23.48 | see `.cargo_vcs_info.json` | Exposes TLS record boundaries and key snapshots for Cage Wire kTLS handover, and allows Quinn to configure QUIC Initial cipher suites independently. |

## Upgrading

1. Port any still-required local patches onto the new upstream baseline.
2. Compare against the clean upstream crate with `diff -r` to confirm only intended changes remain.
3. Refresh `Cargo.lock`.
4. Run tests for all affected workspace crates.
