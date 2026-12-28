<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="apps/desktop/src-tauri/icons/icon-dark.svg" />
    <source media="(prefers-color-scheme: light)" srcset="apps/desktop/src-tauri/icons/icon.svg" />
    <img src="apps/desktop/src-tauri/icons/icon.svg" alt="Cage" width="72" height="72" />
  </picture>

  <h1>Cage</h1>

  <p><strong>A precision network routing engine built in Rust, from the packet layer up.</strong></p>

  <p>Designed for high throughput and low overhead, Cage spans desktop, server, router, and mobile platforms with native transport protocols, full-layer capture, and live link observability.</p>
</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/overview-dark.webp" />
    <source media="(prefers-color-scheme: light)" srcset=".github/assets/overview-light.webp" />
    <img src=".github/assets/overview-light.webp" alt="Cage Desktop Overview" width="880" />
  </picture>
</p>

<details>
  <summary>More screenshots</summary>
  <br />
  <p align="center">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset=".github/assets/topology-dark.webp" />
      <source media="(prefers-color-scheme: light)" srcset=".github/assets/topology-light.webp" />
      <img src=".github/assets/topology-light.webp" alt="Routing Topology" width="880" />
    </picture>
    <br />
    <sub><strong>Routing Topology</strong></sub>
  </p>
  <table>
    <tr>
      <td align="center" width="50%">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset=".github/assets/rules-dark.webp" />
          <source media="(prefers-color-scheme: light)" srcset=".github/assets/rules-light.webp" />
          <img src=".github/assets/rules-light.webp" alt="Routing Rules" />
        </picture>
        <br />
        <sub><strong>Routing Rules</strong></sub>
      </td>
      <td align="center" width="50%">
        <picture>
          <source media="(prefers-color-scheme: dark)" srcset=".github/assets/connections-dark.webp" />
          <source media="(prefers-color-scheme: light)" srcset=".github/assets/connections-light.webp" />
          <img src=".github/assets/connections-light.webp" alt="Live Connections" />
        </picture>
        <br />
        <sub><strong>Live Connections</strong></sub>
      </td>
    </tr>
  </table>
</details>

## Highlights

- **Performance & Resource Stability**
  - Zero-GC Rust core with explicit buffer, session, and flow concurrency budgets for flat, predictable memory usage under sustained load
  - Carrier pooling, async prewarming, batched UDP I/O, and Linux kTLS offload for high throughput and low tail latency
  - Modular Cargo feature profiles scaling cleanly from compact OpenWrt routers and slim containers to full desktop observability
- **Protocols & Endpoints**
  - **[Cage Wire](rfc/cage-wire-rfc.md)** & **[Cage Cable](rfc/cage-cable-rfc.md)** (HTTP/2, HTTP/3, WebSocket)
  - **SOCKS5**, **HTTP / HTTPS / HTTP/3**, **VLESS**, **Trojan**, **AnyTLS**, **TUIC v5**, **Hysteria2**
  - **WireGuard** and **WARP** endpoints
- **Transport & Networking**
  - Custom user-space TCP/IP stack (`weft`) and QUIC congestion control (`taut`)
  - Optional TLS client fingerprinting, Encrypted Client Hello (ECH), post-quantum key exchange, and Linux kTLS offload
  - Shared TLS/HTTPS ingress routing with HTTP fallback and built-in ACME certificate automation
- **DNS & Rule Engine**
  - Plain and encrypted DNS (`UDP`, `TCP`, `DoH`, `DoT`, `DoQ`) for both upstream resolution and local/server listening
  - Rule-based DNS routing, FakeIP, GeoIP / GeoSite / ASN matching, and optional QuickJS script rules
  - Proxy groups (manual select, latency testing, fallback, load balancing)
- **Cross-Platform Delivery**
  - **CLI & Daemon (`cage`)**: Linux, macOS, Windows, OpenWrt (`.apk`), and Docker (`full`, `slim`, `agent`)
  - **Desktop App (`apps/desktop`)**: macOS (with and without Network Extension), Windows (Wintun + optional NetFilter2 / VPN plugin), and Linux (`.deb`, `.AppImage`)
  - **Native FFI (`crates/platform/ffi`)** powers the macOS Network Extension and native mobile clients. The [experimental C SDK](crates/platform/ffi/sdk/README.md) provides `cage.h` and native libraries for Linux, Windows, macOS, Android and iOS.

## Quick Start

### Prerequisites

- **Rust** (stable toolchain, Rust 2024 edition)
- **Bun** (for building the Desktop and Installer frontends)
- **Node.js** (v22+ for release/CI helper scripts)

### Build and Run the CLI

```sh
cargo run --locked -p cli --bin cage -- version
cargo run --locked -p cli --bin cage -- config validate --config packaging/openwrt/config.example.json
cargo run --locked -p cli --bin cage -- serve --config config.json
```

Common subcommands:

| Command | Description |
| --- | --- |
| `cage serve --config <file>` | Run proxy in the foreground (inbounds, ingress, transparent capture, DNS) |
| `cage daemon` / `cage ctl` | Run and control the local background daemon |
| `cage tun` | Run with TUN interface capture |
| `cage config validate --config <file>` | Validate a configuration file against Schema v1 |
| `cage lookup --config <file> <name>` | Query DNS using the configured routing rules |
| `cage test` | Test routing rules and probe outbound proxies |
| `cage connections` | Inspect active connections on running instances |
| `cage version [--json]` | Print version, allocator, and enabled Cargo features |

### Configuration

Cage uses a strictly typed JSON configuration format described by [config.schema.json](config.schema.json).

Reference configurations:

- Client example: [crates/config/config-model/tests/fixtures/client-example.json](crates/config/config-model/tests/fixtures/client-example.json)
- Server / ingress example: [crates/config/config-model/tests/fixtures/server-example.json](crates/config/config-model/tests/fixtures/server-example.json)
- Minimal OpenWrt / gateway example: [packaging/openwrt/config.example.json](packaging/openwrt/config.example.json)
- Protocol notes: [crates/protocols/README.md](crates/protocols/README.md) · [SOCKS5](crates/protocols/socks5/README.md) · [Trojan](crates/protocols/trojan/README.md) · [Hysteria2](crates/protocols/hysteria2/README.md)
- Protocol RFCs: [rfc/README.md](rfc/README.md) · [Cage Wire v1](rfc/cage-wire-rfc.md) · [Cage Cable v1](rfc/cage-cable-rfc.md) · [Flow Trailer](rfc/cage-wire-flow-trailer-rfc.md)

Example encrypted DNS listener configuration for `cage serve`:

```json
{
  "certs": {
    "dns": {
      "type": "file",
      "certificate": "/etc/cage/dns.pem",
      "privateKey": "/etc/cage/dns.key"
    }
  },
  "dns": {
    "upstreams": [{ "name": "resolver", "type": "udp", "server": "1.1.1.1" }],
    "listen": [
      { "type": "dot", "address": "0.0.0.0:853", "cert": "dns" },
      { "type": "doq", "address": "0.0.0.0:853", "cert": "dns" },
      { "type": "doh", "address": "0.0.0.0:443", "cert": "dns" }
    ]
  }
}
```

### Build the Desktop App

The Tauri workspace members (`apps/desktop/src-tauri` and `apps/installer/src-tauri`) embed built frontend assets, so build the frontend first:

```sh
cd apps/desktop
bun install --frozen-lockfile
bun run build
bun tauri dev
```

For local platform packaging (macOS with and without Network Extension, or Windows setup executable):

```sh
node scripts/release/package-local.mjs macos
node scripts/release/package-local.mjs windows --preview
```

To optionally bundle local GeoIP / GeoSite / ASN databases (`geoip.mmdb` or `country.mmdb`, `geosite.dat`, `asn.mmdb`, plus optional `LICENSE` / `NOTICE`) into desktop packages, pass `--geo-dir <dir>` or set `CAGE_BUNDLE_GEO_DIR` (also supported by `bun run bundle:runtime` on Linux). On Windows, pass `--netfilter-dir <dir>` or set `CAGE_BUNDLE_NETFILTER_DIR` (containing `nfapi.dll`, `netfilter2.sys` / `cage_nf2.sys`, and optional license) to bundle NetFilter2 components into the installer. CI builds do not download or bundle third-party geo databases or drivers.

See [apps/desktop/README.md](apps/desktop/README.md) and [apps/installer/README.md](apps/installer/README.md) for platform-specific details.

### Docker & OpenWrt

- **Docker**: Dockerfiles for `full`, `slim` (static musl), and `agent` variants live in [packaging/docker](packaging/docker).
- **OpenWrt**: Packaging definitions and build scripts live in [packaging/openwrt](packaging/openwrt) and [scripts/release/build-openwrt.sh](scripts/release/build-openwrt.sh).

## Repository Layout

```text
apps/
  cli/           # `cage` CLI binary
  desktop/       # Tauri + React desktop application
  installer/     # Windows Setup & macOS Updater application
  macos/         # macOS Network Extension, host bridge, and widget
  windows/       # Windows VPN plugin
crates/
  config/        # Schema v1 model, profiles, proxy URIs, subscriptions
  engine/        # Core routing engine and configuration compiler
  protocols/     # Cage Wire, Cage Cable, SOCKS5, HTTP, VLESS, Trojan, AnyTLS, TUIC, Hysteria2
  platform/      # C FFI, Linux capture/eBPF, Windows capture & NetFilter2 bindings
  service/       # Server, runtime, control API, proxy-host
  weft/          # User-space TCP/IP stack
  taut/          # QUIC congestion control
  maintenance/   # Signed release verification and transactional install/update engine
  ...            # dns, policy, tls, transport, endpoint, acme, geo, script, probe, bench
packaging/       # Docker and OpenWrt packaging assets
release/         # Release artifact contracts, feature profiles, update & signing policies
rfc/             # Protocol specifications (Cage Wire v1, Cage Cable v1, extensions)
scripts/         # CI verification, development, operations, and release scripts
third_party/     # Patched upstream Rust crates (rustls, quinn, h3)
```

## Development & Verification

```sh
# Rust tests
cargo test --locked

# Configuration schema & TypeScript boundary tests
cargo test --locked -p config-model -p policy -p subscription
node apps/desktop/scripts/config-types.mjs --check
(cd apps/desktop && bun install --frozen-lockfile && bun test)

# Release contracts, Node script tests, shell checks, and Cargo feature isolation
node scripts/ci/check-release-contracts.mjs
node scripts/ci/run-node-tests.mjs
bash scripts/ci/check-shell-syntax.sh
bash scripts/ci/check-feature-matrix.sh --tree-only
```

## Release & Auto-Update Security

Official releases are built via the credential-isolated pipeline in [.github/workflows/release.yml](.github/workflows/release.yml). Source builds embed the neutral template in [release/update.json](release/update.json) with auto-updates disabled by default.

To enable signed auto-updates for a release repository without hardcoding repository URLs or keys in source code, configure the following GitHub Actions variables and secrets:

- **Repository / Environment Variables**: `CAGE_UPDATE_PUBLIC_KEYS` (JSON array of Ed25519 verification keys), `CAGE_UPDATE_SIGNING_KEY_ID`, and optionally `CAGE_UPDATE_MIRRORS`, `CAGE_WINDOWS_PUBLISHERS`, `CAGE_APP_LINK_HOST`, `CAGE_PUBLISH_AGENT` (`true` to also publish the `-agent` Docker image).
- **Environment Secrets (`release-publish`)**: `CAGE_UPDATE_SIGNING_KEY` (Ed25519 private key in PKCS#8 PEM format).

For local release builds, pass `CAGE_UPDATE_CONFIG=/path/to/update.json` and `CAGE_ENABLE_UPDATES=1` (or render one via `node scripts/release/render-update-config.mjs --output build/update.json`). Desktop auto-updates verify Ed25519-signed `release.json` manifests and enforce OS code-signing ratchets on Windows and macOS.

## License

Copyright (c) 2026 Cage Net

- Source code in this repository is licensed under the [Apache License, Version 2.0](LICENSE), unless explicitly stated otherwise.
- Cage Net owns the `Cage` and `Cage Net` trademarks and original brand assets. See [NOTICE](NOTICE) for details on brand use and third-party endorsements.
- Vendored crates, data files, and icons carry their respective upstream licenses; see [THIRD_PARTY.md](THIRD_PARTY.md).

## Disclaimer

Cage is an open-source software project built for general-purpose network routing, transport performance engineering, and network diagnostics. It does not provide, host, or endorse any proxy servers, VPN services, or third-party subscriptions.

You are solely responsible for ensuring that your use of this software—including traffic capture, proxying, and optional local TLS inspection—complies with applicable laws, regulations, and network policies. The software is provided "as is" under the [Apache License, Version 2.0](LICENSE), without warranty of any kind, and makes no guarantee of anonymity or uninterrupted connectivity.
