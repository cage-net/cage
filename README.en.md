<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="apps/desktop/src-tauri/icons/icon-dark.svg" />
    <img src="apps/desktop/src-tauri/icons/icon.svg" alt="Cage" width="72" height="72" />
  </picture>
  <h1>Cage</h1>
  <p><strong>An open-source, cross-platform system for proxying and routing network traffic</strong></p>
  <p>
    <a href="https://cage.rs">Website</a> ·
    <a href="https://cage.rs/download">Download</a> ·
    <a href="https://cage.rs/docs/getting-started/overview">Documentation</a> ·
    <a href="rfc/README.md">Protocol specifications</a> ·
    <a href="README.zh-CN.md">简体中文</a>
  </p>
</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/overview-dark.webp" />
    <img src=".github/assets/overview-light.webp" alt="Cage desktop overview" width="880" />
  </picture>
</p>

<details>
<summary>More screenshots</summary>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/topology-dark.webp" />
    <img src=".github/assets/topology-light.webp" alt="Routing topology" width="880" />
  </picture><br />
  <sub>Routing topology</sub>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/rules-dark.webp" />
    <img src=".github/assets/rules-light.webp" alt="Routing rules" width="880" />
  </picture><br />
  <sub>Routing rules</sub>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/connections-dark.webp" />
    <img src=".github/assets/connections-light.webp" alt="Live connections" width="880" />
  </picture><br />
  <sub>Live connections</sub>
</p>

</details>

## Overview

Cage is written in Rust and runs as a client, server, or gateway. Use it to route traffic by application on a personal device, serve several protocols on one port, or manage DNS and routing policies for an entire LAN.

The desktop app, CLI, and mobile apps share a network core. Each platform handles traffic capture through its own system interfaces. The core resolves domain names, evaluates rules, and selects an outbound path.

## Features

- **Traffic capture** — Accept explicit proxy connections or capture traffic through transparent proxying, TUN interfaces, and native network extensions.
- **Policy routing** — Match connections by application, domain, IP address, and other attributes. Use proxy groups for latency-based selection, failover, and load balancing.
- **DNS** — Route queries to upstream resolvers using rules, with support for encrypted DNS, caching, and FakeIP.
- **Server ingress** — Share a TLS port across protocols, fall back to HTTP, and automate certificate management with ACME.
- **Diagnostics** — Inspect the rule and outbound path selected for a live connection. Trace problems with routing topology, traffic statistics, and link measurements.
- **Resource management** — Reuse connections, prewarm them asynchronously, and batch I/O to reduce overhead. Select features at compile time to suit the deployment.

## Protocols

| Category | Protocols |
| --- | --- |
| Native Cage protocols | Cage Wire, Cage Cable |
| Standard proxies | SOCKS5, HTTP, HTTPS, HTTP/3 |
| Other proxy protocols | VLESS, Trojan, AnyTLS, TUIC v5, Hysteria2 |
| Network endpoints | WireGuard, WARP |
| Name resolution | DNS over UDP and TCP, DoH, DoT, DoQ |

Inbound, outbound, and transport support varies by protocol. See the [protocol implementation notes](crates/protocols/README.md).

## Architecture

Cage separates traffic capture from routing decisions. For example, the routing engine can apply the same forwarding rules to a connection arriving on a local proxy port and one captured through a virtual network interface.

```mermaid
flowchart LR
    A[Proxy listeners] --> C[Routing engine]
    B[System traffic capture] --> C
    D[DNS resolution] <--> C
    E[Routing rules] --> C
    C --> F[Direct connection]
    C --> G[Outbound proxy]
    C --> H[Network endpoint]
```

### Native protocols

**[Cage Wire](rfc/cage-wire-rfc.md)** runs over TCP and TLS 1.3. Each connection carries one stream at a time and can return to the pool for reuse. Large transfers can switch from framed to raw mode. On supported Linux systems, kTLS and `splice` can reduce data copying in user space.

**[Cage Cable](rfc/cage-cable-rfc.md)** carries traffic over HTTP. HTTP/2 and HTTP/3 multiplex concurrent streams on a single connection. WebSocket carries one stream per connection. Clients can connect directly or through a CDN. In CDN mode, a separate layer of end-to-end encryption protects traffic between the client and server.

Cage Wire and Cage Cable v1 are currently at the release candidate stage. See the [protocol specifications](rfc/README.md) for reference implementations and interoperability test vectors.

### Network core

- **[Weft](crates/weft)** is a user-space TCP/IP stack that handles packet encoding and decoding, TCP stream reassembly, and loss recovery. Callers supply timestamps so tests can reproduce the same sequence and timing of network events.
- **[Taut](crates/taut)** is a QUIC congestion controller derived from BBRv1. It adjusts the pacing rate and congestion window based on packet acknowledgments and losses.

## Platforms and repository scope

| Platform | Distribution |
| --- | --- |
| macOS, Windows, Linux | Desktop app, CLI, and background service |
| OpenWrt | APK package |
| Docker | Full, slim, and agent images |
| Android, iOS | Native mobile apps |

This repository contains the network core, CLI, desktop app, system network extensions, native interfaces, and build tools. The Android and iOS apps are maintained in separate repositories.

[Download Cage](https://cage.rs/download) · [Documentation](https://cage.rs/docs/getting-started/overview)

## Development

Build the CLI from the repository root using a stable Rust toolchain that supports the 2024 edition.

```sh
cargo build --release --locked -p cli --bin cage
```

The desktop app uses Tauri, React, and TypeScript. Frontend development requires Bun.

[Desktop app](apps/desktop/README.md) · [Installer](apps/installer/README.md) · [Container images](packaging/docker/README.md) · [Configuration schema](config.schema.json)

## License

Copyright © 2026 Cage Net

Unless otherwise stated, the source code in this repository is licensed under the [Apache License, Version 2.0](LICENSE).

Cage Net owns the Cage and Cage Net names, original icons, logos, and other brand assets. See [NOTICE](NOTICE) for information on trademark and brand use.

Third-party components and assets retain their respective licenses. See [THIRD_PARTY.md](THIRD_PARTY.md).

## Disclaimer

Cage does not provide, operate, or recommend any third-party proxy servers, VPN services, or subscriptions.

Use of the Cage source code does not imply an official affiliation with Cage Net or authorization to act on its behalf. Unless expressly stated otherwise, Cage Net does not endorse or sponsor third-party distributions, derivative works, or services.

Users are responsible for complying with applicable laws, regulations, and network policies. The software is provided as is, without any guarantee of anonymity or uninterrupted service.
