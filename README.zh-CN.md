<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="apps/desktop/src-tauri/icons/icon-dark.svg" />
    <img src="apps/desktop/src-tauri/icons/icon.svg" alt="Cage" width="72" height="72" />
  </picture>
  <h1>Cage</h1>
  <p><strong>开源、跨平台的网络代理与流量路由系统</strong></p>
  <p>
    <a href="https://cage.rs">官方网站</a> ·
    <a href="https://cage.rs/download">下载</a> ·
    <a href="https://cage.rs/docs/getting-started/overview">使用文档</a> ·
    <a href="rfc/README.md">协议规范</a> ·
    <a href="README.en.md">English</a>
  </p>
</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/overview-dark.webp" />
    <img src=".github/assets/overview-light.webp" alt="Cage 桌面端概览" width="880" />
  </picture>
</p>

<details>
<summary>更多截图</summary>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/topology-dark.webp" />
    <img src=".github/assets/topology-light.webp" alt="路由拓扑" width="880" />
  </picture><br />
  <sub>路由拓扑</sub>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/rules-dark.webp" />
    <img src=".github/assets/rules-light.webp" alt="路由规则" width="880" />
  </picture><br />
  <sub>路由规则</sub>
</p>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/assets/connections-dark.webp" />
    <img src=".github/assets/connections-light.webp" alt="实时连接" width="880" />
  </picture><br />
  <sub>实时连接</sub>
</p>

</details>

## 简介

Cage 使用 Rust 构建，可作为客户端、服务端或网关运行。你可以在个人设备上按应用分流，在服务器上为多个协议提供统一入口，也可以在路由器上为局域网设备配置 DNS 和路由策略。

桌面应用、命令行工具和移动端应用共用网络核心。不同平台各自处理系统流量接管，核心引擎负责解析域名、匹配规则和选择出站路径。

## 特性

- **流量接管** — 支持显式代理、透明代理、TUN 和系统原生网络扩展。
- **策略路由** — 根据应用、域名、IP 地址等条件匹配连接，通过策略组实现延迟优选、故障转移和负载均衡。
- **DNS** — 按规则选择上游解析器和查询路径，支持加密 DNS、缓存及 FakeIP。
- **服务端接入** — 多种协议可共用一个 TLS 端口，支持 HTTP 回退和 ACME 证书自动管理。
- **网络诊断** — 从实时连接中查看命中的规则和实际出站路径，结合路由拓扑、流量统计和链路测量排查问题。
- **资源管理** — 通过连接复用、异步预热和批量 I/O 减少重复开销。可按部署环境裁剪编译功能。

## 协议支持

| 类别 | 协议 |
| --- | --- |
| Cage 原生协议 | Cage Wire、Cage Cable |
| 通用代理 | SOCKS5、HTTP、HTTPS、HTTP/3 |
| 其他代理协议 | VLESS、Trojan、AnyTLS、TUIC v5、Hysteria2 |
| 网络端点 | WireGuard、WARP |
| 域名解析 | DNS（UDP、TCP）、DoH、DoT、DoQ |

各协议支持的入站、出站和传输方式有所不同，详见[协议实现说明](crates/protocols/README.md)。

## 技术架构

Cage 将流量接管与路由决策分开处理。以转发一条连接为例，无论请求来自本地代理端口还是虚拟网卡，路由引擎都可以使用相同的规则决定如何转发。

```mermaid
flowchart LR
    A[代理入站] --> C[路由引擎]
    B[系统流量接管] --> C
    D[DNS 解析] <--> C
    E[路由规则] --> C
    C --> F[直连]
    C --> G[出站代理]
    C --> H[网络端点]
```

### 原生传输协议

**[Cage Wire](rfc/cage-wire-rfc.zh-CN.md)** 基于 TCP 和 TLS 1.3。一条连接依次承载多个数据流，空闲连接可供后续请求复用。传输大量数据时，可从分帧模式切换至原始数据模式。在支持的 Linux 系统上，还可通过 kTLS 和 `splice` 减少用户态数据复制。

**[Cage Cable](rfc/cage-cable-rfc.zh-CN.md)** 通过 HTTP 传输数据。HTTP/2 和 HTTP/3 支持在同一连接上并发传输多个数据流，WebSocket 每条连接承载一个数据流。客户端可直连服务端，也可经 CDN 接入。CDN 模式在客户端与服务端之间提供独立的端到端加密。

Cage Wire 与 Cage Cable 的 v1 规范均处于候选阶段。协议规范、参考实现及互操作测试向量见 [RFC](rfc/README.md)。

### 网络核心

- **[Weft](crates/weft)** 是用户态 TCP/IP 协议栈，负责数据包编解码、TCP 流重组和丢包恢复。协议栈使用调用方传入的时间戳，便于在测试中复现相同的链路时序。
- **[Taut](crates/taut)** 是基于 BBRv1 开发的 QUIC 拥塞控制器，根据数据包的确认和丢失情况调整发送速率与拥塞窗口。

## 平台与开源范围

| 平台 | 提供形式 |
| --- | --- |
| macOS、Windows、Linux | 桌面应用、命令行工具与后台服务 |
| OpenWrt | APK 软件包 |
| Docker | 完整版、精简版和 Agent 镜像 |
| Android、iOS | 原生移动应用 |

本仓库包含网络核心、命令行工具、桌面应用、系统网络扩展、原生接口及构建工具。Android 和 iOS 应用在独立仓库中维护。

[下载 Cage](https://cage.rs/download) · [使用文档](https://cage.rs/docs/getting-started/overview)

## 开发

在仓库根目录使用支持 Rust 2024 Edition 的稳定版工具链构建命令行工具。

```sh
cargo build --release --locked -p cli --bin cage
```

桌面应用使用 Tauri、React 和 TypeScript 构建。前端开发需要 Bun。

[桌面应用](apps/desktop/README.md) · [安装程序](apps/installer/README.md) · [容器镜像](packaging/docker/README.md) · [配置 Schema](config.schema.json)

## 许可证

Copyright © 2026 Cage Net

除另有声明外，本仓库中的源代码采用 [Apache License 2.0](LICENSE) 授权。

Cage、Cage Net 名称及原创图标、标志和其他品牌视觉资产归 Cage Net 所有。有关商标及品牌使用的声明，请参阅 [NOTICE](NOTICE)。

第三方组件及资源遵循各自的许可证，详见 [THIRD_PARTY.md](THIRD_PARTY.md)。

## 免责声明

Cage 不提供、运营或推荐任何第三方代理服务器、VPN 服务或订阅。

使用 Cage 源代码不代表与 Cage Net 存在官方关联，也不代表有权以 Cage Net 的名义行事。除非另有明确声明，Cage Net 不认可或赞助任何第三方发行版、衍生作品或服务。

使用者应遵守适用的法律法规及网络管理规定。软件按现状提供，不保证匿名性或服务的持续可用性。
