# Third-Party Components

| Component | Source & License |
| --- | --- |
| `h3`, `h3-quinn`, `quinn`, `quinn-proto`, `quinn-udp`, `rustls` | Patched upstream crates declared via `[patch.crates-io]`; see [third_party/README.md](third_party/README.md) and the license files in each crate directory. |
| BBRv1 in [`bbr_quiche`](third_party/quinn-proto/src/congestion/bbr_quiche/) and [`taut`](crates/taut/) | Ported from [Google QUICHE](https://github.com/google/quiche/tree/main/quiche/quic/core/congestion_control) (`bbr_sender.cc`, `bandwidth_sampler.cc`, `windowed_filter.h`). Copyright 2015 The Chromium Authors. All rights reserved. See the BSD 3-Clause license in [`bbr_quiche/LICENSE`](third_party/quinn-proto/src/congestion/bbr_quiche/LICENSE) and [`taut/LICENSE-BSD-3-CLAUSE`](crates/taut/LICENSE-BSD-3-CLAUSE). |
| BBRv2 congestion control reference in `quinn-proto` | See [third_party/quinn-proto/src/congestion/bbr2_gcongestion/COPYING](third_party/quinn-proto/src/congestion/bbr2_gcongestion/COPYING). |
| Linux BPF UAPI headers | See [crates/platform/linux-capture/bpf/include/README.md](crates/platform/linux-capture/bpf/include/README.md) and [LICENSES](crates/platform/linux-capture/bpf/include/LICENSES). |
| `flag-icons` SVG flags | Used by the desktop application; see [apps/desktop/public/flags/README.md](apps/desktop/public/flags/README.md) and [apps/desktop/public/flags/LICENSE](apps/desktop/public/flags/LICENSE). |
| Wintun & WebView2 bootstrapper (Windows packaging) | Not vendored in git; fetched and hash-verified at packaging time according to [release/vendor-inputs.json](release/vendor-inputs.json), with Wintun's license bundled into Windows packages. |
