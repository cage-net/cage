# Cage Desktop

Tauri + React desktop application for managing Cage proxies, routing rules, DNS, transparent capture, connections, diagnostics, and signed updates.

## Development

```sh
bun install --frozen-lockfile
bun run build        # TypeScript + Vite frontend check
bun tauri dev        # Run desktop app in development mode
bun test             # Run frontend unit tests
```

## Packaging

- **macOS** (with and without Network Extension): `node scripts/release/package-local.mjs macos` from the repository root. Note: activating the macOS System Extension requires installing `Cage.app` into `/Applications`.
- **Windows**: `node scripts/release/package-local.mjs windows --preview` from the repository root.
- **Linux** (`.deb` / `.AppImage`): `bun run bundle:runtime -- --locked` from `apps/desktop`.

Optional local GeoData (`--geo-dir <dir>` or `CAGE_BUNDLE_GEO_DIR`) and Windows NetFilter2 components (`--netfilter-dir <dir>` or `CAGE_BUNDLE_NETFILTER_DIR`) can be supplied at packaging time; CI release builds do not download or bundle them.
