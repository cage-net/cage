# Cage Installer & Updater

Standalone Tauri installation and maintenance UI (`400 × 600` vertical layout with a central circular progress action button), sharing the desktop app's branding, React stack, Geist fonts, and Lucide icons.

## Windows Setup

The Windows Setup executable handles fresh installation, in-place self-updates, and uninstallation without a separate helper binary. The non-elevated UI process manages shortcuts, login startup, and launching the desktop app, while the elevated worker delegates transactional file staging, Wintun deployment, background service setup, health checks, and rollback to `crates/maintenance` using native Win32 APIs (no PowerShell or `cmd` in production maintenance paths). Optional third-party NetFilter2 components can be imported by users from the desktop app and are managed under an isolated `cage_nf2` driver service that is cleaned up on uninstall. Linux maintenance packaging is not yet implemented.

## macOS Updater

On macOS, this crate builds as `Cage Updater.app`, embedded inside `Cage.app/Contents/Library/Helpers/` for in-app updates (`tauri.macos.conf.json`). The main desktop app copies it to a controlled temporary directory and launches it with `--update --apply --app <app> --archive <archive> --metadata <manifest>`. The updater re-verifies the Schema v1 signed manifest against the build-time embedded keys, checks the `Security.framework` signing ratchet, atomically swaps the bundle via `renamex_np(RENAME_SWAP)`, and updates the Network Extension when needed.

Local packaging entry point: `node scripts/release/package-local.mjs macos` (CI splits unsigned Stage 1 `scripts/release/build-macos.mjs` from isolated-credential Stage 2 `scripts/release/sign-macos.mjs`).

## Browser Preview

From `apps/installer`:

```sh
bun install
bun dev
```

Open `http://127.0.0.1:1421`. Browser-only controls outside the window frame allow switching between install/update, Windows/macOS/Linux, light/dark themes, simulated failures, and resetting the flow. These controls are hidden in native builds.

Query parameters are also supported, e.g. `?mode=update&platform=linux&scenario=error&theme=dark`.

## Native Window

```sh
bun tauri dev
```

Development builds without an embedded payload disallow real installation; pass `--preview` to simulate the UI flow without modifying the system. Windows requires WebView2 (the full Setup bundles Microsoft's bootstrapper, which requires network access on first WebView2 installation).

## Windows Release Packaging

Build only the standalone installer stub:

```sh
bun tauri build --no-bundle -- --locked
```

This emits `target/release/installer.exe` with embedded frontend assets. To assemble a complete Windows Setup package from the repository root, run `node scripts/release/package-local.mjs windows` (CI separates zero-secret Stage 1 `scripts/release/build-windows.mjs` from isolated-credential Stage 2 `scripts/release/sign-windows.mjs`). Packaging fetches and hash-verifies Wintun and the WebView2 bootstrapper according to `release/vendor-inputs.json`.

Default release builds **neither download nor bundle** NetFilter2 components; local/private builds can opt in by passing `--netfilter-dir <dir>` (or `CAGE_BUNDLE_NETFILTER_DIR`, or explicit `--nfapi`, `--driver`, and optional `--license`). See [.github/workflows/release.yml](../../.github/workflows/release.yml) and `release/signing-policy.json` for release and signing policies.

Add `--preview` for an unsigned local full package (`build/artifacts/windows-x86_64/cage-windows-x86_64-setup-preview.exe`); note that running it still performs a real installation and should be tested in an isolated environment such as Windows Sandbox. Failure diagnostics are written to `%TEMP%\Cage-install-*.log` and exclude proxy configuration secrets.
