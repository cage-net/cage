# Maintenance Core

Library implementing signed release verification and transactional install, update, rollback, and uninstall workflows (Windows full setup/update and macOS in-app updater; Linux maintenance packaging is not yet implemented). Runs strictly in-process via native OS APIs without spawning PowerShell, `cmd`, or script hosts.

## Capabilities

- **Manifest & Staging**: `Manifest` validates schema, SemVer, target, file sizes, and SHA-256 hashes while rejecting path traversal, reserved Windows device names, NTFS ADS, case collisions, file/directory conflicts, symlinks, and reparse points. Releases are staged into isolated version directories with sync-and-reverify before switching.
- **Transactional Switch & Recovery**: `Transaction` holds an OS file lock and journals installation state, platform snapshots, and phases. Failed health checks roll back automatically; failed recovery enters `recovery-required` and supports idempotent retry on relaunch.
- **Minimal Service Disruption**: The background service is stopped only when runtime, driver, or shared resource files change; desktop-only updates leave the service running.
- **Windows Native Integration**: `WindowsBackend` manages SCM services (`start_service` / `stop_service` waiting on process exit), least-privilege service control ACLs (`grant_service_control`), optional bundled `cage_nf2` NetFilter2 driver deployment, persistent WFP Kill Switch cleanup on uninstall, strict EOF PE overlay packaging (`cert_end == file_len`), tri-state `WinVerifyTrust` leaf SPKI extraction, and a monotonic OS signing ratchet persisted in `%ProgramData%\Cage\maintenance\ownership.json`.
- **macOS Native Integration**: `Security.framework` structured identity verification and signing ratchet, `0700` staging with bounded tar extraction, and atomic `renamex_np(RENAME_SWAP)` bundle replacement driven by [apps/installer](../../apps/installer/README.md).
- **Signed Update Verification**: `update::Release::authenticate` verifies Schema v1 `release.json` against the build-time embedded configuration (`CAGE_UPDATE_CONFIG` or `release/update.json`), enforcing `keyId` lookup, `releaseSeq` monotonicity, `expiresAt` freshness, per-hop HTTPS/SSRF rules, and built-in or custom mirrors.

## Security Boundaries

Callers must authenticate release manifests and protect installation, transaction, and snapshot ACLs. File hashes check integrity rather than publisher identity, and path validation does not replace ancestor-directory ACL enforcement. Never pass untrusted user-supplied paths or manifests into elevated operations.

## Verification

```sh
cargo test --locked -p maintenance
cargo clippy --locked -p maintenance --all-targets -- -D warnings
cargo fmt -p maintenance -- --check
```
