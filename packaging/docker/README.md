# Docker Packaging

Dockerfiles in this directory package prebuilt Linux `cage` binaries into three OCI image variants.

## Variants

| Dockerfile | Base | Binary | Default Entrypoint / Command | Intended Use |
| --- | --- | --- | --- | --- |
| `Dockerfile` | `ubuntu:24.04` | Linux glibc (`linux-cli` profile) | `cage serve --config /etc/cage/config.json` | Full CLI including `iproute2`, `nftables`, eBPF/TUN support, ACME, diagnostics, and benchmarks |
| `Dockerfile.slim` | `scratch` | Static musl (`openwrt` profile) | `cage serve --config /etc/cage/config.json` | Minimal listeners-only or externally managed transparent-proxy image |
| `Dockerfile.agent` | `scratch` | Static musl (`agent` profile) | `cage agent` | Minimal control-plane managed proxy node |

None of the images bundle third-party GeoIP/GeoSite databases. Set `CAGE_GEO_DIR` (defaults to `/usr/share/cage/geo`) and mount your own databases read-only if needed, or configure on-demand geo providers.

## Build Context

Release builds in [`.github/workflows/release-docker.yml`](../../.github/workflows/release-docker.yml) stage the extracted Linux release binary into `build/docker` and pass `context: build/docker`:

```sh
mkdir -p build/docker
cp target/release/cage build/docker/cage

# Full (glibc) image
docker build -f packaging/docker/Dockerfile -t cage:local build/docker

# Slim (static musl) image
docker build -f packaging/docker/Dockerfile.slim -t cage:slim-local build/docker

# Agent (static musl, agent profile) image
docker build -f packaging/docker/Dockerfile.agent -t cage:agent-local build/docker
```

A repository-root [`.dockerignore`](../../.dockerignore) excludes local build directories (`target/`, `build/`, `output/`), `.git`, `node_modules/`, frontend build outputs, and local credentials if you ever run `docker build` from the repository root.

## Non-Root Runtime and Privileges

All three images default to numeric non-root user `65532:65532` (named `cage:cage` in `Dockerfile`), with:

- `/etc/cage` for configuration (safe to mount read-only)
- `/var/lib/cage` (`CAGE_DATA_DIR`) for runtime state (traffic ledger, ACME certificates, agent state, on-demand geo cache)
- `/tmp` (sticky `1777`) for runtime registration sockets/files

### Hardened Listeners-Only Example

```sh
docker run --rm \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,nodev \
  --cap-drop=ALL \
  --security-opt=no-new-privileges:true \
  -p 1080:1080 \
  -v "$PWD/config.json:/etc/cage/config.json:ro" \
  -v cage-data:/var/lib/cage \
  cage:slim-local
```

When using a host bind mount for `/var/lib/cage`, ensure the host directory is owned by `65532:65532` (or pass `--user <uid>:<gid>`). Named Docker volumes initialize with the image's `65532:65532` ownership automatically.

### Privileged Ports and Transparent Takeover

- **Bridge networking (`-p 443:443`, `-p 80:80`)**: Modern Docker engines set `net.ipv4.ip_unprivileged_port_start=0` inside the container network namespace, so UID `65532` can bind ports `<1024` without root.
- **Host networking (`--network host`) with ports `<1024`**: Pass `--user 0 --cap-drop=ALL --cap-add=NET_BIND_SERVICE` (or configure `net.ipv4.ip_unprivileged_port_start=0` on the host).
- **Transparent capture (`tproxy`, `tun`, `ebpf`, `ip`, `nft`)**: Docker does not raise ambient capabilities for non-root users, so pass `--user 0` together with the required kernel capabilities (for example `--cap-drop=ALL --cap-add=NET_ADMIN`, plus `--device /dev/net/tun` for TUN or `--cap-add=BPF --cap-add=PERFMON` / `--cap-add=SYS_ADMIN` for eBPF).
