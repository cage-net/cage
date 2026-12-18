# Full CLI image with iproute2, nftables, and eBPF runtime libraries.
# Expects a staged build context (e.g. build/docker in release-docker.yml)
# containing the prebuilt Linux glibc `cage` binary.
# Runs as non-root (65532:65532) by default; pass `--user 0` alongside
# `--cap-add=NET_ADMIN` (plus eBPF caps as needed) for in-container transparent
# capture (`ip`/`nft`/`tun`/`ebpf`) or privileged ports (<1024) on `--network host`.
FROM ubuntu:24.04@sha256:168a88cc61bdd95c8f871e3903d4e0a525e340c2b28a70dadd6d1503ecc7c391

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates iproute2 libelf1t64 libstdc++6 nftables zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -K GID_MAX=65532 --gid 65532 cage \
    && useradd -K UID_MAX=65532 --uid 65532 --gid cage --no-log-init \
        --home-dir /var/lib/cage --no-create-home --shell /usr/sbin/nologin cage \
    && install -d -o 65532 -g 65532 -m 0755 /etc/cage \
    && install -d -o 65532 -g 65532 -m 0750 /var/lib/cage

COPY --chmod=755 cage /usr/local/bin/cage

ENV CAGE_DATA_DIR=/var/lib/cage CAGE_GEO_DIR=/usr/share/cage/geo
WORKDIR /etc/cage
USER 65532:65532

ENTRYPOINT ["/usr/local/bin/cage"]
CMD ["serve", "--config", "/etc/cage/config.json"]
