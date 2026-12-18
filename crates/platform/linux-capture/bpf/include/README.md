# Pinned Linux BPF UAPI header

Tag builds use the unmodified Linux v6.15 `include/uapi/linux/bpf.h` stored
in `linux/bpf.h`. Keeping it in the repository avoids a build-time download
from GitHub Raw and its rate limits. The workflow sets `BPF_INCLUDE` to this
directory; other Linux and libbpf headers still come from the build host.

- Source: https://raw.githubusercontent.com/torvalds/linux/v6.15/include/uapi/linux/bpf.h
- SHA-256: `2a6176fab0f5f54ac6ef3bc68078084871ad0573cdfdcc8bfce29c9430926305`
- License: `GPL-2.0 WITH Linux-syscall-note`; upstream license and exception
  texts are in `LICENSES/`.

To update, replace the header with the upstream file without editing it,
refresh the license texts from the same Linux version, and update the version,
source URL and checksum here and in `release/vendor-inputs.json`.
Keep LF line endings so the workflow can verify the original checksum.
