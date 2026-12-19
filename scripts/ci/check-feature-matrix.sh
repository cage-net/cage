#!/usr/bin/env bash
# Enforce Cage Cargo feature isolation and dependency redlines.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"

tree_only=false
skip_behavior=false
for arg in "$@"; do
  case "$arg" in
    --tree-only) tree_only=true ;;
    --skip-behavior) skip_behavior=true ;;
    -h|--help)
      echo "Usage: check-feature-matrix.sh [--tree-only] [--skip-behavior]"
      exit 0
      ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

assert_absent() {
  local label=$1; shift
  local cargo_args=()
  while [[ $# -gt 0 && $1 != "--" ]]; do
    cargo_args+=("$1"); shift
  done
  shift # skip --
  local packages
  packages=$(cargo tree --locked -e normal --prefix none "${cargo_args[@]}" | awk '{print $1}' | sort -u)
  local failed=0
  for forbidden in "$@"; do
    if grep -Fxq "$forbidden" <<< "$packages"; then
      echo "FAIL [$label]: forbidden dependency '$forbidden' present in tree" >&2
      failed=1
    fi
  done
  if [[ $failed -ne 0 ]]; then
    exit 1
  fi
  echo "OK   [tree-absent] $label"
}

assert_present() {
  local label=$1; shift
  local cargo_args=()
  while [[ $# -gt 0 && $1 != "--" ]]; do
    cargo_args+=("$1"); shift
  done
  shift # skip --
  local packages
  packages=$(cargo tree --locked -e normal --prefix none "${cargo_args[@]}" | awk '{print $1}' | sort -u)
  local failed=0
  for required in "$@"; do
    if ! grep -Fxq "$required" <<< "$packages"; then
      echo "FAIL [$label]: expected dependency '$required' missing from tree" >&2
      failed=1
    fi
  done
  if [[ $failed -ne 0 ]]; then
    exit 1
  fi
  echo "OK   [tree-present] $label"
}

assert_no_control_webui() {
  local label=$1; shift
  local lines
  lines=$(cargo tree --locked -e normal --prefix none -f '{p} [{f}]' "$@" | grep -E '^control v' || true)
  if grep -q 'webui' <<< "$lines"; then
    echo "FAIL [$label]: control/webui must not be enabled: $lines" >&2
    exit 1
  fi
  echo "OK   [no-webui] $label"
}

echo "==> Checking Cargo dependency tree redlines"

agent_features=$(<release/profiles/agent.txt)
openwrt_features=$(<release/profiles/openwrt.txt)
ffi_mobile_features=$(<release/profiles/ffi-mobile.txt)
ffi_macos_features=$(<release/profiles/ffi-macos.txt)

# 1. Pure Mast agent profile
assert_present "agent profile required deps" \
  -p cli --no-default-features --features "$agent_features" -- \
  reqwest acme aws-lc-sys

assert_absent "agent profile forbidden deps" \
  -p cli --no-default-features --features "$agent_features" -- \
  rusqlite libsqlite3-sys runtime control proxy-host runtime-api \
  argon2 subscription probe bench iperf3 traceroute stun \
  rquickjs-sys tun2 libbpf-sys tls-capture btls btls-sys tokio-btls brotli-decompressor flate2 zstd

# 2. Minimal serve-only profile
assert_absent "serve-only forbidden deps" \
  -p cli --no-default-features --features serve -- \
  rusqlite libsqlite3-sys runtime control proxy-host runtime-api \
  reqwest rquickjs-sys aws-lc-sys btls-sys acme iperf3 traceroute stun \
  probe bench tun2 tls-capture

# 3. OpenWrt profile (no eBPF / ACME / MITM / diagnostics / probe / bench / agent)
assert_absent "openwrt profile forbidden deps" \
  -p cli --no-default-features --features "$openwrt_features" -- \
  libbpf-sys acme tls-capture iperf3 traceroute stun probe bench
if cargo tree --locked -e normal --prefix none -f '{p} [{f}]' \
  -p cli --no-default-features --features "$openwrt_features" | grep -E '^server v' | grep -q 'agent'; then
  echo "FAIL [openwrt]: server/agent must not be enabled" >&2
  exit 1
fi
echo "OK   [no-agent] openwrt profile"

# 4. Desktop & FFI must NEVER enable control/webui
assert_no_control_webui "desktop default" -p desktop
assert_no_control_webui "ffi default" -p ffi
assert_no_control_webui "ffi-mobile" -p ffi --no-default-features --features "$ffi_mobile_features"
assert_no_control_webui "ffi-macos" -p ffi --no-default-features --features "$ffi_macos_features"

# 5. Mobile FFI must exclude acme / mitm / network-diagnostics / libbpf-sys / control (on mobile targets)
assert_absent "ffi-mobile forbidden deps" \
  -p ffi --no-default-features --features "$ffi_mobile_features" -- \
  acme tls-capture iperf3 traceroute stun libbpf-sys
assert_absent "ffi-mobile iOS target excludes control" \
  --target aarch64-apple-ios -p ffi --no-default-features --features "$ffi_mobile_features" -- \
  control acme tls-capture iperf3 traceroute stun libbpf-sys
assert_absent "ffi-mobile Android target excludes control" \
  --target aarch64-linux-android -p ffi --no-default-features --features "$ffi_mobile_features" -- \
  control acme tls-capture iperf3 traceroute stun libbpf-sys

# 6. Core crypto / script / BoringSSL isolation
assert_absent "engine minimal" \
  -p engine --no-default-features -- \
  aws-lc-sys rquickjs-sys btls-sys acme iperf3 traceroute stun

assert_absent "cli without pq/script/boringssl" \
  -p cli --no-default-features --features serve,daemon,tun -- \
  aws-lc-sys rquickjs-sys btls-sys

assert_present "transport ech uses AWS-LC for HPKE" \
  -p transport --no-default-features --features ech -- \
  rustls aws-lc-sys

assert_absent "transport ech-only excludes BoringSSL and fingerprint compression" \
  -p transport --no-default-features --features ech -- \
  btls btls-sys tokio-btls brotli-decompressor flate2 zstd

assert_absent "cli serve,ech excludes BoringSSL" \
  -p cli --no-default-features --features serve,ech -- \
  btls btls-sys tokio-btls

assert_present "transport ech with client fingerprints keeps both providers" \
  -p transport --no-default-features --features ech,tls-fingerprint -- \
  rustls aws-lc-sys btls-sys tokio-btls

assert_present "transport tls-fingerprint has BoringSSL + compression" \
  -p transport --no-default-features --features tls-fingerprint -- \
  btls-sys brotli-decompressor flate2 zstd

if $tree_only; then
  echo "All dependency tree redlines passed."
  exit 0
fi

echo "==> Checking single-crate isolated compilation matrix"
checks=(
  "-p tls --no-default-features"
  "-p tls --features post-quantum"
  "-p script --no-default-features"
  "-p script --features quickjs"
  "-p dns --no-default-features"
  "-p policy --no-default-features"
  "-p transport --no-default-features"
  "-p transport --features ech"
  "-p transport --features tls-fingerprint"
  "-p transport --features ech,tls-fingerprint"
  "-p engine --no-default-features"
  "-p engine --features acme,ech,tls-fingerprint,post-quantum,script,network-diagnostics"
  "-p server --no-default-features"
  "-p server --features agent,acme,ech,post-quantum"
  "-p runtime --no-default-features"
  "-p runtime --features acme,mitm,connection-history,network-diagnostics,ech,tls-fingerprint,post-quantum,script"
  "-p control --no-default-features"
  "-p proxy-host --no-default-features"
  "-p ffi --no-default-features --features tun"
  "-p ffi --no-default-features --features $ffi_mobile_features"
  "-p ffi --no-default-features --features $ffi_macos_features"
  "-p cli --no-default-features"
  "-p cli --no-default-features --features serve"
  "-p cli --no-default-features --features daemon"
  "-p cli --no-default-features --features tun"
  "-p cli --no-default-features --features agent,acme,post-quantum"
  "-p cli --no-default-features --features $agent_features"
  "-p cli --no-default-features --features serve,daemon,tun,post-quantum,script"
  "-p cli"
)

for spec in "${checks[@]}"; do
  echo "--> cargo check --locked $spec"
  # shellcheck disable=SC2086
  cargo check --locked $spec
done

if $skip_behavior; then
  echo "All tree redlines and isolated compilation checks passed."
  exit 0
fi

echo "==> Verifying CLI agent & default output contracts"
cargo build --locked -p cli --bin cage --no-default-features --features "$agent_features"
agent_json=$(./target/debug/cage version --json)
python3 - "$agent_json" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
assert data["protocolVersion"] is None, f"expected null protocolVersion, got {data}"
assert data["allocator"] in ("system", "mimalloc", "jemalloc"), data
assert data["coreBuild"], data
assert data["target"], data
assert data["features"] == ["acme", "agent", "ech", "post-quantum"], data["features"]
assert "linuxEbpf" not in data and "packet" not in data, data
PY

agent_help=$(./target/debug/cage --help)
grep -q "agent" <<< "$agent_help"
grep -q "version" <<< "$agent_help"
if grep -Eq '^[[:space:]]+(serve|daemon|ctl|config|connections|lookup|test|user-usage|tun|bench|probe)[[:space:]]' <<< "$agent_help"; then
  echo "FAIL: pure agent help exposed non-agent subcommands:" >&2
  echo "$agent_help" >&2
  exit 1
fi
./target/debug/cage agent --help | grep -q "CAGE_CONTROL_URL"
echo "OK   [behavior] pure agent CLI contract verified"

cargo build --locked -p cli --bin cage
default_json=$(./target/debug/cage version --json)
python3 - "$default_json" <<'PY'
import json, sys
data = json.loads(sys.argv[1])
assert data["protocolVersion"] == 1, data
assert data["allocator"] == "system", data
assert data["features"] == sorted(set(data["features"])), data["features"]
for expected in ("serve", "daemon", "tun", "acme", "post-quantum", "script", "mitm", "connection-history", "network-diagnostics", "probe", "bench"):
    assert expected in data["features"], f"missing {expected} in {data['features']}"
for excluded in ("system", "mimalloc", "jemalloc", "webui", "agent", "ech", "tls-fingerprint", "ebpf", "netfilter"):
    assert excluded not in data["features"], f"unexpected {excluded} in {data['features']}"
PY
echo "OK   [behavior] default CLI contract verified"
echo "All feature matrix checks passed."
